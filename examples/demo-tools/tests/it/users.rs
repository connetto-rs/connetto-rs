//! Login registration and teammate visibility of demo profiles.

use std::path::PathBuf;

use connetto_demo_tools::users::profiles;
use connetto_schema::users;
use connetto_server::deterministic_uuid;
use connetto_test_harness::server_fixture::mint_tokens;
use connetto_test_harness::stack::{DEMO_DEPLOYMENT, provision, spawn_server};
use connetto_test_harness::{MOCK_OAUTH_PROVIDER, MockOauth, with_user};
use diesel::sql_types::{Bool, Text};
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _};

diesel::define_sql_function! {
    fn set_config(name: Text, value: Text, is_local: Bool) -> Text;
}

/// Read account ids as an authenticated caller with the wildcard bot list.
async fn visible_to(reader_url: &str, caller: &rosetta_uuid::Uuid) -> Vec<rosetta_uuid::Uuid> {
    let mut connection = AsyncPgConnection::establish(reader_url)
        .await
        .expect("the reader connects");
    diesel::select((
        set_config("app.user_id", caller.to_string(), false),
        set_config(
            connetto_core::schema::BOT_LIST_SETTING,
            connetto_core::schema::BOT_LIST_WILDCARD,
            false,
        ),
        set_config(
            "role",
            connetto_core::KindRoles::defaults().role(connetto_core::CallerKind::Authenticated),
            false,
        ),
    ))
    .execute(&mut connection)
    .await
    .expect("bind the caller");
    profiles::table
        .select(profiles::user_id)
        .order(profiles::user_id)
        .load(&mut connection)
        .await
        .expect("read the names")
}

/// Each sign-in registers its account once under the id the account always
/// had, and an account reads its own name and its teammates' names only.
#[tokio::test]
async fn a_sign_in_registers_its_account_once_and_teammates_read_it() {
    let provisioned = provision(&DEMO_DEPLOYMENT, "users", None)
        .await
        .expect("provision the demo deployment");
    let idp = MockOauth::start().await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a port");
    let bind = listener.local_addr().expect("address").to_string();
    drop(listener);
    let base = format!("http://{bind}");
    let mut envs = provisioned.server_env(&DEMO_DEPLOYMENT, &bind, &base);
    envs.extend(idp.env_pairs(MOCK_OAUTH_PROVIDER, &format!("{base}/auth/callback")));
    let _server = spawn_server(
        &PathBuf::from(env!("CARGO_BIN_EXE_demo-server")),
        &envs,
        &bind,
    )
    .await
    .expect("the server starts");

    let (_, alice, _) = mint_tokens(&base, "alice").await;
    assert_eq!(
        alice,
        deterministic_uuid(idp.issuer(), "alice"),
        "the account keeps the id the default hooks answer"
    );
    let (_, again, _) = mint_tokens(&base, "alice").await;
    assert_eq!(again, alice, "a second sign-in is the same account");
    let (_, bob, _) = mint_tokens(&base, "bob").await;
    let (_, carol, _) = mint_tokens(&base, "carol").await;

    let mut connection = provisioned.fixture.admin().get().await.expect("the owner");
    let mut rows: Vec<(rosetta_uuid::Uuid, String)> = profiles::table
        .filter(profiles::user_id.eq_any([alice, bob, carol]))
        .select((profiles::user_id, profiles::login_name))
        .load(&mut connection)
        .await
        .expect("read the users");
    rows.sort();
    let mut expected = vec![
        (alice, "alice".to_owned()),
        (bob, "bob".to_owned()),
        (carol, "carol".to_owned()),
    ];
    expected.sort();
    assert_eq!(rows, expected, "one row per account, named by its subject");
    drop(connection);

    let mut connection = provisioned.fixture.admin().get().await.expect("the owner");
    let namespace: rosetta_uuid::Uuid = users::table
        .find(alice)
        .select(users::owned_namespace_id)
        .first(&mut connection)
        .await
        .expect("alice's namespace");
    drop(connection);
    let namespace = namespace.to_string();
    let organization_id = connetto_test_harness::ids::user("profile-test-organization").to_string();
    let crew_team = connetto_test_harness::ids::user("crew").to_string();
    let solo_team = connetto_test_harness::ids::user("solo").to_string();
    let organization = connetto_test_harness::standard_schema::Organization {
        namespace: &namespace,
        id: &organization_id,
    };
    provisioned
        .fixture
        .setup(&[
            &organization.founded_by(&alice.to_string()),
            &organization.member(&bob.to_string()),
            &organization.member(&carol.to_string()),
            &organization.team(&crew_team),
            &organization.team(&solo_team),
            &organization.team_member(&crew_team, &alice.to_string()),
            &organization.team_member(&crew_team, &bob.to_string()),
            &organization.team_member(&solo_team, &carol.to_string()),
        ])
        .await;
    let reader = with_user(
        provisioned.fixture.admin_url(),
        DEMO_DEPLOYMENT.reader_role,
        DEMO_DEPLOYMENT.reader_role,
    );
    let mut crew = vec![alice, bob];
    crew.sort();
    assert_eq!(
        visible_to(&reader, &alice).await,
        crew,
        "alice reads her own name and her teammate's"
    );
    assert_eq!(
        visible_to(&reader, &carol).await,
        vec![carol],
        "carol, alone in her team, reads only her own"
    );
}
