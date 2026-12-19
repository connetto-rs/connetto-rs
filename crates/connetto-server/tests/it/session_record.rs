//! Session provenance and refresh timestamps through the assembled server.

use std::time::{Duration, SystemTime};

use connetto_schema::{account_events, authz_account_operation::AccountOperation, login_sessions};
use connetto_server::CommittedNotice;
use connetto_test_harness::{
    ConnettoDefaults, Fixture, MOCK_OAUTH_PROVIDER, isolated_session_keyring,
};
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::RunQueryDsl as _;
use tokio::net::TcpListener;

use super::lifecycle::{admin_pool, builder_over, wait_ready};
use connetto_test_harness::server_fixture::{PG_SERIAL, mint_tokens, reset_fixture};

#[tokio::test]
async fn a_sign_in_records_where_it_came_from_and_tells_the_application() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let pool = admin_pool(&fixture).await;
    reset_fixture(&pool, &fixture).await;
    fixture.provision_auth_tables().await;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a listener");
    let port = listener.local_addr().expect("local address").port();
    let (builder, idp, _keys) = builder_over(&fixture, port).await;
    let (told, mut notices) = crate::auth_hooks::Told::<ConnettoDefaults>::channel();
    let builder = builder.auth_hooks(std::sync::Arc::new(
        connetto_test_harness::FixtureAuthHooks::new(told),
    ));
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(builder.serve(listener, async move {
        let _ = stopped.await;
    }));
    let base = format!("http://127.0.0.1:{port}");
    wait_ready(&base).await;

    let before = SystemTime::now();
    let (_token, user_id, refresh) = mint_tokens(&base, "milan").await;
    let mut connection = pool.get().await.expect("a connection");
    let (session, stored_user, provider, issuer, refreshed_at): (
        rosetta_uuid::Uuid,
        rosetta_uuid::Uuid,
        String,
        String,
        Option<rosetta_utc::TimestampUTC>,
    ) = login_sessions::table
        .select((
            login_sessions::id,
            login_sessions::user_id,
            login_sessions::provider,
            login_sessions::issuer,
            login_sessions::refreshed_at,
        ))
        .first(&mut connection)
        .await
        .expect("the sign-in stored its session");
    assert_eq!(stored_user, user_id);
    assert_eq!(provider, MOCK_OAUTH_PROVIDER);
    assert_eq!(issuer, idp.issuer());
    assert_eq!(refreshed_at, None);

    let CommittedNotice::SignedIn {
        session: signed_in, ..
    } = notices.try_recv().expect("sign-in notice")
    else {
        panic!("expected a sign-in notice");
    };
    assert!(notices.try_recv().is_err());
    assert_eq!(
        rosetta_uuid::Uuid::from(*signed_in.session_id.as_uuid()),
        session
    );
    assert_eq!(signed_in.user_id, user_id);
    assert_eq!(signed_in.provider, MOCK_OAUTH_PROVIDER);
    assert_eq!(signed_in.issuer, idp.issuer());
    assert!(signed_in.created_at >= before - Duration::from_secs(5));

    let events: Vec<(Option<String>, Option<String>)> = account_events::table
        .filter(account_events::session_id.eq(session))
        .filter(account_events::operation.eq(AccountOperation::LoggedIn))
        .select((account_events::provider, account_events::issuer))
        .load(&mut connection)
        .await
        .expect("login events");
    assert_eq!(
        events,
        vec![(
            Some(MOCK_OAUTH_PROVIDER.to_owned()),
            Some(idp.issuer().to_owned())
        )]
    );

    let refreshed = reqwest::Client::new()
        .post(format!("{base}/auth/refresh"))
        .json(&serde_json::json!({ "refresh_token": refresh }))
        .send()
        .await
        .expect("refresh");
    assert!(refreshed.status().is_success(), "{}", refreshed.status());
    let refreshed_at: Option<rosetta_utc::TimestampUTC> = login_sessions::table
        .find(session)
        .select(login_sessions::refreshed_at)
        .first(&mut connection)
        .await
        .expect("session");
    assert!(refreshed_at.is_some());

    let _ = stop.send(());
    server.await.expect("join server").expect("server stopped");
}
