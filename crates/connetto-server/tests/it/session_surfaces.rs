//! Needs Docker: the fixture starts its own Postgres.
//!
//! The built server's session surfaces (R105 decisions 3, 4 and 7). A person
//! lists their signed-in places, a device among them, ends one, ends every
//! other one or all of them, and the liveness check refuses each session the
//! moment it ends. Ending a device's entry revokes its key and closes it with
//! `DeviceRevoked`, while ending several sessions revokes no key.

use std::sync::Arc;

use connetto_core::auth::{CapabilitySubject, Principal, ShareLinkKey, Subject};
use connetto_core::device_cert::KeyId;
use connetto_core::messages::{ControlMessage, FatalError, FatalErrorReason};
use connetto_core::test_support::share_link;
use connetto_server::audit::{AccountEventStore, AuthEvent};
use connetto_server::device_cert::DeviceCertConfig;
use connetto_server::{
    AuthConfig, CapabilityIssuer, InstalledApp, LivenessError, MintedKey, ServerHandle,
    ServerParts, TokenAuthority,
};
use connetto_test_harness::registry::RegistryApp;
use connetto_test_harness::share_links::ShareFixture;
use connetto_test_harness::{Fixture, isolated_session_keyring};
use diesel::QueryableByName;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;
use diesel_async::pooled_connection::bb8::Pool;
use rcgen::PublicKeyData as _;
use tokio::net::TcpListener;

use super::device_identity::{challenge_nonce, enrol_request};
use super::enrolment::{device_key, rooted_issuer};
use super::lifecycle::{admin_pool, builder_over, live_session, next_control, wait_ready};
use connetto_test_harness::server_fixture::{PG_SERIAL, audit_ops, mint_tokens, reset_fixture};

/// Record a session's share link mint.
async fn minted(
    pool: &Pool<AsyncPgConnection>,
    session: connetto_server::SessionId,
    user: &rosetta_uuid::Uuid,
    link: ShareLinkKey,
) {
    AccountEventStore::record(
        pool,
        &AuthEvent::capability_minted(session, Some(*user), link),
    )
    .await
    .expect("record the mint");
}

/// How many of `ops` are `label`.
fn count(ops: &[String], label: &str) -> usize {
    ops.iter().filter(|op| *op == label).count()
}

/// How many provider token rows `session` still has.
async fn provider_tokens(
    pool: &Pool<AsyncPgConnection>,
    session: connetto_server::SessionId,
) -> i64 {
    use connetto_schema::login_provider_tokens;
    use diesel::{ExpressionMethods as _, QueryDsl as _};
    login_provider_tokens::table
        .filter(login_provider_tokens::id.eq(rosetta_uuid::Uuid::from(*session.as_uuid())))
        .count()
        .get_result(&mut pool.get().await.expect("a connection"))
        .await
        .expect("count the provider tokens")
}
/// A server with device identity, serving on its own port, and the admin
/// pool to read its tables.
struct Served {
    pool: Pool<AsyncPgConnection>,
    handle: ServerHandle,
    base: String,
    addr: String,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Served {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn served(fixture: &Fixture) -> Served {
    let pool = admin_pool(fixture).await;
    reset_fixture(&pool, fixture).await;
    fixture.provision_auth_tables().await;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a listener");
    let port = listener.local_addr().expect("local address").port();
    let (builder, idp, keys) = builder_over(fixture, port).await;
    let (_, _, issuer) = rooted_issuer();
    let ServerParts {
        router,
        change_stream,
        handle,
        ..
    } = Box::pin(
        builder
            .device_identity(Some(DeviceCertConfig::new(issuer)))
            .build(),
    )
    .await
    .expect("the deployment assembles");
    let stream = tokio::spawn(async move {
        let _ = change_stream.await;
    });
    let http = tokio::spawn(async move {
        let _keep = (idp, keys);
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://127.0.0.1:{port}");
    wait_ready(&base).await;
    Served {
        pool,
        handle,
        base,
        addr: format!("127.0.0.1:{port}"),
        tasks: vec![stream, http],
    }
}

/// The reason the connection's last frame gave.
async fn closed_with(
    client: &mut connetto_server::WebSocketTransport<tokio::net::TcpStream>,
) -> FatalErrorReason {
    loop {
        if let ControlMessage::FatalError(FatalError { reason }) = next_control(client).await {
            return reason;
        }
    }
}

#[derive(QueryableByName)]
struct Revoked {
    #[diesel(sql_type = diesel::sql_types::Bool)]
    revoked: bool,
}

#[tokio::test]
async fn ending_a_device_entry_revokes_its_key_and_spares_the_others() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture).await;
    let handle = &served.handle;

    let (laptop, _, _) = mint_tokens(&served.base, "milan").await;
    let (phone, user, _) = mint_tokens(&served.base, "milan").await;
    let (stranger, _, _) = mint_tokens(&served.base, "berlin").await;
    let laptop_session = handle.verify_live(&laptop).await.expect("live").session_id;
    let phone_session = handle.verify_live(&phone).await.expect("live").session_id;
    let stranger_session = handle
        .verify_live(&stranger)
        .await
        .expect("live")
        .session_id;

    let mut on_phone = live_session(&served.addr, &phone).await;
    let key = device_key();
    let nonce = challenge_nonce(&mut on_phone).await;
    let grant = enrol_request(&mut on_phone, &key, nonce, None).await;
    assert!(matches!(grant, ControlMessage::EnrolGrant(_)), "{grant:?}");
    let key_id = KeyId::of_public_key(&key.subject_public_key_info());

    let places = handle.signed_in_places(&user).await.expect("list");
    assert_eq!(
        places.len(),
        2,
        "the person's two sessions, not the stranger's"
    );
    let phone_place = places
        .iter()
        .find(|place| place.session.session_id == phone_session)
        .expect("the phone is listed");
    assert_eq!(
        phone_place.device.as_ref().map(|device| device.key),
        Some(key_id)
    );
    let laptop_place = places
        .iter()
        .find(|place| place.session.session_id == laptop_session)
        .expect("the laptop is listed");
    assert!(
        laptop_place.device.is_none(),
        "a browser shows as a session alone"
    );

    let ended = handle
        .end_session(&user, stranger_session)
        .await
        .expect("end");
    assert!(
        ended.sessions.is_empty() && ended.share_keys.is_empty(),
        "a session of someone else ends nothing: {ended:?}"
    );
    assert!(handle.verify_live(&stranger).await.is_ok());

    assert_eq!(
        handle
            .end_session(&user, phone_session)
            .await
            .expect("end")
            .sessions,
        vec![phone_session]
    );
    assert_eq!(
        closed_with(&mut on_phone).await,
        FatalErrorReason::DeviceRevoked,
        "a device entry closes as a revoked device, so the device deletes its replica"
    );
    let key_revoked: Revoked = diesel::sql_query(
        "SELECT revoked_at IS NOT NULL AS revoked FROM device_enrolments WHERE id = $1",
    )
    .bind::<diesel::sql_types::Bytea, _>(key_id.as_bytes().to_vec())
    .get_result(&mut served.pool.get().await.expect("a connection"))
    .await
    .expect("read the enrolment");
    assert!(
        key_revoked.revoked,
        "ending the device's entry revokes its key"
    );
    assert!(matches!(
        handle.verify_live(&phone).await,
        Err(LivenessError::Revoked)
    ));
    assert!(
        handle.verify_live(&laptop).await.is_ok(),
        "the other place keeps working"
    );
    // Core records the end with its cause in the transaction that revoked it.
    let ops = audit_ops(&served.pool, user).await;
    assert_eq!(
        (
            count(&ops, "ended_by_owner"),
            count(&ops, "session_revoked")
        ),
        (1, 0),
        "one row for the ended phone and no other end: {ops:?}"
    );
}

#[tokio::test]
async fn ending_the_others_and_then_all_ends_sessions_and_revokes_no_key() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture).await;
    let handle = &served.handle;

    let (current, user, _) = mint_tokens(&served.base, "milan").await;
    let (phone, _, _) = mint_tokens(&served.base, "milan").await;
    let (elsewhere, _, elsewhere_refresh) = mint_tokens(&served.base, "milan").await;
    let current_session = handle.verify_live(&current).await.expect("live").session_id;

    let mut on_phone = live_session(&served.addr, &phone).await;
    let key = device_key();
    let nonce = challenge_nonce(&mut on_phone).await;
    let grant = enrol_request(&mut on_phone, &key, nonce, None).await;
    assert!(matches!(grant, ControlMessage::EnrolGrant(_)), "{grant:?}");
    let mut on_current = live_session(&served.addr, &current).await;

    assert_eq!(
        handle
            .end_other_sessions(&user, current_session)
            .await
            .expect("end the others")
            .sessions
            .len(),
        2
    );
    assert_eq!(
        closed_with(&mut on_phone).await,
        FatalErrorReason::SessionRevoked,
        "a sign-out of the others ends the session and keeps the device"
    );
    for ended in [&phone, &elsewhere] {
        assert!(matches!(
            handle.verify_live(ended).await,
            Err(LivenessError::Revoked)
        ));
    }
    assert!(
        handle.verify_live(&current).await.is_ok(),
        "the current place stays"
    );
    assert_eq!(
        super::ban_doors::refresh_status(&served.base, &elsewhere_refresh).await,
        reqwest::StatusCode::UNAUTHORIZED,
        "an ended session's refresh token renews nothing"
    );

    assert_eq!(
        handle
            .end_all_sessions(&user)
            .await
            .expect("end all")
            .sessions,
        vec![current_session]
    );
    assert_eq!(
        closed_with(&mut on_current).await,
        FatalErrorReason::SessionRevoked
    );
    assert!(matches!(
        handle.verify_live(&current).await,
        Err(LivenessError::Revoked)
    ));
    assert!(
        handle
            .signed_in_places(&user)
            .await
            .expect("list")
            .is_empty(),
        "no place is left signed in"
    );

    let key_revoked: Revoked = diesel::sql_query(
        "SELECT revoked_at IS NOT NULL AS revoked FROM device_enrolments WHERE id = $1",
    )
    .bind::<diesel::sql_types::Bytea, _>(
        KeyId::of_public_key(&key.subject_public_key_info())
            .as_bytes()
            .to_vec(),
    )
    .get_result(&mut served.pool.get().await.expect("a connection"))
    .await
    .expect("read the enrolment");
    assert!(
        !key_revoked.revoked,
        "ending several sessions revokes no device key"
    );

    let ops = audit_ops(&served.pool, user).await;
    assert_eq!(
        (
            count(&ops, "ended_others"),
            count(&ops, "ended_all"),
            count(&ops, "session_revoked"),
        ),
        (2, 1, 0),
        "one row per ended session carrying its cause: {ops:?}"
    );
}

#[tokio::test]
async fn the_liveness_check_refuses_what_is_not_a_live_login() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture).await;

    let (token, user, _) = mint_tokens(&served.base, "milan").await;
    let verified = served.handle.verify_live(&token).await.expect("live");
    assert_eq!(verified.context.expect("a person's login").user_id, user);
    assert!(matches!(
        served.handle.verify_live("not-a-token").await,
        Err(LivenessError::Refused)
    ));
}

#[tokio::test]
async fn ending_sessions_answers_what_they_left_behind_and_forgets_their_provider_tokens() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture).await;
    let handle = &served.handle;

    let (phone, user, _) = mint_tokens(&served.base, "milan").await;
    let (laptop, _, _) = mint_tokens(&served.base, "milan").await;
    let phone_session = handle.verify_live(&phone).await.expect("live").session_id;
    let laptop_session = handle.verify_live(&laptop).await.expect("live").session_id;
    let shared = share_link("berlin");
    let also_shared = share_link("milan");
    minted(&served.pool, phone_session, &user, shared).await;
    minted(&served.pool, laptop_session, &user, also_shared).await;
    let administered = RegistryApp::for_user(&served.pool, user, "administered").await;
    administered.found(&served.pool, "Reminders").await;
    administered.publish(&served.pool, 1, &[]).await;
    let mine = administered
        .install(
            &served.pool,
            connetto_test_harness::ids::user("mine"),
            1,
            &[],
        )
        .await;
    let theirs = RegistryApp::named("someone");
    theirs.seed(&served.pool, "Reminders").await;
    theirs.publish(&served.pool, 1, &[]).await;
    theirs
        .install(
            &served.pool,
            connetto_test_harness::ids::user("theirs"),
            1,
            &[],
        )
        .await;
    assert_eq!(provider_tokens(&served.pool, phone_session).await, 1);

    let ended = handle.end_session(&user, phone_session).await.expect("end");
    assert_eq!(ended.sessions, vec![phone_session]);
    assert_eq!(
        ended.share_keys,
        vec![MintedKey {
            session: phone_session,
            link: shared,
        }],
        "the key the ended session minted, and not the laptop's"
    );
    assert_eq!(
        ended.installations,
        vec![InstalledApp {
            installation: mine,
            app: administered.app,
            app_name: "Reminders".to_owned(),
        }],
        "every installation in an organization the person administers, and nobody else's"
    );
    assert_eq!(
        provider_tokens(&served.pool, phone_session).await,
        0,
        "an ended session's provider tokens are forgotten"
    );
    assert_eq!(provider_tokens(&served.pool, laptop_session).await, 1);

    let ended = handle.end_all_sessions(&user).await.expect("end all");
    assert_eq!(ended.sessions, vec![laptop_session]);
    assert_eq!(
        ended
            .share_keys
            .iter()
            .map(|key| key.link)
            .collect::<Vec<_>>(),
        vec![also_shared]
    );
    assert_eq!(provider_tokens(&served.pool, laptop_session).await, 0);
}

/// An installation in an organization the person is only a member of is not
/// among what an ended session left behind, since only an admin removes it.
#[tokio::test]
async fn ending_sessions_lists_no_installation_of_an_organization_the_person_only_belongs_to() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture).await;

    let (token, user, _) = mint_tokens(&served.base, "milan").await;
    let session = served
        .handle
        .verify_live(&token)
        .await
        .expect("live")
        .session_id;
    let joined = RegistryApp::named("joined");
    joined.seed(&served.pool, "Reminders").await;
    joined.admit(&served.pool, user).await;
    joined.publish(&served.pool, 1, &[]).await;
    joined
        .install(
            &served.pool,
            connetto_test_harness::ids::user("joined"),
            1,
            &[],
        )
        .await;

    let ended = served
        .handle
        .end_session(&user, session)
        .await
        .expect("end");
    assert_eq!(ended.sessions, vec![session]);
    assert!(
        ended.installations.is_empty(),
        "a member's ended session lists no installation, got {:?}",
        ended.installations
    );
}

/// A link the issuer certified for a session is among what that session left
/// behind when it ends right after, since the mint returns only once its row
/// is written.
#[tokio::test]
async fn a_mint_just_before_an_end_is_answered() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture).await;
    let handle = &served.handle;

    let shares = ShareFixture::new(connetto_test_harness::ids::user("alice"));
    shares.seed(&served.pool).await;
    let link = ShareLinkKey {
        namespace_id: shares.namespace_id,
        id: "00000000-0000-4000-8000-000000000001"
            .parse()
            .expect("link id"),
    };
    shares.link(&served.pool, link).await;

    let (token, user, _) = mint_tokens(&served.base, "milan").await;
    let verified = handle.verify_live(&token).await.expect("live");
    let session = verified.session_id;
    let mut principal = Principal::unidentified(session);
    principal
        .accept(Subject::Identity(verified))
        .expect("one identity");
    principal
        .accept(Subject::Capability(CapabilitySubject::new(link)))
        .expect("the link it holds");
    let config = AuthConfig::default();
    let issuer = CapabilityIssuer::new(
        Arc::new(TokenAuthority::generate(&config).expect("authority")),
        served.pool.clone(),
        &config,
        served.pool.clone(),
    );
    issuer
        .issue(&principal, link, None)
        .await
        .expect("the bearer mints its link");

    let ended = handle.end_session(&user, session).await.expect("end");
    assert_eq!(ended.sessions, vec![session]);
    assert_eq!(ended.share_keys, vec![MintedKey { session, link }]);
}
