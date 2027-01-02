//! Binding and presence contracts against the deployment database.

use super::lifecycle::{admin_pool, builder_over, next_control, wait_ready};
use base64::Engine as _;
use connetto_core::messages::push::Token;
use connetto_core::messages::{
    ControlMessage, Grant, Handshake, HandshakeAck, Ping, Presence, PushBinding,
};
use connetto_core::traits::Transport;
use connetto_schema::login_sessions as sessions;
use connetto_server::defaults::connetto_push_bindings as bindings;
use connetto_server::{PushConfig, ServerHandle, ServerParts, WebSocketTransport};
use connetto_test_harness::Fixture;
use connetto_test_harness::server_fixture::{
    PG_SERIAL, exec, mint_tokens, reset_fixture, served_major,
};
use core::time::Duration;
use diesel::{ExpressionMethods, NullableExpressionMethods, QueryDsl};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use tokio::net::{TcpListener, TcpStream};

pub(super) struct Served {
    pub(super) pool: Pool<AsyncPgConnection>,
    pub(super) handle: ServerHandle,
    pub(super) base: String,
    address: String,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Served {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn served(fixture: &Fixture, enabled: bool) -> Served {
    served_with(
        fixture,
        enabled.then(|| PushConfig::default().with_presence_lease(Duration::from_secs(2))),
    )
    .await
}

/// Drop the push bindings of earlier tests, creating the table anew when `push` is on.
pub(super) async fn provision_bindings(pool: &Pool<AsyncPgConnection>, push: bool) {
    exec(pool, "DROP TABLE IF EXISTS connetto_push_bindings").await;
    if push {
        exec(pool, "CREATE TABLE connetto_push_bindings (session_id UUID PRIMARY KEY, user_id UUID, address TEXT NOT NULL UNIQUE, token TEXT NOT NULL, alerts BOOLEAN NOT NULL, anonymous_until TIMESTAMPTZ, foreground_until TIMESTAMPTZ, foreground_by UUID, bound_at TIMESTAMPTZ NOT NULL, CHECK ((user_id IS NULL) = (anonymous_until IS NOT NULL)))").await;
    }
}

/// A served deployment with push turned on by `config`, or off without it.
pub(super) async fn served_with(fixture: &Fixture, config: Option<PushConfig>) -> Served {
    let pool = admin_pool(fixture).await;
    reset_fixture(&pool, fixture).await;
    fixture.provision_auth_tables().await;
    provision_bindings(&pool, config.is_some()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    let (builder, provider, keys) = builder_over(fixture, port).await;
    let builder = match config {
        Some(config) => builder.push(config),
        None => builder,
    };
    let ServerParts {
        router,
        change_stream,
        handle,
        ..
    } = Box::pin(builder.build()).await.expect("build");
    let stream = tokio::spawn(async move {
        let _ = change_stream.await;
    });
    let http = tokio::spawn(async move {
        let _keep = (provider, keys);
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://127.0.0.1:{port}");
    wait_ready(&base).await;
    Served {
        pool,
        handle,
        base,
        address: format!("127.0.0.1:{port}"),
        tasks: vec![stream, http],
    }
}

pub(super) async fn attach(
    served: &Served,
    grant: Option<&str>,
    resume: Option<String>,
) -> (WebSocketTransport<TcpStream>, HandshakeAck) {
    let socket = TcpStream::connect(&served.address).await.expect("connect");
    let mut client = WebSocketTransport::connect(&format!("ws://{}/sync", served.address), socket)
        .await
        .expect("websocket");
    let mut handshake =
        Handshake::new(connetto_core::PROTOCOL_VERSION, "push-test").with_major(served_major());
    if let Some(grant) = grant {
        handshake = handshake.with_grant(Grant::new(grant));
    }
    handshake.resume_token = resume;
    client
        .send_control(ControlMessage::Handshake(handshake))
        .await
        .expect("handshake");
    loop {
        if let ControlMessage::HandshakeAck(acknowledgement) = next_control(&mut client).await {
            return (client, acknowledgement);
        }
    }
}

fn binding(address: &str, alerts: bool) -> PushBinding {
    PushBinding {
        token: Token::Fcm {
            token: address.to_owned(),
            keys: None,
        },
        alerts,
    }
}

pub(super) async fn barrier(client: &mut WebSocketTransport<TcpStream>) {
    client
        .send_control(ControlMessage::Ping(Ping { nonce: 71 }))
        .await
        .expect("ping");
    loop {
        if let ControlMessage::Pong(answer) = next_control(client).await {
            assert_eq!(answer.nonce, 71);
            return;
        }
    }
}

type Stored = (
    uuid::Uuid,
    Option<rosetta_uuid::Uuid>,
    String,
    bool,
    Option<connetto_server::authn::schema::Instant>,
    Option<bool>,
);

async fn stored(served: &Served) -> Vec<Stored> {
    bindings::table
        .select((
            bindings::session_id,
            bindings::user_id,
            bindings::token,
            bindings::alerts,
            bindings::anonymous_until,
            bindings::foreground_until.gt(connetto_server::db_clock::now().nullable()),
        ))
        .load(&mut served.pool.get().await.expect("connection"))
        .await
        .expect("bindings")
}

#[tokio::test]
async fn push_off_needs_no_table_and_ignores_frames() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture, false).await;
    let (mut client, acknowledgement) = attach(&served, None, None).await;
    assert!(!acknowledgement.push);
    client
        .send_control(ControlMessage::BindPush(binding("ignored", true)))
        .await
        .expect("bind");
    client
        .send_control(ControlMessage::Presence(Presence { foreground: true }))
        .await
        .expect("presence");
    barrier(&mut client).await;
}

#[tokio::test]
async fn bindings_replace_addresses_and_follow_session_revocation() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture, true).await;
    let (grant, account, refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut signed, acknowledgement) = attach(&served, Some(&grant), None).await;
    assert!(acknowledgement.push);
    let first = binding("device", true);
    let expected = serde_json::to_string(&first.token).expect("token JSON");
    signed
        .send_control(ControlMessage::BindPush(first))
        .await
        .expect("bind");
    barrier(&mut signed).await;
    let rows = stored(&served).await;
    assert_eq!(rows[0].1, Some(account));
    assert_eq!(rows[0].2, expected);
    assert!(rows[0].3);
    assert!(rows[0].4.is_none());
    signed
        .send_control(ControlMessage::BindPush(binding("replacement", false)))
        .await
        .expect("rebind");
    barrier(&mut signed).await;
    let rows = stored(&served).await;
    assert_eq!(rows.len(), 1);
    assert!(!rows[0].3);
    assert_eq!(
        serde_json::from_str::<Token>(&rows[0].2).expect("stored token"),
        binding("replacement", false).token,
    );
    let (mut anonymous, anonymous_ack) = attach(&served, None, None).await;
    anonymous
        .send_control(ControlMessage::BindPush(binding("replacement", true)))
        .await
        .expect("transfer");
    barrier(&mut anonymous).await;
    let rows = stored(&served).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].0.to_string(), anonymous_ack.session_token);
    assert!(rows[0].1.is_none());
    let claims = anonymous_ack
        .resume_token
        .split('.')
        .nth(1)
        .expect("JWT claims");
    let claims = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(claims)
        .expect("claims encoding");
    let claims: serde_json::Value = serde_json::from_slice(&claims).expect("claims JSON");
    assert_eq!(
        rows[0].4.expect("anonymous expiry").timestamp(),
        claims["exp"].as_i64().expect("expiry")
    );
    signed
        .send_control(ControlMessage::BindPush(binding("signed", true)))
        .await
        .expect("bind signed");
    barrier(&mut signed).await;
    let logout = reqwest::Client::new()
        .post(format!("{}/auth/logout", served.base))
        .json(&serde_json::json!({ "refresh_token": refresh }))
        .send()
        .await
        .expect("logout");
    assert!(logout.status().is_success());
    let rows = stored(&served).await;
    assert_eq!(rows.len(), 1);
    assert!(rows[0].1.is_none());
    let (another_grant, _, _) = mint_tokens(&served.base, "milan").await;
    let (mut another, _) = attach(&served, Some(&another_grant), None).await;
    another
        .send_control(ControlMessage::BindPush(binding("another", true)))
        .await
        .expect("another signed binding");
    barrier(&mut another).await;
    assert_eq!(stored(&served).await.len(), 2);
    connetto_server::DbAuthStore::<connetto_server::defaults::ConnettoDefaults>::new(
        served.pool.clone(),
        connetto_server::AuthConfig::default().refresh_lifetimes(),
        std::sync::Arc::new(connetto_server::DefaultAuthHooks),
    )
    .with_push(true)
    .revoke_every_session()
    .await
    .expect("revoke all");
    assert_eq!(stored(&served).await, []);
}

#[tokio::test]
async fn foreground_leases_renew_and_background_clears() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture, true).await;
    let (mut client, _) = attach(&served, None, None).await;
    client
        .send_control(ControlMessage::Presence(Presence { foreground: true }))
        .await
        .expect("foreground before binding");
    client
        .send_control(ControlMessage::BindPush(binding("foreground", true)))
        .await
        .expect("bind");
    barrier(&mut client).await;
    assert_eq!(stored(&served).await[0].5, Some(true));
    // Lease renewal is measured after multiple lease durations.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(stored(&served).await[0].5, Some(true));
    client
        .send_control(ControlMessage::Presence(Presence { foreground: false }))
        .await
        .expect("background");
    barrier(&mut client).await;
    assert_eq!(stored(&served).await[0].5, None);
}

#[tokio::test]
async fn supersession_preserves_the_new_mark_and_close_clears_it() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture, true).await;
    let (mut original, acknowledgement) = attach(&served, None, None).await;
    original
        .send_control(ControlMessage::BindPush(binding("resuming", true)))
        .await
        .expect("bind");
    original
        .send_control(ControlMessage::Presence(Presence { foreground: true }))
        .await
        .expect("foreground");
    barrier(&mut original).await;
    let previous: uuid::Uuid = bindings::table
        .select(bindings::foreground_by.assume_not_null())
        .first(&mut served.pool.get().await.expect("connection"))
        .await
        .expect("foreground mark");
    let (mut replacement, _) = attach(&served, None, Some(acknowledgement.resume_token)).await;
    replacement
        .send_control(ControlMessage::BindPush(binding("resuming", true)))
        .await
        .expect("rebind");
    replacement
        .send_control(ControlMessage::Presence(Presence { foreground: true }))
        .await
        .expect("new foreground");
    barrier(&mut replacement).await;
    let store = connetto_server::pg_push_store::<connetto_server::defaults::ConnettoDefaults>(
        served.pool.clone(),
    );
    store
        .clear(
            acknowledgement.session_token.parse().expect("session"),
            previous,
        )
        .await
        .expect("old cleanup");
    assert_eq!(stored(&served).await[0].5, Some(true));
    tokio::time::timeout(Duration::from_secs(10), served.handle.shutdown())
        .await
        .expect("shutdown completes");
    assert_eq!(stored(&served).await[0].5, None);
}

#[tokio::test]
async fn expired_and_revoked_sessions_cannot_bind() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture, true).await;
    let store = connetto_server::pg_push_store::<connetto_server::defaults::ConnettoDefaults>(
        served.pool.clone(),
    );
    for ending in ["idle", "absolute", "revoked"] {
        let (grant, account, _) = mint_tokens(&served.base, ending).await;
        let (mut client, acknowledgement) = attach(&served, Some(&grant), None).await;
        let session: connetto_core::SessionId =
            acknowledgement.session_token.parse().expect("session");
        let mut expired = rosetta_utc::TimestampUTC::now();
        *expired.as_mut() -= Duration::from_secs(60);
        match ending {
            "idle" => {
                diesel::update(
                    sessions::table
                        .filter(sessions::id.eq(rosetta_uuid::Uuid::from(*session.as_uuid()))),
                )
                .set((
                    sessions::created_at.eq(expired),
                    sessions::idle_deadline.eq(expired),
                ))
                .execute(&mut served.pool.get().await.expect("connection"))
                .await
                .expect("expire idle");
            }
            "absolute" => {
                diesel::update(
                    sessions::table
                        .filter(sessions::id.eq(rosetta_uuid::Uuid::from(*session.as_uuid()))),
                )
                .set((
                    sessions::created_at.eq(expired),
                    sessions::idle_deadline.eq(expired),
                    sessions::absolute_deadline.eq(expired),
                ))
                .execute(&mut served.pool.get().await.expect("connection"))
                .await
                .expect("expire absolute");
            }
            _ => {
                served
                    .handle
                    .end_session(&account, session)
                    .await
                    .expect("end session");
            }
        }
        if ending != "revoked" {
            client
                .send_control(ControlMessage::BindPush(binding(ending, true)))
                .await
                .expect("late frame");
            barrier(&mut client).await;
        }
        store
            .bind(connetto_server::push::Binding {
                session,
                user: Some(account),
                address: ending.to_owned(),
                token: serde_json::to_string(&binding(ending, true).token).expect("token"),
                alerts: true,
                anonymous_until: None,
                foreground: None,
            })
            .await
            .expect("ended binding is ignored");
        assert_eq!(stored(&served).await, []);
    }
}

#[tokio::test]
async fn a_failed_lease_renewal_closes_the_connection() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served(&fixture, true).await;
    let (mut client, _) = attach(&served, None, None).await;
    client
        .send_control(ControlMessage::BindPush(binding("renewal", true)))
        .await
        .expect("bind");
    client
        .send_control(ControlMessage::Presence(Presence { foreground: true }))
        .await
        .expect("foreground");
    barrier(&mut client).await;
    exec(&served.pool, "DROP TABLE connetto_push_bindings").await;
    // The renewal at half the two-second lease finds no table, well inside the idle limit.
    let closed = tokio::time::timeout(Duration::from_secs(10), async {
        while let Ok(Some(_)) = client.recv().await {}
    })
    .await;
    assert!(
        closed.is_ok(),
        "a server that cannot keep the lease drops the link"
    );
}
