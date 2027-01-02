//! Changes of waking queries sent as pushes, against a Web Push double and real Postgres (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use core::sync::atomic::{AtomicUsize, Ordering};
use core::time::Duration;
use std::sync::Arc;

use axum::http::StatusCode;
use connetto_core::SessionId;
use connetto_core::codec::decode_note;
use connetto_core::messages::push::{PushNote, Token};
use connetto_core::messages::{
    ControlMessage, DurableAcknowledge, DurableAlert, DurableBoundary, DurableDeclare,
    DurableOutcome, DurableRefusal, Presence, PushBinding, SubscriptionSpec,
};
use connetto_core::traits::Transport as _;
use connetto_server::durable::PgDurableStore;
use connetto_server::{
    AlertRows, AlertText, PushConfig, ServerBuilder, ThrottleConfig, TierLimits, VapidCredentials,
};
use connetto_test_harness::Fixture;
use connetto_test_harness::server_fixture::{
    OWNED_PG_DDL, OWNED_POLICIES, PG_SERIAL, exec, mint_tokens, served_major,
};
use diesel::sql_types::{Bool, Integer, Text};
use diesel::{QueryableByName, sql_query};
use diesel_async::{RunQueryDsl, SimpleAsyncConnection};
use ring::{aead, agreement, hkdf};
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::durable_declare::{
    BOUND, Client, Served, admitted, answered, attach, binds, serve, served_schema_with,
};
use super::lifecycle::{admin_pool, builder_over_owned};
use super::push_binding::{barrier, provision_bindings};
use super::push_senders::{Double, p256_pem};

const QUERY: &str = "SELECT id, body FROM owned WHERE id > ?";

/// The output length of one HKDF expansion.
struct Length(usize);

impl hkdf::KeyType for Length {
    fn len(&self) -> usize {
        self.0
    }
}

fn expand(salt: &[u8], secret: &[u8], info: &[&[u8]], length: usize) -> Vec<u8> {
    let mut out = vec![0; length];
    hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
        .extract(secret)
        .expand(info, Length(length))
        .and_then(|okm| okm.fill(&mut out))
        .expect("the expansion");
    out
}

/// A browser's subscription keys, which open one push.
struct Device {
    private: agreement::EphemeralPrivateKey,
    public: [u8; 65],
    auth: [u8; 16],
}

impl Device {
    fn new() -> Self {
        let private = agreement::EphemeralPrivateKey::generate(
            &agreement::ECDH_P256,
            &ring::rand::SystemRandom::new(),
        )
        .expect("a device key");
        let public = private.compute_public_key().expect("its public half");
        Self {
            public: public.as_ref().try_into().expect("an uncompressed point"),
            private,
            auth: [9; 16],
        }
    }

    fn token(&self, base: &str, path: &str) -> Token {
        Token::WebPush {
            endpoint: format!("{base}/{path}"),
            p256dh: self.public,
            auth: self.auth,
            expires: None,
        }
    }

    /// The note of a received push body, opened as RFC 8291 says.
    fn open(self, body: &[u8]) -> PushNote {
        let (salt, rest) = body.split_at(16);
        let (sender, sealed) = rest[5..].split_at(65);
        let input = agreement::agree_ephemeral(
            self.private,
            &agreement::UnparsedPublicKey::new(&agreement::ECDH_P256, sender),
            |shared| {
                expand(
                    &self.auth,
                    shared,
                    &[b"WebPush: info\0", &self.public, sender],
                    32,
                )
            },
        )
        .expect("the key agreement");
        let key = expand(salt, &input, &[b"Content-Encoding: aes128gcm\0"], 16);
        let nonce = expand(salt, &input, &[b"Content-Encoding: nonce\0"], 12);
        let mut sealed = sealed.to_vec();
        let opened =
            aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &key).expect("a key"))
                .open_in_place(
                    aead::Nonce::try_assume_unique_for_key(&nonce).expect("a nonce"),
                    aead::Aad::empty(),
                    &mut sealed,
                )
                .expect("the push opens");
        decode_note(opened).expect("a push note")
    }
}

fn push_config(window: Duration) -> PushConfig {
    PushConfig::default()
        .with_wake_window(window)
        .with_web_push(
            VapidCredentials::new(&p256_pem(), "mailto:push@connetto.test").expect("a P-256 key"),
        )
}

/// The `owned` fixture with push on, its changes gathering for `window`.
async fn served_push(fixture: &Fixture, window: Duration) -> Served {
    served_push_with(fixture, window, |builder| builder).await
}

/// [`served_push`] with its server builder passed through `configure`.
async fn served_push_with(
    fixture: &Fixture,
    window: Duration,
    configure: impl FnOnce(ServerBuilder) -> ServerBuilder,
) -> Served {
    provision_bindings(&admin_pool(fixture).await, true).await;
    served_schema_with(
        fixture,
        OWNED_PG_DDL,
        OWNED_POLICIES,
        &[],
        |builder: ServerBuilder| configure(builder.push(push_config(window))),
    )
    .await
}

fn store_of(served: &Served) -> PgDurableStore {
    PgDurableStore::new(served.pool.clone(), served_major().get())
}

/// An attached user with its device bound.
struct Owner {
    client: Client,
    session: SessionId,
    user: rosetta_uuid::Uuid,
}

impl Owner {
    async fn attached(served: &Served, user: &str, token: Token) -> Self {
        let (grant, user, _refresh) = mint_tokens(&served.base, user).await;
        let (mut client, acknowledgement) = attach(served, &grant, None).await;
        client
            .send_control(ControlMessage::BindPush(PushBinding {
                token,
                alerts: true,
            }))
            .await
            .expect("bind");
        barrier(&mut client).await;
        Self {
            client,
            session: acknowledgement.session_token.parse().expect("a session"),
            user,
        }
    }

    async fn declare(&mut self, name: &str, alert: DurableAlert) -> u64 {
        admitted(self.declared(name, alert).await)
    }

    async fn declared(&mut self, name: &str, alert: DurableAlert) -> DurableOutcome {
        self.client
            .send_control(ControlMessage::DurableDeclare(DurableDeclare {
                request_id: name.to_owned(),
                name: name.to_owned(),
                spec: SubscriptionSpec::new(QUERY).with_binds(binds()),
                observed: None,
                alert,
            }))
            .await
            .expect("declare");
        answered(&mut self.client, name).await
    }

    async fn presence(&mut self, foreground: bool) {
        self.client
            .send_control(ControlMessage::Presence(Presence { foreground }))
            .await
            .expect("presence");
        barrier(&mut self.client).await;
    }
}

async fn insert(served: &Served, id: i32, owner: rosetta_uuid::Uuid) {
    exec(
        &served.pool,
        &format!("INSERT INTO owned (id, owner, body) VALUES ({id}, '{owner}', 'row')"),
    )
    .await;
}

/// Wait until the store owes `owner` wakes for `count` instances, bounded.
async fn owed_until(store: &PgDurableStore, owner: SessionId, count: usize) {
    let deadline = Instant::now() + BOUND;
    loop {
        let owed = store.owed(owner).await.expect("owed");
        if owed.len() == count {
            return;
        }
        assert!(Instant::now() < deadline, "the store owes {owed:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The changes of one window go out as one push naming each query, and the next change sends another.
#[tokio::test]
async fn a_burst_sends_one_push_and_a_later_change_another() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::CREATED, String::new())).await;
    let served = served_push(&fixture, Duration::from_secs(2)).await;
    let store = store_of(&served);
    let device = Device::new();
    let mut berlin =
        Owner::attached(&served, "berlin", device.token(&service.base, "berlin")).await;
    berlin
        .declare("first", DurableAlert::Fixed("New rows".to_owned()))
        .await;
    berlin.declare("second", DurableAlert::App).await;

    insert(&served, 1, berlin.user).await;
    insert(&served, 2, berlin.user).await;
    let push = service.arrived(1).await.remove(0);
    assert_eq!(push.path, "/berlin");
    assert_eq!(
        device.open(&push.body),
        PushNote {
            instances: vec!["first".to_owned(), "second".to_owned()],
            alert: Some("New rows".to_owned()),
        }
    );
    owed_until(&store, berlin.session, 0).await;
    assert_eq!(service.received.lock().len(), 1, "one burst is one push");
    assert_eq!(
        store.unread().await.expect("unread").len(),
        2,
        "a push acknowledges nothing"
    );

    insert(&served, 3, berlin.user).await;
    assert_eq!(service.arrived(2).await.len(), 2);
}

/// A change acknowledged before the deadline is not part of the push.
#[tokio::test]
async fn an_acknowledged_change_is_left_out_of_the_push() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::CREATED, String::new())).await;
    let served = served_push(&fixture, Duration::from_secs(5)).await;
    let store = store_of(&served);
    let device = Device::new();
    let mut berlin =
        Owner::attached(&served, "berlin", device.token(&service.base, "berlin")).await;
    let seen = berlin.declare("seen", DurableAlert::App).await;
    berlin.declare("unseen", DurableAlert::App).await;

    insert(&served, 1, berlin.user).await;
    owed_until(&store, berlin.session, 2).await;
    let through = store
        .unread_of(seen)
        .await
        .expect("unread")
        .expect("the change is unread");
    berlin
        .client
        .send_control(ControlMessage::DurableAcknowledge(DurableAcknowledge {
            instance: seen,
            through: DurableBoundary::new(through.commit_lsn().0, through.xid().0),
        }))
        .await
        .expect("acknowledge");
    owed_until(&store, berlin.session, 1).await;

    let push = service.arrived(1).await.remove(0);
    assert_eq!(device.open(&push.body).instances, ["unseen"]);
}

/// A change while the app is in the foreground sends its push once the foreground ends, well before the presence lease would.
#[tokio::test]
async fn a_foreground_holds_the_push_until_it_ends() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::CREATED, String::new())).await;
    let served = served_push(&fixture, Duration::from_millis(200)).await;
    let mut berlin = Owner::attached(
        &served,
        "berlin",
        Device::new().token(&service.base, "berlin"),
    )
    .await;
    let mut paris = Owner::attached(
        &served,
        "paris",
        Device::new().token(&service.base, "paris"),
    )
    .await;
    berlin.declare("rows", DurableAlert::App).await;
    paris.declare("rows", DurableAlert::App).await;
    berlin.presence(true).await;

    insert(&served, 1, berlin.user).await;
    // Each later commit's push shows a window of berlin's passed before it.
    insert(&served, 2, paris.user).await;
    service.arrived(1).await;
    insert(&served, 3, paris.user).await;
    let pushes = service.arrived(2).await;
    assert!(
        pushes.iter().all(|push| push.path == "/paris"),
        "the foreground holds berlin's push"
    );

    berlin.presence(false).await;
    assert_eq!(service.arrived(3).await[2].path, "/berlin");
}

/// A push the store could not record is sent again until it can.
#[tokio::test]
async fn a_push_the_store_cannot_record_is_sent_again() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::CREATED, String::new())).await;
    let served = served_push(&fixture, Duration::from_millis(200)).await;
    let store = store_of(&served);
    let mut berlin = Owner::attached(
        &served,
        "berlin",
        Device::new().token(&service.base, "berlin"),
    )
    .await;
    berlin.declare("rows", DurableAlert::App).await;
    exec(
        &served.pool,
        "CREATE OR REPLACE FUNCTION refuse_mark() RETURNS trigger LANGUAGE plpgsql \
         AS $$ BEGIN RAISE EXCEPTION 'no mark'; END $$",
    )
    .await;
    exec(
        &served.pool,
        "CREATE TRIGGER refuse_mark BEFORE INSERT ON connetto_durable_notified_changes \
         FOR EACH ROW EXECUTE FUNCTION refuse_mark()",
    )
    .await;

    insert(&served, 1, berlin.user).await;
    service.arrived(2).await;
    assert_eq!(store.owed(berlin.session).await.expect("owed").len(), 1);

    exec(&served.pool, "DROP FUNCTION refuse_mark() CASCADE").await;
    owed_until(&store, berlin.session, 0).await;
}

#[derive(QueryableByName)]
struct Row {
    #[diesel(sql_type = Integer)]
    id: i32,
    #[diesel(sql_type = Text)]
    body: String,
}

/// A struct the query's columns do not fill.
#[derive(QueryableByName)]
struct Misfit {
    #[diesel(sql_type = Text)]
    #[expect(dead_code, reason = "no row decodes into it")]
    missing: String,
}

/// The ids and bodies `rows` holds, and whether there are more.
fn listed(rows: AlertRows<'_, Row>) -> Result<String, &'static str> {
    if rows.rows.is_empty() && !rows.more {
        return Err("no row");
    }
    let mut rows_shown: Vec<_> = rows
        .rows
        .iter()
        .map(|row| format!("{} {}", row.id, row.body))
        .collect();
    rows_shown.sort();
    if rows.more {
        rows_shown.push("more".to_owned());
    }
    Ok(rows_shown.join(", "))
}

/// A server-made text comes from the rows its owner may read, up to its row limit.
#[tokio::test]
async fn a_server_text_shows_the_rows_its_owner_may_read() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::CREATED, String::new())).await;
    let served = served_push_with(&fixture, Duration::from_secs(2), |builder| {
        builder
            .alert_text("all", AlertText::new("fixed", listed))
            .alert_text("none", AlertText::new("fixed", listed).with_row_limit(0))
    })
    .await;
    let store = store_of(&served);
    let device = Device::new();
    let mut berlin =
        Owner::attached(&served, "berlin", device.token(&service.base, "berlin")).await;
    berlin.declare("all", DurableAlert::Server).await;
    berlin.declare("none", DurableAlert::Server).await;

    insert(&served, 1, rosetta_uuid::Uuid::new_v4()).await;
    insert(&served, 2, berlin.user).await;
    insert(&served, 3, berlin.user).await;
    let push = service.arrived(1).await.remove(0);
    assert_eq!(
        device.open(&push.body),
        PushNote {
            instances: vec!["all".to_owned(), "none".to_owned()],
            alert: Some("2 row, 3 row\nmore".to_owned()),
        }
    );
    owed_until(&store, berlin.session, 0).await;
}

/// A text that cannot be made shows its fixed text, and a query without one or with an empty one keeps its name alone.
#[tokio::test]
async fn a_failed_server_text_shows_its_fixed_text() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::CREATED, String::new())).await;
    let served = served_push_with(&fixture, Duration::from_secs(4), |builder| {
        builder
            .alert_text(
                "empty",
                AlertText::new("empty fixed", |_: AlertRows<'_, Row>| {
                    Ok::<_, &str>(String::new())
                }),
            )
            .alert_text(
                "errs",
                AlertText::new("errs fixed", |_: AlertRows<'_, Row>| Err("no text")),
            )
            .alert_text(
                "misfit",
                AlertText::new("misfit fixed", |_: AlertRows<'_, Misfit>| {
                    Ok::<_, &str>("made".to_owned())
                }),
            )
            .alert_text(
                "panics",
                AlertText::new("panics fixed", |_: AlertRows<'_, Row>| {
                    assert_eq!(1, 2, "a function that panics");
                    Ok::<_, &str>("made".to_owned())
                }),
            )
            .alert_text("unregistered", AlertText::new("unregistered fixed", listed))
            .alert_text(
                "untranslatable",
                AlertText::new("untranslatable fixed", listed),
            )
    })
    .await;
    let store = store_of(&served);
    let device = Device::new();
    let mut berlin =
        Owner::attached(&served, "berlin", device.token(&service.base, "berlin")).await;
    for name in [
        "empty",
        "errs",
        "misfit",
        "panics",
        "unregistered",
        "untranslatable",
    ] {
        berlin.declare(name, DurableAlert::Server).await;
    }
    for change in [
        "UPDATE connetto_durable_instances SET name = 'removed' WHERE name = 'unregistered'",
        "UPDATE connetto_durable_instances SET query = 'SELECT id FROM nowhere' \
         WHERE name = 'untranslatable'",
    ] {
        exec(&served.pool, change).await;
    }

    insert(&served, 1, berlin.user).await;
    let push = service.arrived(1).await.remove(0);
    assert_eq!(
        device.open(&push.body),
        PushNote {
            instances: [
                "empty",
                "errs",
                "misfit",
                "panics",
                "removed",
                "untranslatable"
            ]
            .map(str::to_owned)
            .to_vec(),
            alert: Some("errs fixed\nmisfit fixed\npanics fixed\nuntranslatable fixed".to_owned()),
        }
    );
    owed_until(&store, berlin.session, 0).await;
}

#[derive(QueryableByName)]
struct Ended {
    #[diesel(sql_type = Bool)]
    ended: bool,
}

/// A read past its time limit shows the fixed text, and one whose connection is lost sends nothing until it can read.
#[tokio::test]
async fn a_lost_connection_is_retried_and_a_slow_read_is_not() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::CREATED, String::new())).await;
    let limit = Duration::from_secs(4);
    let served = served_push_with(&fixture, Duration::from_secs(1), |builder| {
        builder
            .throttle(
                ThrottleConfig::new()
                    .with_identified(TierLimits::identified().with_read_timeout(limit)),
            )
            .alert_text("rows", AlertText::new("fixed", listed))
    })
    .await;
    let store = store_of(&served);
    let (lost, slow) = (Device::new(), Device::new());
    let mut berlin = Owner::attached(&served, "berlin", lost.token(&service.base, "berlin")).await;
    let mut paris = Owner::attached(&served, "paris", slow.token(&service.base, "paris")).await;
    berlin.declare("rows", DurableAlert::Server).await;
    paris.declare("rows", DurableAlert::Server).await;
    let mut lock = served.pool.get().await.expect("a connection to lock on");
    let mut admin = served.pool.get().await.expect("a connection to watch on");

    insert(&served, 1, berlin.user).await;
    owed_until(&store, berlin.session, 1).await;
    lock.batch_execute("BEGIN; LOCK TABLE owned IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let deadline = Instant::now() + BOUND;
    loop {
        let ended: Vec<Ended> = sql_query(
            "SELECT pg_terminate_backend(pid, 5000) AS ended FROM pg_stat_activity \
             WHERE usename = 'app_reader' AND wait_event_type = 'Lock'",
        )
        .load(&mut admin)
        .await
        .expect("terminate");
        if ended.iter().any(|backend| backend.ended) {
            break;
        }
        assert!(Instant::now() < deadline, "no read waits for the lock");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(service.received.lock().is_empty());
    assert_eq!(store.owed(berlin.session).await.expect("owed").len(), 1);
    lock.batch_execute("COMMIT").await.expect("unlock");
    let push = service.arrived(1).await.remove(0);
    assert_eq!(lost.open(&push.body).alert.as_deref(), Some("1 row"));

    insert(&served, 2, paris.user).await;
    owed_until(&store, paris.session, 1).await;
    lock.batch_execute("BEGIN; LOCK TABLE owned IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("lock");
    let push = service.arrived(2).await.remove(1);
    assert_eq!(slow.open(&push.body).alert.as_deref(), Some("fixed"));
    lock.batch_execute("COMMIT").await.expect("unlock");
    owed_until(&store, paris.session, 0).await;
}

/// No text is made while the session is in the foreground.
#[tokio::test]
async fn a_foreground_session_gets_its_server_text_once_it_leaves() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::CREATED, String::new())).await;
    let made = Arc::new(AtomicUsize::new(0));
    let calls = Arc::clone(&made);
    let served = served_push_with(&fixture, Duration::from_millis(200), |builder| {
        builder.alert_text(
            "rows",
            AlertText::new("fixed", move |rows: AlertRows<'_, Row>| {
                calls.fetch_add(1, Ordering::Relaxed);
                listed(rows)
            }),
        )
    })
    .await;
    let device = Device::new();
    let mut berlin =
        Owner::attached(&served, "berlin", device.token(&service.base, "berlin")).await;
    let mut paris = Owner::attached(
        &served,
        "paris",
        Device::new().token(&service.base, "paris"),
    )
    .await;
    berlin.declare("rows", DurableAlert::Server).await;
    paris.declare("rows", DurableAlert::App).await;
    berlin.presence(true).await;

    insert(&served, 1, berlin.user).await;
    // Each later commit's push shows a window of berlin's passed before it.
    insert(&served, 2, paris.user).await;
    service.arrived(1).await;
    insert(&served, 3, paris.user).await;
    service.arrived(2).await;
    assert_eq!(made.load(Ordering::Relaxed), 0);

    berlin.presence(false).await;
    let push = service.arrived(3).await.remove(2);
    assert_eq!(device.open(&push.body).alert.as_deref(), Some("1 row"));
    assert_eq!(made.load(Ordering::Relaxed), 1);
}

/// A declaration asking for a server-made text is refused under a name without one.
#[tokio::test]
async fn a_server_text_nobody_makes_is_refused() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_push_with(&fixture, Duration::from_secs(1), |builder| {
        builder.alert_text("made", AlertText::new("fixed", listed))
    })
    .await;
    let mut berlin = Owner::attached(
        &served,
        "berlin",
        Device::new().token("https://push.connetto.test", "berlin"),
    )
    .await;
    assert_eq!(
        berlin.declared("unmade", DurableAlert::Server).await,
        DurableOutcome::Refused(DurableRefusal::Unsupported)
    );
    berlin.declare("made", DurableAlert::Server).await;
    berlin.declare("unmade", DurableAlert::App).await;
}

/// A change whose window a stopped server lost is pushed by the next one.
#[tokio::test]
async fn a_restart_sends_the_push_a_stopped_server_owed() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let service = Double::new(|_| (StatusCode::CREATED, String::new())).await;
    let served = served_push(&fixture, Duration::from_hours(1)).await;
    let store = store_of(&served);
    let device = Device::new();
    let mut berlin =
        Owner::attached(&served, "berlin", device.token(&service.base, "berlin")).await;
    berlin.declare("rows", DurableAlert::App).await;
    insert(&served, 1, berlin.user).await;
    owed_until(&store, berlin.session, 1).await;
    drop(berlin.client);

    let pool = served.pool.clone();
    drop(served);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    let (builder, provider, keys) = builder_over_owned(&fixture, port).await;
    let builder = builder.push(push_config(Duration::from_millis(200)));
    let _served = serve(pool, listener, builder, (provider, keys)).await;
    let push = service.arrived(1).await.remove(0);
    assert_eq!(device.open(&push.body).instances, ["rows"]);
    owed_until(&store, berlin.session, 0).await;
}
