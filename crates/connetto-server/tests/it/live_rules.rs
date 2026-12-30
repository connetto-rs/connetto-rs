//! Live authorization changes through the production server against Docker services.

use std::collections::BTreeSet;
use std::time::Duration;

use connetto_core::messages::{
    AckCredits, BulkMessage, ControlMessage, FullResyncReason, Grant, Handshake, Subscribe,
    SubscriptionShape, SubscriptionSpec,
};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Cursor, PROTOCOL_VERSION};
use connetto_server::builder::{Database, OidcProvider, ServerBuilder, TokenKeys};
use connetto_server::{OidcProviderConfig, RuntimeWritableCatalog, WebSocketTransport};
use connetto_test_harness::server_fixture::{
    PG_DDL, PG_SERIAL, exec, mint_token, reset_fixture, served_major, signing_keys, with_user_url,
};
use connetto_test_harness::{
    FIXTURE_READER, FIXTURE_ROLES, Fixture, MOCK_OAUTH_CLIENT_ID, MOCK_OAUTH_CLIENT_SECRET,
    MOCK_OAUTH_PROVIDER, MockOauth, PUBLICATION, SLOT, provision_cap_policies,
};
use sqlite_diff_rs::{ParsedDiffSet, PatchsetOp, Value};
use tempfile::TempDir;
use tokio::net::{TcpListener, TcpStream};

use super::lifecycle::{BOUND, admin_pool, next_control, wait_ready};

pub(super) const KEEP_DDL: &str =
    "CREATE TABLE keep (id INT PRIMARY KEY, body TEXT, order_id INT);";
const POLICY: &str = "ALTER TABLE orders ENABLE ROW LEVEL SECURITY;\n\
    CREATE POLICY orders_live ON orders USING (quantity > 0);";
const HELPER: &str = "CREATE OR REPLACE FUNCTION public.live_rule(quantity integer) \
    RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT quantity > 0';";
/// Core revokes the default `EXECUTE` on new functions, so the helper is granted as a deployment grants it.
const HELPER_GRANT: &str = "GRANT EXECUTE ON FUNCTION public.live_rule(integer) TO PUBLIC;";
const TIGHTEN: &str = "ALTER POLICY orders_live ON orders USING (quantity > 1)";
const TIGHTEN_HELPER: &str = "CREATE OR REPLACE FUNCTION public.live_rule(quantity integer) \
    RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT quantity > 1';";

/// The policies document the server is given, with the rule written inline or through the helper.
pub(super) fn policies(helper: bool) -> String {
    if helper {
        format!(
            "{HELPER}\n{HELPER_GRANT}\nALTER TABLE orders ENABLE ROW LEVEL SECURITY;\n\
            CREATE POLICY orders_live ON orders USING (public.live_rule(quantity));"
        )
    } else {
        POLICY.to_owned()
    }
}

pub(super) type Client = WebSocketTransport<TcpStream>;

pub(super) struct Running {
    address: String,
    token: String,
    user: rosetta_uuid::Uuid,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<Result<(), connetto_server::builder::ServeError>>,
    _identity_provider: MockOauth,
    _keys: TempDir,
}

impl Running {
    /// A server reconciling every `interval` when set, else only on stream messages and marker calls.
    pub(super) async fn start(fixture: &Fixture, interval: Option<Duration>, helper: bool) -> Self {
        Self::start_over(fixture, interval, helper, FIXTURE_ROLES).await
    }

    /// A server whose kinds' client copies are translated from `roles`.
    pub(super) async fn start_with_roles(fixture: &Fixture, roles: &str) -> Self {
        Self::start_over(fixture, None, false, roles).await
    }

    async fn start_over(
        fixture: &Fixture,
        interval: Option<Duration>,
        helper: bool,
        roles: &str,
    ) -> Self {
        Self::start_serving(
            fixture,
            interval,
            connetto_translate::Documents::new(
                &format!("{PG_DDL}\n{KEEP_DDL}"),
                &policies(helper),
                roles,
                FIXTURE_READER,
            ),
            &["orders", "keep"],
        )
        .await
    }

    /// A server of `documents` taking writes to the tables `writable`.
    pub(super) async fn start_serving(
        fixture: &Fixture,
        interval: Option<Duration>,
        documents: connetto_translate::Documents<'_>,
        writable: &[&str],
    ) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
        let address = listener.local_addr().expect("address").to_string();
        let base = format!("http://{address}");
        let identity_provider = MockOauth::start().await;
        let keys = TempDir::new().expect("key directory");
        let (private, public) = signing_keys(&keys);
        let mut builder = ServerBuilder::new(
            Database::new(
                fixture.admin_url().to_owned(),
                with_user_url(fixture.admin_url(), "app_reader", "app_reader"),
            ),
            connetto_test_harness::artifact::<connetto_test_harness::ConnettoDefaults>(documents)
                .expect("the documents translate"),
            TokenKeys::from_pem(
                std::fs::read(private).expect("private key"),
                std::fs::read(public).expect("public key"),
            ),
        )
        .auth_hooks(std::sync::Arc::new(connetto_server::DefaultAuthHooks))
        .slot(SLOT)
        .publication(PUBLICATION)
        .writable(
            writable
                .iter()
                .fold(RuntimeWritableCatalog::builder(), |catalog, table| {
                    catalog.writable(*table)
                })
                .build(),
        )
        .oidc_providers(vec![OidcProvider::Generic(
            OidcProviderConfig::new(
                MOCK_OAUTH_PROVIDER,
                MOCK_OAUTH_CLIENT_ID,
                identity_provider.issuer().to_owned(),
                format!("{base}/auth/callback"),
            )
            .with_client_secret(Some(MOCK_OAUTH_CLIENT_SECRET.to_owned())),
        )]);
        if let Some(certificate) = identity_provider.root_certificate() {
            builder = builder.identity_provider_root_certificate(certificate.to_vec());
        }
        let builder = match interval {
            Some(every) => builder.drift_reconciliation(every),
            None => builder,
        };
        let (shutdown, signal) = tokio::sync::oneshot::channel();
        let mut task = tokio::spawn(async move {
            builder
                .serve(listener, async move {
                    let _ = signal.await;
                })
                .await
        });
        tokio::select! {
            () = wait_ready(&base) => {}
            stopped = &mut task => panic!("the server stopped before serving: {stopped:?}"),
        }
        let (token, user) = mint_token(&base).await;
        Self {
            address,
            token,
            user,
            shutdown: Some(shutdown),
            task,
            _identity_provider: identity_provider,
            _keys: keys,
        }
    }

    /// The `host:port` the server listens on.
    pub(super) fn address(&self) -> &str {
        &self.address
    }

    /// The run's login grant and the user it signs in.
    pub(super) const fn login(&self) -> (&str, &rosetta_uuid::Uuid) {
        (self.token.as_str(), &self.user)
    }

    async fn connect(&self, identity: &str, cursor: Option<Cursor>) -> Client {
        self.connect_as(identity, Some(&self.token), cursor).await
    }

    /// A connection holding no login, so it acts as the anonymous kind.
    pub(super) async fn connect_anonymous(&self, identity: &str) -> Client {
        self.connect_as(identity, None, None).await
    }

    /// A signed-in connection carrying the run's token that resumes from `cursor`.
    pub(super) async fn connect_signed_in_from(&self, identity: &str, cursor: Cursor) -> Client {
        self.connect(identity, Some(cursor)).await
    }

    /// A signed-in connection carrying the run's token.
    pub(super) async fn connect_signed_in(&self, identity: &str) -> Client {
        self.connect(identity, None).await
    }

    async fn connect_as(
        &self,
        identity: &str,
        token: Option<&str>,
        cursor: Option<Cursor>,
    ) -> Client {
        tokio::time::timeout(BOUND, async {
            let stream = TcpStream::connect(&self.address).await.expect("connect");
            let mut client =
                WebSocketTransport::connect(&format!("ws://{}/sync", self.address), stream)
                    .await
                    .expect("websocket");
            let mut handshake =
                Handshake::new(PROTOCOL_VERSION, identity).with_major(served_major());
            if let Some(token) = token {
                handshake = handshake.with_grant(Grant::new(token));
            }
            if let Some(cursor) = cursor {
                handshake = handshake
                    .with_cursor(cursor)
                    .with_cursor_subjects(core::iter::empty::<connetto_core::auth::ShareLinkKey>());
            }
            client
                .send_control(ControlMessage::Handshake(handshake))
                .await
                .expect("handshake");
            assert!(matches!(
                next_control(&mut client).await,
                ControlMessage::Challenge(_)
            ));
            assert!(matches!(
                next_control(&mut client).await,
                ControlMessage::HandshakeAck(_)
            ));
            client
        })
        .await
        .expect("bounded connection")
    }

    pub(super) async fn stop(mut self) {
        self.shutdown
            .take()
            .expect("shutdown sender")
            .send(())
            .expect("shutdown");
        tokio::time::timeout(BOUND, &mut self.task)
            .await
            .expect("bounded shutdown")
            .expect("server task")
            .expect("clean shutdown");
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub(super) async fn setup(fixture: &Fixture, helper: bool) {
    let pool = admin_pool(fixture).await;
    reset_fixture(&pool, fixture).await;
    for statement in [
        "DROP TABLE IF EXISTS keep CASCADE",
        KEEP_DDL,
        "GRANT SELECT, INSERT, UPDATE, DELETE ON keep \
         TO app_reader, anon, authenticated, bot_installation, bot, delegated",
        "INSERT INTO keep VALUES (1, 'sibling')",
        "UPDATE orders SET quantity = 1 WHERE id = 1",
        "INSERT INTO orders VALUES (2, 1.0, 2, 'visible')",
        "ALTER TABLE orders ENABLE ROW LEVEL SECURITY",
        "CREATE POLICY orders_live ON orders USING (quantity > 0)",
    ] {
        exec(&pool, statement).await;
    }
    if helper {
        exec(&pool, HELPER).await;
        exec(&pool, HELPER_GRANT).await;
        exec(
            &pool,
            "ALTER POLICY orders_live ON orders USING (public.live_rule(quantity))",
        )
        .await;
    }
    // Generated from the served documents, the caps leave `orders` no open policy beside its own rule.
    provision_cap_policies(&pool, &format!("{PG_DDL}\n{KEEP_DDL}"), &policies(helper)).await;
    fixture.start_replication(&["orders", "keep"]).await;
    fixture.provision_auth_tables().await;
}

pub(super) async fn subscribe(client: &mut Client, subscription: &str, table: &str) {
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: subscription.to_owned(),
            spec: SubscriptionSpec::new(format!("SELECT * FROM {table}")),
        }))
        .await
        .expect("subscribe");
}

fn inserted_ids(bytes: &[u8]) -> BTreeSet<i64> {
    let decoded = zstd::decode_all(bytes).expect("decompress patch");
    let ParsedDiffSet::Patchset(patchset) = ParsedDiffSet::parse(&decoded).expect("parse patch")
    else {
        panic!("expected patchset");
    };
    patchset
        .iter()
        .filter_map(|operation| match operation {
            PatchsetOp::Insert { values, .. } => match values.first() {
                Some(Value::Integer(identity)) => Some(*identity),
                other => panic!("unexpected key {other:?}"),
            },
            PatchsetOp::Delete { .. } | PatchsetOp::Update { .. } => None,
        })
        .collect()
}

pub(super) async fn snapshot(client: &mut Client, subscription: &str) -> (BTreeSet<i64>, Cursor) {
    let (patches, cursor) = snapshot_patches(client, subscription).await;
    (
        patches
            .iter()
            .flat_map(|patch| inserted_ids(patch))
            .collect(),
        cursor,
    )
}

/// Every compressed patch of the snapshot `client` receives for `subscription`, and its cursor.
pub(super) async fn snapshot_patches(
    client: &mut Client,
    subscription: &str,
) -> (Vec<Vec<u8>>, Cursor) {
    tokio::time::timeout(BOUND, async {
        let begin = match next_control(client).await {
            ControlMessage::SnapshotBegin(begin) => begin,
            other => panic!("expected snapshot begin, got {other:?}"),
        };
        assert_eq!(begin.sub_id, subscription);
        let mut patches = Vec::new();
        loop {
            match client
                .recv()
                .await
                .expect("receive")
                .expect("open transport")
            {
                IncomingFrame::Bulk(BulkMessage::SnapshotPatch(patch)) => {
                    assert_eq!(patch.sub_id, subscription);
                    patches.push(patch.patchset_zstd);
                    client
                        .send_control(ControlMessage::AckCredits(AckCredits { credits: 1 }))
                        .await
                        .expect("credits");
                }
                IncomingFrame::Control(ControlMessage::SnapshotEnd(end)) => {
                    assert_eq!(end.sub_id, subscription);
                    return (patches, end.cursor);
                }
                other => panic!("unexpected snapshot frame {other:?}"),
            }
        }
    })
    .await
    .expect("bounded snapshot")
}

pub(super) async fn replacement(client: &mut Client, subscription: &str) -> BTreeSet<i64> {
    let ControlMessage::FullResyncRequired(resync) = next_control(client).await else {
        panic!("expected authorization replacement");
    };
    assert_eq!(resync.sub_id, subscription);
    assert_eq!(resync.reason, FullResyncReason::AuthorizationChange);
    snapshot(client, subscription).await.0
}

/// Subscribe to `orders` and wait for a change the stream delivers, so the test's next change
/// meets a server past its connect. Answers the cursor of that delivered change.
async fn initial(fixture: &Fixture, server: &Running, identity: &str) -> (Client, Cursor) {
    let mut client = server.connect(identity, None).await;
    subscribe(&mut client, "orders", "orders").await;
    let (identities, _) = snapshot(&mut client, "orders").await;
    assert_eq!(identities, BTreeSet::from([1, 2]));
    fixture
        .exec("UPDATE orders SET price = price + 1 WHERE id = 2")
        .await;
    let cursor = tokio::time::timeout(BOUND, async {
        loop {
            match client
                .recv()
                .await
                .expect("receive")
                .expect("open transport")
            {
                IncomingFrame::Bulk(BulkMessage::LivePatch(patch)) => {
                    assert_eq!(patch.sub_id, "orders");
                    return patch.cursor;
                }
                IncomingFrame::Control(ControlMessage::RevocationUpdate(_)) => {}
                other => panic!("unexpected streaming frame {other:?}"),
            }
        }
    })
    .await
    .expect("the stream delivers a change");
    (client, cursor)
}

async fn live_after_change(client: &mut Client) {
    tokio::time::timeout(BOUND, async {
        loop {
            match client
                .recv()
                .await
                .expect("receive")
                .expect("open transport")
            {
                IncomingFrame::Bulk(BulkMessage::LivePatch(patch)) => {
                    assert_eq!(patch.sub_id, "orders");
                    let identities = inserted_ids(&patch.patchset_zstd);
                    assert!(!identities.contains(&3), "the new policy hides order 3");
                    if identities.contains(&4) {
                        return;
                    }
                }
                IncomingFrame::Control(ControlMessage::RevocationUpdate(_)) => {}
                other => panic!("unexpected live frame {other:?}"),
            }
        }
    })
    .await
    .expect("visible order follows the hidden order");
}

#[tokio::test]
async fn policy_tightening_replaces_rows_and_judges_later_events_under_new_rules() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = Running::start(&fixture, None, false).await;
    let (mut client, _) = initial(&fixture, &server, "policy-live").await;
    fixture.exec(TIGHTEN).await;
    fixture
        .exec("UPDATE orders SET status = 'changed' WHERE id = 2")
        .await;
    assert_eq!(
        replacement(&mut client, "orders").await,
        BTreeSet::from([2])
    );
    fixture
        .exec("INSERT INTO orders VALUES (3, 1.0, 1, 'hidden')")
        .await;
    fixture
        .exec("INSERT INTO orders VALUES (4, 1.0, 2, 'visible')")
        .await;
    live_after_change(&mut client).await;
    drop(client);
    server.stop().await;
}

/// The whole answer the next aggregate frame of the scalar `count` subscription carries.
async fn count(client: &mut Client) -> i64 {
    let ControlMessage::AggregateUpdate(update) = next_control(client).await else {
        panic!("expected an aggregate answer");
    };
    assert_eq!(update.sub_id, "count");
    super::reexec::integer(&update)
}

/// A computed subscription is answered afresh under the followed rules, since its
/// maintained answer was folded under the rules they replaced.
#[tokio::test]
async fn policy_tightening_answers_a_computed_subscription_again_under_new_rules() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = Running::start(&fixture, None, false).await;
    let mut client = server.connect("policy-count", None).await;
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: "count".to_owned(),
            spec: SubscriptionSpec::new("SELECT COUNT(*) FROM orders")
                .with_shape(SubscriptionShape::Scalar),
        }))
        .await
        .expect("subscribe");
    assert!(matches!(
        next_control(&mut client).await,
        ControlMessage::AggregateColumns(_)
    ));
    assert_eq!(count(&mut client).await, 2);
    // A change the stream delivers puts the server past its connect before the rules change.
    fixture
        .exec("INSERT INTO orders VALUES (3, 1.0, 2, 'visible')")
        .await;
    assert_eq!(count(&mut client).await, 3);
    fixture.exec(TIGHTEN).await;
    fixture
        .exec("UPDATE orders SET status = 'changed' WHERE id = 2")
        .await;
    let resync = tokio::time::timeout(BOUND, async {
        loop {
            match next_control(&mut client).await {
                ControlMessage::FullResyncRequired(resync) => return resync,
                ControlMessage::AggregateUpdate(_) | ControlMessage::RevocationUpdate(_) => {}
                other => panic!("unexpected frame ahead of the new answer {other:?}"),
            }
        }
    })
    .await
    .expect("the follow retires the computed subscription");
    assert_eq!(resync.sub_id, "count");
    assert_eq!(resync.reason, FullResyncReason::AuthorizationChange);
    assert!(matches!(
        next_control(&mut client).await,
        ControlMessage::AggregateColumns(_)
    ));
    assert_eq!(
        count(&mut client).await,
        2,
        "order 1 holds one item, which the tightened rule hides"
    );
    drop(client);
    server.stop().await;
}

#[tokio::test]
async fn helper_marker_follows_the_committed_change_before_later_rows() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_test_writer()
        .try_init();
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, true).await;
    let server = Running::start(&fixture, None, true).await;
    let (mut client, _) = initial(&fixture, &server, "helper-marker").await;
    fixture
        .exec(&format!(
            "BEGIN; {TIGHTEN_HELPER} SELECT public.connetto_mark_policy_changes(); COMMIT;"
        ))
        .await;
    assert_eq!(
        replacement(&mut client, "orders").await,
        BTreeSet::from([2])
    );
    fixture
        .exec("INSERT INTO orders VALUES (3, 1.0, 1, 'hidden')")
        .await;
    fixture
        .exec("INSERT INTO orders VALUES (4, 1.0, 2, 'visible')")
        .await;
    live_after_change(&mut client).await;
    drop(client);
    server.stop().await;
}

#[tokio::test]
async fn reconciliation_finds_a_helper_change_without_a_marker_event() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, true).await;
    let server = Running::start(&fixture, Some(Duration::from_secs(1)), true).await;
    let (mut client, _) = initial(&fixture, &server, "helper-interval").await;
    fixture.exec(TIGHTEN_HELPER).await;
    assert_eq!(
        replacement(&mut client, "orders").await,
        BTreeSet::from([2])
    );
    drop(client);
    server.stop().await;
}

/// The ids the next live patch of `subscription` inserts, passing over
/// revocation updates.
pub(super) async fn next_live_patch(client: &mut Client, subscription: &str) -> BTreeSet<i64> {
    inserted_ids(&next_live_payload(client, subscription).await)
}

/// The compressed patchset of the next live patch of `subscription`, passing
/// over revocation updates.
pub(super) async fn next_live_payload(client: &mut Client, subscription: &str) -> Vec<u8> {
    let (sub_id, patch) = next_live_bytes(client).await;
    assert_eq!(sub_id, subscription);
    patch
}

/// The subscription and the compressed patch of the next live patch `client` receives.
pub(super) async fn next_live_bytes(client: &mut Client) -> (String, Vec<u8>) {
    tokio::time::timeout(BOUND, async {
        loop {
            match client
                .recv()
                .await
                .expect("receive")
                .expect("open transport")
            {
                IncomingFrame::Bulk(BulkMessage::LivePatch(patch)) => {
                    return (patch.sub_id, patch.patchset_zstd);
                }
                IncomingFrame::Control(ControlMessage::RevocationUpdate(_)) => {}
                other => panic!("unexpected live frame {other:?}"),
            }
        }
    })
    .await
    .expect("a live patch arrives")
}

#[tokio::test]
async fn offline_client_resyncs_after_a_runtime_rules_change() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = Running::start(&fixture, None, false).await;
    let (offline, cursor) = initial(&fixture, &server, "offline-runtime").await;
    drop(offline);
    let (mut observer, _) = initial(&fixture, &server, "runtime-observer").await;
    fixture.exec(TIGHTEN).await;
    fixture
        .exec("UPDATE orders SET status = 'changed' WHERE id = 2")
        .await;
    assert_eq!(
        replacement(&mut observer, "orders").await,
        BTreeSet::from([2])
    );
    let mut resumed = server.connect("offline-runtime", Some(cursor)).await;
    subscribe(&mut resumed, "orders", "orders").await;
    assert_eq!(
        replacement(&mut resumed, "orders").await,
        BTreeSet::from([2])
    );
    drop((resumed, observer));
    server.stop().await;
}

#[tokio::test]
async fn offline_client_resyncs_when_rules_change_between_processes() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = Running::start(&fixture, None, false).await;
    let (offline, cursor) = initial(&fixture, &server, "offline-restart").await;
    drop(offline);
    server.stop().await;
    fixture.exec(TIGHTEN).await;
    let restarted = Running::start(&fixture, None, false).await;
    let mut resumed = restarted.connect("offline-restart", Some(cursor)).await;
    subscribe(&mut resumed, "orders", "orders").await;
    assert_eq!(
        replacement(&mut resumed, "orders").await,
        BTreeSet::from([2])
    );
    drop(resumed);
    restarted.stop().await;
}

async fn expect_fact_movement(
    client: &mut Client,
    mut visible: BTreeSet<i64>,
    expected: &BTreeSet<i64>,
) {
    tokio::time::timeout(BOUND, async {
        loop {
            match client
                .recv()
                .await
                .expect("receive")
                .expect("open transport")
            {
                IncomingFrame::Control(ControlMessage::FullResyncRequired(resync)) => {
                    assert_eq!(resync.sub_id, "orders");
                    assert_eq!(resync.reason, FullResyncReason::AuthorizationChange);
                    visible = snapshot(client, "orders").await.0;
                }
                IncomingFrame::Bulk(BulkMessage::LivePatch(patch)) => {
                    assert_eq!(patch.sub_id, "orders");
                    let decoded =
                        zstd::decode_all(patch.patchset_zstd.as_slice()).expect("decompress");
                    let ParsedDiffSet::Patchset(patchset) =
                        ParsedDiffSet::parse(&decoded).expect("patch")
                    else {
                        panic!("expected patchset");
                    };
                    for operation in patchset.iter() {
                        match operation {
                            PatchsetOp::Insert { values, .. } => {
                                let Some(Value::Integer(identity)) = values.first() else {
                                    panic!("integer key");
                                };
                                visible.insert(*identity);
                            }
                            PatchsetOp::Delete { pk, .. } => {
                                let Some(Value::Integer(identity)) = pk.first() else {
                                    panic!("integer key");
                                };
                                visible.remove(identity);
                            }
                            PatchsetOp::Update { .. } => {}
                        }
                    }
                }
                IncomingFrame::Control(ControlMessage::RevocationUpdate(_)) => {}
                other => panic!("unexpected fact movement frame {other:?}"),
            }
            if &visible == expected {
                return;
            }
        }
    })
    .await
    .expect("live-only column changes subscriber visibility");
}

#[tokio::test]
async fn live_only_non_key_column_moves_database_queried_facts_and_subscriber_rows() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = Running::start(&fixture, None, false).await;
    let (mut client, _) = initial(&fixture, &server, "live-column").await;
    let user = server.user;
    fixture.exec("ALTER TABLE keep ADD COLUMN note TEXT").await;
    fixture
        .exec(&format!(
            "UPDATE keep SET body = '{user}', order_id = 1, note = 'OK' WHERE id = 1"
        ))
        .await;
    fixture
        .exec(&format!(
            "INSERT INTO keep (id, body, order_id, note) VALUES (2, '{user}', 2, 'no')"
        ))
        .await;
    // `lower` is evaluated only by SQL, so the server reads the live-only `note` by querying.
    fixture
        .exec(
            "ALTER POLICY orders_live ON orders USING (EXISTS (SELECT 1 FROM keep \
        WHERE keep.order_id = orders.id AND keep.body = current_setting('app.user_id', true) \
        AND lower(keep.note) = 'ok'))",
        )
        .await;
    fixture
        .exec("UPDATE orders SET status = 'joined' WHERE id = 2")
        .await;
    assert_eq!(
        replacement(&mut client, "orders").await,
        BTreeSet::from([1])
    );
    fixture
        .exec("UPDATE keep SET note = CASE WHEN id = 1 THEN 'no' ELSE 'Ok' END")
        .await;
    expect_fact_movement(&mut client, BTreeSet::from([1]), &BTreeSet::from([2])).await;
    drop(client);
    server.stop().await;
}
