//! Shared helpers for the R94 builder migration.
//!
//! Every construction site in this suite builds through the client builders.
//! These helpers carry the pieces the sites share, so a test reads as the
//! build it is. The schema is a translated bundle, the identity is a held
//! credential, the durable key lives in a store, and the transport is a
//! dialer the builder owns.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use connetto_client::{
    ClientError, Custody, GateAskFuture, GateAskOutcome, GateMechanism, Grant, HeldCredential,
    MemoryKeyStore, NoGate, SyncSchema, TransportFactory,
};
use connetto_core::ReplicaKey;
use connetto_core::messages::ControlMessage;
use connetto_core::schema::SchemaBundle;
use connetto_core::traits::{IncomingFrame, MaybeSend, ReplicaKeyStore, Transport};
use sqlite_diff_rs::{DiffOps, Insert, PatchSet, SimpleTable, Value};
use tokio::sync::{oneshot, watch};

macro_rules! live_spec {
    ($name:ident, $row:ty, $handle:ty, $query:expr) => {
        #[derive(serde::Serialize, serde::Deserialize)]
        struct $name;

        impl connetto_client::LiveSpec for $name {
            const NAME: &'static str = stringify!($name);
            type Row = $row;
            type Handle = $handle;

            fn query<TransportType>(
                &self,
            ) -> impl connetto_client::Watchable<TransportType, Self::Row, Handle = Self::Handle>
            + use<TransportType>
            where
                TransportType:
                    connetto_core::traits::Transport + connetto_core::traits::MaybeSend + 'static,
                TransportType::Error: core::fmt::Display,
            {
                $query
            }
        }
    };
}

pub(crate) use live_spec;

/// A gate mechanism that stays locked and asks a prompt the test holds.
#[derive(Clone)]
pub struct LockedMechanism {
    open: Arc<AtomicBool>,
    prompts: Arc<watch::Sender<Prompts>>,
}

/// The prompts a [`LockedMechanism`] was asked, published together so a
/// counted prompt is always one the test can resolve.
#[derive(Default)]
struct Prompts {
    asked: u32,
    pending: Vec<oneshot::Sender<GateAskOutcome>>,
}

impl LockedMechanism {
    /// A mechanism that starts locked and has never been asked.
    #[must_use]
    pub fn new() -> Self {
        Self {
            open: Arc::new(AtomicBool::new(false)),
            prompts: Arc::new(watch::Sender::new(Prompts::default())),
        }
    }

    /// Wait until the mechanism was asked `count` times, failing after five
    /// seconds.
    pub async fn until_asked(&self, count: u32) {
        let mut prompts = self.prompts.subscribe();
        tokio::time::timeout(
            Duration::from_secs(5),
            prompts.wait_for(|prompts| prompts.asked >= count),
        )
        .await
        .expect("the mechanism is asked in time")
        .expect("the mechanism outlives the wait");
    }

    /// Resolve the latest pending prompt with the given outcome.
    pub fn resolve(&self, outcome: GateAskOutcome) {
        let mut latest = None;
        self.prompts
            .send_modify(|prompts| latest = prompts.pending.pop());
        latest
            .expect("a prompt is pending")
            .send(outcome)
            .expect("the pump holds the prompt");
    }
}

impl GateMechanism for LockedMechanism {
    fn lock(&self) {
        self.open.store(false, Ordering::Release);
    }

    fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    fn ask(&self) -> GateAskFuture {
        let (tx, rx) = oneshot::channel();
        self.prompts.send_modify(|prompts| {
            prompts.pending.push(tx);
            prompts.asked += 1;
        });
        Box::pin(async move { rx.await.unwrap_or(GateAskOutcome::Dismissed) })
    }
}

/// Construct the shipped policy with the fixture's kind roles.
pub async fn shipped_auth(
    fixture: &connetto_test_harness::Fixture,
    schema: &str,
    policies: &str,
) -> connetto_test_harness::HarnessAuth {
    fixture
        .setup_roles(connetto_test_harness::FIXTURE_ROLES)
        .await;
    connetto_test_harness::HarnessAuth::from_documents(schema, policies, fixture.admin().clone())
}

/// The major line the schema source declares.
const SOURCE: &str = "-- connetto:major 1";

/// A test schema bundle over one raw DDL, no policies, no local tier.
///
/// The schema source is the major line a test writes by hand rather than a
/// translated document, the policy source stays empty, and the version
/// hashes the sources with the DDL the way a real build does.
#[must_use]
pub fn bundle(ddl: &str) -> SyncSchema {
    SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                ddl,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            None::<&str>,
        )
        .expect("the source declares major 1"),
    )
}

/// A translated before trigger with its helper inventory.
pub fn helper_bundle() -> SchemaBundle {
    connetto_test_harness::bundle_sharing(
        connetto_translate::Documents::new(
            "-- connetto:major 1
             CREATE TABLE effects (id INT PRIMARY KEY, label TEXT NOT NULL);
             CREATE FUNCTION stamp_effect() RETURNS TRIGGER LANGUAGE plpgsql AS $$
             BEGIN NEW.label := 'stamped'; RETURN NEW; END $$;
             CREATE TRIGGER effects_stamp BEFORE INSERT OR UPDATE ON effects
             FOR EACH ROW EXECUTE FUNCTION stamp_effect();",
            "",
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ),
        &[],
    )
}

/// A held credential for `user_id`, minting the standard `user:<user_id>` grant.
///
/// The grant the suite's test grant checker resolves to `user_id`, so the
/// credential's caller and the subject it presents agree.
#[must_use]
pub fn held(user_id: &str) -> HeldCredential {
    HeldCredential::new(
        Grant::new(format!(
            "user:{}",
            connetto_test_harness::ids::user(user_id)
        )),
        &connetto_test_harness::ids::user(user_id),
    )
    .expect("a held credential serializes its id")
}

/// A held credential for `user_id` presenting the caller's own grant.
#[must_use]
pub fn held_grant(grant: Grant, user_id: &str) -> HeldCredential {
    HeldCredential::new(grant, &connetto_test_harness::ids::user(user_id))
        .expect("a held credential serializes its id")
}

/// A key store holding the suite's test replica key under the credential's name.
///
/// The durable stage resolves the replica key from the store under the
/// credential's [`replica_name`](HeldCredential::replica_name), so the record
/// the store hands back and the file the build opens agree on the identity.
#[cfg(feature = "native-auth")]
pub async fn key_store(cred: &HeldCredential) -> MemoryKeyStore {
    key_store_with(cred, connetto_core::test_support::replica_key()).await
}

/// A key store holding `key` under the credential's name.
#[cfg(feature = "native-auth")]
pub async fn key_store_with(cred: &HeldCredential, key: ReplicaKey) -> MemoryKeyStore {
    let store = MemoryKeyStore::default();
    store
        .store(cred.replica_name(), &key)
        .await
        .expect("the in-memory store never fails");
    store
}

/// The refusal a one-shot dialer hands back after it has handed out its
/// transport.
#[derive(Debug, thiserror::Error)]
#[error("the one-shot dialer has no second transport")]
pub struct DialExhausted;

/// A dialer that hands out exactly one transport, the one the test attached.
///
/// The builder dials once for `connect_driven` and once for the first
/// `connect_with_pump`, and a build with no reconnect driver never dials again.
pub struct Once<T> {
    transport: Option<T>,
}

impl<T> Once<T> {
    #[must_use]
    pub fn new(transport: T) -> Self {
        Self {
            transport: Some(transport),
        }
    }
}

impl<T: Transport + MaybeSend + 'static> TransportFactory for Once<T> {
    type Transport = T;
    type Error = DialExhausted;

    fn connect(&mut self) -> impl Future<Output = Result<T, DialExhausted>> + MaybeSend {
        std::future::ready(self.transport.take().ok_or(DialExhausted))
    }
}

/// Compressed one-row `orders (id, label)` patchset bytes, the snapshot the
/// scripted servers serve.
#[must_use]
pub fn labelled_order_payload(id: i64) -> Vec<u8> {
    let insert = Insert::<_, String, Vec<u8>>::from(SimpleTable::new(
        "orders",
        &[("id", ""), ("label", "")],
        &[0],
    ))
    .set(0, Value::Integer(id))
    .expect("set id")
    .set(1, Value::Text("seed".to_owned()))
    .expect("set label");
    let patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new().insert(insert);
    zstd::encode_all(patchset.build().as_slice(), 3).expect("compress payload")
}

/// The refusal a dialer that never reaches a server hands back.
#[derive(Debug, thiserror::Error)]
#[error("no server is reachable")]
pub struct Unreachable;

/// A dialer that never reaches a server, so a running client stays offline
/// and keeps redialing.
pub struct NeverDial<T>(core::marker::PhantomData<fn() -> T>);

impl<T> Default for NeverDial<T> {
    fn default() -> Self {
        Self(core::marker::PhantomData)
    }
}

impl<T: Transport + MaybeSend + 'static> TransportFactory for NeverDial<T> {
    type Transport = T;
    type Error = Unreachable;

    fn connect(&mut self) -> impl Future<Output = Result<T, Unreachable>> + MaybeSend {
        std::future::ready(Err(Unreachable))
    }
}

/// A replica-key store that shares its records through every clone.
///
/// The builder's durable stage takes the store by value, and a test that
/// inspects the records afterwards keeps its own clone, so the records sit
/// behind one `Arc` rather than in one owner.
#[derive(Clone, Default)]
pub struct SharedKeys {
    inner: std::sync::Arc<std::sync::Mutex<std::collections::HashMap<String, ReplicaKey>>>,
}

#[expect(
    clippy::unused_async_trait_impl,
    reason = "the trait methods are async and the bodies finish without awaiting"
)]
impl ReplicaKeyStore for SharedKeys {
    type Error = ClientError;

    async fn load(&self, name: &str) -> Result<Option<ReplicaKey>, ClientError> {
        Ok(self
            .inner
            .lock()
            .expect("key store lock")
            .get(name)
            .cloned())
    }

    async fn store(&self, name: &str, key: &ReplicaKey) -> Result<(), ClientError> {
        self.inner
            .lock()
            .expect("key store lock")
            .insert(name.to_owned(), key.clone());
        Ok(())
    }

    async fn clear(&self, name: &str) -> Result<(), ClientError> {
        self.inner.lock().expect("key store lock").remove(name);
        Ok(())
    }

    fn protection(&self) -> Custody {
        Custody::Unverified(NoGate::Unsupported)
    }
}

/// One row of the durable pending queue, read raw because `_connetto_pending`
/// is an internal table the typed schema does not name.
#[derive(diesel::QueryableByName)]
struct PendingRow {
    #[diesel(sql_type = diesel::sql_types::Binary)]
    changeset: Vec<u8>,
}

/// The tables a captured changeset names, read from the durable pending record.
///
/// # Panics
///
/// When the record is absent or does not parse as a changeset.
#[must_use]
pub fn captured_tables(replica: &mut diesel::SqliteConnection, seq: u64) -> Vec<String> {
    use diesel::RunQueryDsl as _;
    use sqlite_diff_rs::ParsedDiffSet;

    // The test sequence is a small counter, so it fits the pending i64 column.
    let seq: i64 = i64::try_from(seq).expect("a test sequence fits an i64");
    let row: PendingRow =
        diesel::sql_query("SELECT changeset FROM _connetto_pending WHERE seq = ?")
            .bind::<diesel::sql_types::BigInt, _>(seq)
            .get_result(replica)
            .expect("the pending record is durable");
    let ParsedDiffSet::Changeset(set) =
        ParsedDiffSet::parse(&row.changeset).expect("a captured changeset parses")
    else {
        panic!("the captured record is not a changeset");
    };
    set.iter().map(|op| op.table().name().to_owned()).collect()
}

/// The operations of the queued entry `seq`, in the order its changeset
/// carries them, each as its kind, its table and its values, an update's as
/// `(old, new)` pairs with an undefined side as `None`.
///
/// # Panics
///
/// When the record is absent or does not parse as a changeset.
#[must_use]
pub fn queued_ops(replica: &mut diesel::SqliteConnection, seq: u64) -> Vec<String> {
    use diesel::RunQueryDsl as _;
    use sqlite_diff_rs::{ChangesetOp, ParsedDiffSet};

    let seq: i64 = i64::try_from(seq).expect("a test sequence fits an i64");
    let row: PendingRow =
        diesel::sql_query("SELECT changeset FROM _connetto_pending WHERE seq = ?")
            .bind::<diesel::sql_types::BigInt, _>(seq)
            .get_result(replica)
            .expect("the pending record is durable");
    let ParsedDiffSet::Changeset(set) =
        ParsedDiffSet::parse(&row.changeset).expect("a queued changeset parses")
    else {
        panic!("the queued record is not a changeset");
    };
    set.iter()
        .map(|op| {
            let table = op.table().name().to_owned();
            match op {
                ChangesetOp::Insert { values, .. } => format!("insert {table} {values:?}"),
                ChangesetOp::Delete { old_values, .. } => {
                    format!("delete {table} {old_values:?}")
                }
                ChangesetOp::Update { values, .. } => format!("update {table} {values:?}"),
            }
        })
        .collect()
}

/// A scripted server or relay that records every control frame the client
/// sends and serves the frames a test queues, idling while none are queued.
#[derive(Clone, Default)]
pub struct Script {
    frames: std::sync::Arc<parking_lot::Mutex<std::collections::VecDeque<IncomingFrame>>>,
    sent: std::sync::Arc<parking_lot::Mutex<Vec<ControlMessage>>>,
    closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Woken at every control frame the client sends.
    sent_wake: std::sync::Arc<tokio::sync::Notify>,
}

/// The scripted socket after a close.
#[derive(Debug, thiserror::Error)]
pub enum Gone {
    #[error("the scripted socket is gone")]
    Closed,
}

impl Script {
    /// Queue `frame` for the client's next receive.
    pub fn say(&self, frame: IncomingFrame) {
        self.frames.lock().push_back(frame);
    }

    /// Drop the wire from the script's side, as a lost socket does.
    pub fn hang_up(&self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
    }

    /// Whether either side closed the wire.
    pub fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Acquire)
    }

    /// The sent control frames `pick` selects, in the order they were sent.
    pub fn sent<T>(&self, pick: impl FnMut(&ControlMessage) -> Option<T>) -> Vec<T> {
        self.sent.lock().iter().filter_map(pick).collect()
    }

    /// The `count`th sent control frame `pick` selects, awaited on the
    /// client's sends.
    pub async fn until_sent<T>(
        &self,
        count: usize,
        mut pick: impl FnMut(&ControlMessage) -> Option<T>,
    ) -> T {
        loop {
            let woken = self.sent_wake.notified();
            let mut woken = std::pin::pin!(woken);
            woken.as_mut().enable();
            if let Some(found) = self.sent(&mut pick).into_iter().nth(count - 1) {
                return found;
            }
            woken.await;
        }
    }

    /// The share-key replacements the client sent.
    pub fn replacements(&self) -> Vec<connetto_core::messages::ReplaceShareKeys> {
        self.sent(|message| match message {
            ControlMessage::ReplaceShareKeys(replacement) => Some(replacement.clone()),
            _ => None,
        })
    }
}

impl Transport for Script {
    type Error = Gone;

    fn send_control(
        &mut self,
        message: ControlMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> {
        self.sent.lock().push(message);
        self.sent_wake.notify_waiters();
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            std::future::ready(Err(Gone::Closed))
        } else {
            std::future::ready(Ok(()))
        }
    }

    fn send_bulk(
        &mut self,
        _message: connetto_core::messages::BulkMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> {
        std::future::ready(Ok(()))
    }

    fn recv(&mut self) -> impl Future<Output = Result<Option<IncomingFrame>, Self::Error>> {
        let frames = std::sync::Arc::clone(&self.frames);
        let closed = std::sync::Arc::clone(&self.closed);
        async move {
            loop {
                if closed.load(std::sync::atomic::Ordering::Acquire) {
                    return Ok(None);
                }
                if let Some(frame) = frames.lock().pop_front() {
                    return Ok(Some(frame));
                }
                tokio::task::yield_now().await;
            }
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> {
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
        std::future::ready(Ok(()))
    }
}

/// The handshake answer a scripted server gives, granting writer number 1.
pub fn handshake_ack() -> IncomingFrame {
    IncomingFrame::Control(ControlMessage::HandshakeAck(
        connetto_core::messages::HandshakeAck {
            connection_id: "script".to_owned(),
            session_token: "script".to_owned(),
            resume_token: "script".to_owned(),
            current_cursor: connetto_core::Cursor::from(Vec::new()),
            schema_version: None,
            sunset_at_secs: None,
            courier: false,
            push: false,
            durable: false,
            initial_credits: 64,
            writer: Some(connetto_core::messages::WriterGrant {
                number: 1,
                frontier: 0,
            }),
        },
    ))
}

/// One `notes` table behind a `visible` view showing the caller's rows and the
/// rows of every share-key subject it holds.
pub fn key_gated_notes() -> SyncSchema {
    SyncSchema::new(
        SchemaBundle::new(
            "-- connetto:major 1",
            "",
            connetto_core::ReplicaCopy::new(
                "CREATE TABLE notes (id INTEGER PRIMARY KEY, owner BLOB, link_namespace_id BLOB, link_id BLOB); \
                 CREATE VIEW visible AS SELECT * FROM notes \
                 WHERE owner = unhex(replace(current_app_user(), '-', '')) \
        OR (link_namespace_id, link_id) IN (SELECT unhex(replace(json_extract(held_link.value, '$.namespace_id'), '-', '')), unhex(replace(json_extract(held_link.value, '$.id'), '-', '')) FROM json_each(current_link_ids()) AS held_link);",
                Vec::<(String, String)>::new(),
                vec!["visible".to_owned()],
            ),
            None::<&str>,
        )
        .expect("the source declares major 1"),
    )
}

/// A document whose `notes` show only the rows of a team some `members` row
/// names, so a read of `notes` reads `members` through the policy.
pub const TEAM_NOTES: &str = "-- connetto:major 1
CREATE TABLE members (
    id BIGINT PRIMARY KEY,
    team_id TEXT NOT NULL
);

ALTER TABLE members ENABLE ROW LEVEL SECURITY;

CREATE POLICY members_select ON members FOR SELECT USING (true);

CREATE POLICY members_insert ON members FOR INSERT WITH CHECK (true);

CREATE TABLE notes (
    id BIGINT PRIMARY KEY,
    team_id TEXT NOT NULL
);

ALTER TABLE notes ENABLE ROW LEVEL SECURITY;

CREATE POLICY notes_select ON notes
    FOR SELECT
    USING (team_id IN (SELECT team_id FROM members));
";

/// [`TEAM_NOTES`] with the `notes` policy reading `members` through a
/// `SECURITY DEFINER` helper, which the replica runs as a statement of its
/// own.
pub const TEAM_NOTES_THROUGH_HELPER: &str = "-- connetto:major 1
CREATE ROLE helper_owner NOLOGIN BYPASSRLS;

CREATE TABLE members (
    id BIGINT PRIMARY KEY,
    team_id TEXT NOT NULL
);

ALTER TABLE members ENABLE ROW LEVEL SECURITY;

CREATE POLICY members_select ON members FOR SELECT USING (true);

CREATE POLICY members_insert ON members FOR INSERT WITH CHECK (true);

CREATE TABLE notes (
    id BIGINT PRIMARY KEY,
    team_id TEXT NOT NULL
);

ALTER TABLE notes ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION member_teams() RETURNS SETOF TEXT
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $$
  SELECT m.team_id FROM public.members m
$$;

ALTER FUNCTION member_teams() OWNER TO helper_owner;

GRANT SELECT ON members TO helper_owner;

CREATE POLICY notes_select ON notes
    FOR SELECT
    USING (team_id IN (SELECT member_teams()));
";

/// The schema the translation of `document` builds.
pub fn translated(document: &str) -> SyncSchema {
    SyncSchema::new(connetto_test_harness::bundle(
        connetto_translate::Documents::new(
            document,
            "",
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ),
    ))
}

/// One `(id, team_id)` row of a [`TEAM_NOTES`] table, as a snapshot inserts it.
pub fn team_row(table: &str, id: i64, team: &str) -> Insert<SimpleTable, String, Vec<u8>> {
    Insert::from(SimpleTable::new(
        table,
        &[("id", ""), ("team_id", "")],
        &[0],
    ))
    .set(0, Value::Integer(id))
    .expect("set id")
    .set(1, Value::Text(team.to_owned()))
    .expect("set team_id")
}

/// The `notes` table of [`TEAM_NOTES`] as an application reads it.
pub mod team {
    diesel::table! {
        notes (id) {
            id -> BigInt,
            team_id -> Text,
        }
    }
}

/// The whole-table subscription a replica of [`TEAM_NOTES`] sends for the
/// table the `notes` policy reads.
pub const MEMBERS: &str = r#"SELECT * FROM "members""#;

/// The bound on awaiting a frame the client sends.
const SENT_BOUND: Duration = Duration::from_secs(10);

/// The `count`th subscription the client sent whose query `pick` accepts.
pub async fn subscription_where(
    script: &Script,
    count: usize,
    pick: impl Fn(&str) -> bool,
) -> String {
    tokio::time::timeout(
        SENT_BOUND,
        script.until_sent(count, |message| match message {
            ControlMessage::Subscribe(subscribe) if pick(&subscribe.spec.query) => {
                Some(subscribe.sub_id.clone())
            }
            _ => None,
        }),
    )
    .await
    .expect("the client sent the subscription in time")
}

/// The `count`th subscription of `query` the client sent.
pub async fn subscription_of(script: &Script, query: &str, count: usize) -> String {
    subscription_where(script, count, |sent| sent == query).await
}

/// Serve subscription `sub_id` a snapshot of `rows`.
pub fn serve(
    script: &Script,
    sub_id: &str,
    rows: impl IntoIterator<Item = Insert<SimpleTable, String, Vec<u8>>>,
) {
    use connetto_core::messages::{BulkMessage, SnapshotBegin, SnapshotEnd, SnapshotPatch};
    let patchset = rows
        .into_iter()
        .fold(
            PatchSet::<SimpleTable, String, Vec<u8>>::new(),
            DiffOps::insert,
        )
        .build();
    script.say(IncomingFrame::Control(ControlMessage::SnapshotBegin(
        SnapshotBegin {
            sub_id: sub_id.to_owned(),
        },
    )));
    script.say(IncomingFrame::Bulk(BulkMessage::SnapshotPatch(
        SnapshotPatch {
            sub_id: sub_id.to_owned(),
            patchset_zstd: zstd::encode_all(patchset.as_slice(), 3).expect("compress"),
        },
    )));
    script.say(IncomingFrame::Control(ControlMessage::SnapshotEnd(
        SnapshotEnd {
            sub_id: sub_id.to_owned(),
            cursor: connetto_core::Cursor::new(vec![1]),
        },
    )));
}

/// Serve a replica of [`TEAM_NOTES`] notes of teams `a` and `b`, then a
/// membership of team `a` alone.
pub fn serve_team(script: &Script, notes: &str, members: &str) {
    serve(
        script,
        notes,
        [team_row("notes", 1, "a"), team_row("notes", 2, "b")],
    );
    serve(script, members, [team_row("members", 1, "a")]);
}

/// A tab mirror of [`key_gated_notes`] attached to a scripted relay that has
/// acknowledged it, its pump running.
pub async fn relay_tab() -> (
    connetto_client::ConnettoClient<Script>,
    Script,
    tokio::task::JoinHandle<()>,
) {
    relay_tab_of(key_gated_notes()).await
}

/// A tab mirror of `schema` attached to a scripted relay that has
/// acknowledged it, its pump running.
pub async fn relay_tab_of(
    schema: SyncSchema,
) -> (
    connetto_client::ConnettoClient<Script>,
    Script,
    tokio::task::JoinHandle<()>,
) {
    scripted_client_of(schema.relay_mirror(), "tab").await
}

/// A client of `schema` named `client_id` attached to a scripted peer that
/// has acknowledged it, its pump running.
pub async fn scripted_client_of(
    schema: SyncSchema,
    client_id: &str,
) -> (
    connetto_client::ConnettoClient<Script>,
    Script,
    tokio::task::JoinHandle<()>,
) {
    let script = Script::default();
    script.say(handshake_ack());
    let mut conn = connetto_client::ClientBuilder::new(schema, NeverDial::<Script>::default())
        .with_client_id(client_id)
        .open_driven()
        .expect("the replica opens");
    conn.attach(script.clone())
        .await
        .expect("the peer acknowledges the client");
    let (client, pump) = connetto_client::ConnettoClient::with_pump(conn);
    (client, script, tokio::spawn(pump))
}

/// Answer subscription `sub_id` with a complete snapshot of one `orders (id,
/// label)` row, `(1, 'seed')`, as a scripted server does.
pub async fn send_seed_snapshot<T: Transport>(server: &mut T, sub_id: &str) {
    use connetto_core::messages::{BulkMessage, SnapshotBegin, SnapshotEnd, SnapshotPatch};
    server
        .send_control(ControlMessage::SnapshotBegin(SnapshotBegin {
            sub_id: sub_id.to_owned(),
        }))
        .await
        .expect("snapshot begin");
    server
        .send_bulk(BulkMessage::SnapshotPatch(SnapshotPatch {
            sub_id: sub_id.to_owned(),
            patchset_zstd: labelled_order_payload(1),
        }))
        .await
        .expect("snapshot patch");
    server
        .send_control(ControlMessage::SnapshotEnd(SnapshotEnd {
            sub_id: sub_id.to_owned(),
            cursor: connetto_core::Cursor::new(vec![1]),
        }))
        .await
        .expect("snapshot end");
}

/// The tables the relay hub hears hold dropped provisional rows.
pub fn dropped_tables<T>(connection: &mut connetto_client::ConnettoConnection<T>) -> Vec<String>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    let mut tables: Vec<String> = connection
        .take_relay_notices()
        .into_iter()
        .filter_map(|notice| match notice {
            connetto_client::RelayNotice::ProvisionalDropped { tables } => Some(tables),
            _ => None,
        })
        .flatten()
        .collect();
    tables.sort();
    tables
}
