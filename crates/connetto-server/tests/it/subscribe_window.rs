//! R28: a change committed while a subscription is still reading its first
//! answer reaches the subscriber.
//!
//! The read is held open by the source until the test releases it, so the
//! change lands inside the subscribe window by construction, never by a race.

use std::collections::BTreeSet;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use connetto_core::Cursor;
use connetto_core::messages::{AggregateChange, BulkMessage, ControlMessage, SqliteValue};
use connetto_core::test_support::TestGrantChecker;
use connetto_core::traits::IncomingFrame;
use connetto_server::{
    ConnettoReadSetup, ManagerBuilder, Materializer, NoConnector, PageSpec, RuntimeWritableCatalog,
    SnapshotEstimate, SnapshotPage, SnapshotSource, pg_write_target,
};
use connetto_test_harness::change_feed::ChangeFeed;
use connetto_test_harness::wire_tables::orders_table;
use connetto_test_harness::{Client, ConnettoDefaults, Fixture, RosterAuth};
use sqlite_diff_rs::{DiffOps, Insert, ParsedDiffSet, PatchSet, PatchsetOp, SimpleTable, Value};
use subql::backend::{Postgres, ScalarFamily, Value as PgValue};
use subql::reexec::{
    AsyncConnector, FailureClass, ReadQuery, RowPage, ScalarRowError, Snapshot as ConnectorRead,
};
use subql::{PgCommitPosition, PgLsn, PgSnapshotFence};
use tokio::sync::Notify;

const PG_DDL: &str =
    "CREATE TABLE orders (id INT PRIMARY KEY, price FLOAT, quantity INT, status TEXT);";

/// How long a frame the test is owed may take before the test fails.
const WAIT: Duration = Duration::from_secs(5);

/// The two signals that hold a read open: the source raises `entered` when
/// the read starts and waits on `release` before answering.
#[derive(Clone, Default)]
struct Gate {
    entered: Arc<Notify>,
    release: Arc<Notify>,
}

impl Gate {
    async fn hold(&self) {
        self.entered.notify_one();
        self.release.notified().await;
    }
}

/// A snapshot answering one order, id 1, once its gate is released.
struct GatedSnapshot(Gate);

impl SnapshotSource for GatedSnapshot {
    type Error = std::convert::Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[PgValue<Postgres>],
        _caller: &connetto_core::Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        Ok(SnapshotEstimate {
            rows: 0.0,
            width: 0,
        })
    }

    async fn snapshot_page(
        &self,
        _select_sql: &str,
        _binds: &[PgValue<Postgres>],
        _caller: &connetto_core::Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        self.0.hold().await;
        let insert = Insert::<_, String, Vec<u8>>::from(orders_table())
            .set(0, Value::Integer(1))
            .expect("set id")
            .set(1, Value::Real(1.0))
            .expect("set price")
            .set(2, Value::Integer(3))
            .expect("set quantity")
            .set(3, Value::Text("seed".to_owned()))
            .expect("set status");
        Ok(SnapshotPage {
            patchset: PatchSet::<SimpleTable, String, Vec<u8>>::new()
                .insert(insert)
                .build(),
            cursor: Cursor::new(Vec::new()),
            next: None,
            filled: false,
            widest_row: 0,
            rows: 0,
            bytes: 0,
        })
    }
}

/// A connector answering an aggregate's seed row from a queue once its gate
/// is released, each answer read before every transaction in the change feed.
#[derive(Clone)]
struct GatedSeed {
    gate: Gate,
    rows: Arc<Mutex<VecDeque<Vec<PgValue<Postgres>>>>>,
}

#[expect(
    clippy::manual_async_fn,
    reason = "the trait names the future type so the Send bound is stated on the signature"
)]
impl AsyncConnector for GatedSeed {
    type AuthContext = ConnettoReadSetup;
    type Error = std::io::Error;
    type Checkpoint = PgCommitPosition;
    type Backend = Postgres;

    fn failure_class(&self, _error: &std::io::Error) -> FailureClass {
        FailureClass::Transient
    }

    fn execute_scalar(
        &self,
        _query: &ReadQuery<'_, Postgres>,
        _kind: ScalarFamily,
        _setup: &ConnettoReadSetup,
    ) -> impl core::future::Future<
        Output = Result<(PgValue<Postgres>, Option<PgSnapshotFence>), std::io::Error>,
    > + Send {
        async { Err(std::io::Error::other("the gated seed serves no scalars")) }
    }

    fn read_page(
        &self,
        _query: &ReadQuery<'_, Postgres>,
        _max_bytes: usize,
        _setup: &ConnettoReadSetup,
    ) -> impl core::future::Future<
        Output = Result<ConnectorRead<RowPage<Postgres>, PgCommitPosition>, std::io::Error>,
    > + Send {
        async { Err(std::io::Error::other("the gated seed serves no pages")) }
    }

    fn execute_scalar_row(
        &self,
        _query: &ReadQuery<'_, Postgres>,
        _kinds: &[ScalarFamily],
        _setup: &ConnettoReadSetup,
    ) -> impl core::future::Future<
        Output = Result<
            (Vec<PgValue<Postgres>>, Option<PgSnapshotFence>),
            ScalarRowError<std::io::Error>,
        >,
    > + Send {
        let next = self.rows.lock().expect("queue poisoned").pop_front();
        let gate = self.gate.clone();
        async move {
            gate.hold().await;
            next.map(|row| (row, PgSnapshotFence::parse("1:1:", PgLsn(1))))
                .ok_or_else(|| {
                    ScalarRowError::Connector(std::io::Error::other("no more canned rows"))
                })
        }
    }
}

/// The order ids a patch inserts or updates.
fn ids(patchset_zstd: &[u8]) -> BTreeSet<i64> {
    let bytes = zstd::decode_all(patchset_zstd).expect("decompress");
    let Ok(ParsedDiffSet::Patchset(set)) = ParsedDiffSet::parse(&bytes) else {
        return BTreeSet::new();
    };
    set.iter()
        .filter_map(|op| match op {
            PatchsetOp::Insert { values, .. } | PatchsetOp::Update { pk: values, .. } => {
                match values.first() {
                    Some(Value::Integer(id)) => Some(*id),
                    _ => None,
                }
            }
            PatchsetOp::Delete { .. } => None,
        })
        .collect()
}

/// The next frame the client is owed.
async fn owed(client: &mut Client, what: &str) -> IncomingFrame {
    tokio::time::timeout(WAIT, client.recv())
        .await
        .unwrap_or_else(|_| panic!("no frame within {WAIT:?} while waiting for {what}"))
        .expect("connection open")
}

/// The count an aggregate frame carries, the whole answer of `SELECT COUNT(*)`.
fn count(frame: &ControlMessage) -> i64 {
    let ControlMessage::AggregateUpdate(update) = frame else {
        panic!("expected an aggregate frame, got {frame:?}");
    };
    let AggregateChange::Replace { rows } = &update.change else {
        panic!("expected the whole answer, got {:?}", update.change);
    };
    let [row] = rows.as_slice() else {
        panic!("expected one row, got {rows:?}");
    };
    let [SqliteValue::Integer(value)] = row.as_slice() else {
        panic!("expected one integer, got {row:?}");
    };
    *value
}

/// A row committed while its subscription's snapshot is still being read
/// reaches the subscriber behind the snapshot, though the snapshot was taken
/// before the row existed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_committed_during_the_snapshot_reaches_the_subscriber() {
    let fixture = Fixture::acquire().await;
    let gate = Gate::default();
    let manager = ManagerBuilder::new(
        Materializer::builder(PG_DDL)
            .build()
            .expect("build materializer"),
        GatedSnapshot(gate.clone()),
        RosterAuth::granting("window", crate::served_tables(PG_DDL)),
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
            .expect("build write target"),
    )
    .build();
    let mut client =
        super::loopback_session::connect(|transport| Arc::clone(&manager).serve(transport));
    client
        .handshake_with(
            "window",
            &format!("user:{}", connetto_test_harness::ids::user("window")),
        )
        .await;
    client
        .subscribe("orders", "SELECT * FROM orders WHERE quantity > 0")
        .await;

    gate.entered.notified().await;
    let mut feed = ChangeFeed::default();
    let orders = feed.table("orders", &["id"]);
    manager
        .dispatch_event(&feed.one(orders.insert(&[
            ("id", "7"),
            ("price", "9.5"),
            ("quantity", "5"),
            ("status", "paid"),
        ])))
        .await
        .expect("dispatch inside the window");
    gate.release.notify_one();

    let mut replica = BTreeSet::new();
    let mut ended = false;
    while !(ended && replica.contains(&7)) {
        match owed(&mut client, "the row committed during the snapshot").await {
            IncomingFrame::Bulk(BulkMessage::SnapshotPatch(patch)) if patch.sub_id == "orders" => {
                replica.extend(ids(&patch.patchset_zstd));
            }
            IncomingFrame::Bulk(BulkMessage::LivePatch(patch)) if patch.sub_id == "orders" => {
                replica.extend(ids(&patch.patchset_zstd));
            }
            IncomingFrame::Control(ControlMessage::SnapshotEnd(end)) if end.sub_id == "orders" => {
                ended = true;
            }
            _ => {}
        }
    }
    assert_eq!(replica, BTreeSet::from([1, 7]));
}

/// A change dispatched while an aggregate is reading its seed is counted in
/// the first answer the subscriber sees, and the count stays true after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_during_an_aggregate_bootstrap_is_counted() {
    let fixture = Fixture::acquire().await;
    // The seed counts the table as it stood before the contested insert.
    let connector = GatedSeed {
        gate: Gate::default(),
        rows: Arc::new(Mutex::new(VecDeque::from([vec![PgValue::Int(0)]]))),
    };
    let gate = connector.gate.clone();
    let manager = ManagerBuilder::new(
        Materializer::builder(PG_DDL)
            .with_write_catalog(RuntimeWritableCatalog::default())
            .with_read_connector(connector.clone())
            .build()
            .expect("build materializer"),
        GatedSnapshot(Gate::default()),
        // A count is global, so the policy never sees it.
        RosterAuth::granting_nobody(crate::served_tables(PG_DDL)),
        Arc::new(TestGrantChecker),
        connector,
        pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
            .expect("build write target"),
    )
    .build();
    let mut client =
        super::loopback_session::connect(|transport| Arc::clone(&manager).serve(transport));
    client
        .handshake_with(
            "counter",
            &format!("user:{}", connetto_test_harness::ids::user("counter")),
        )
        .await;
    client
        .subscribe("count", "SELECT COUNT(*) FROM orders")
        .await;

    gate.entered.notified().await;
    let mut feed = ChangeFeed::default();
    let orders = feed.table("orders", &["id"]);
    manager
        .dispatch_event(&feed.one(orders.insert(&[
            ("id", "1"),
            ("price", "1.0"),
            ("quantity", "10"),
            ("status", "x"),
        ])))
        .await
        .expect("dispatch inside the window");
    gate.release.notify_one();

    client.expect_aggregate_columns("count").await;
    assert_eq!(
        count(&client.next_control().await),
        1,
        "the first answer counts the change dispatched during the seed read",
    );

    manager
        .dispatch_event(&feed.one(orders.insert(&[
            ("id", "2"),
            ("price", "1.0"),
            ("quantity", "20"),
            ("status", "y"),
        ])))
        .await
        .expect("dispatch after the window");
    assert_eq!(count(&client.next_control().await), 2);
}
