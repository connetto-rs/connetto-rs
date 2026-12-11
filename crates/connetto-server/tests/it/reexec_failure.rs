//! R89 and R106 read-failure classification end-to-end tests.
//!
//! Needs Docker.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use connetto_core::messages::{ControlMessage, PauseCause, SUBSCRIPTION_REFUSED};
use connetto_core::test_support::TestGrantChecker;
use connetto_server::{
    AbuseConfig, ManagerBuilder, Materializer, PgReadConnector, PgSnapshotSource, ReconnectEvent,
    RequestGuard, RuntimeWritableCatalog, SessionManager, ThrottleConfig, TierLimits,
    pg_write_target,
};
use connetto_test_harness::{Client, ConnettoDefaults, Fixture, RosterAuth, committed_at};
use diesel::prelude::{ExpressionMethods, QueryDsl};
use diesel::{delete, sql_query};
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::bb8::Pool;
use subql::{CdcSource, PgChangeEvent, PgCommit, PgCommitPosition, PgSqliteEmuSource, SourceItem};
use tracing::Instrument;

use crate::one_event::OneEvent;

const DDL: &str = "CREATE TABLE counts (id INT PRIMARY KEY, n INT)";

type Manager = SessionManager<PgSnapshotSource, RosterAuth, ConnettoDefaults, PgReadConnector>;

fn connect_to(manager: &Arc<Manager>) -> Client {
    super::loopback_session::connect(|end| Arc::clone(manager).serve(end))
}

fn guard(seed: Duration, triggered: Duration) -> Arc<RequestGuard> {
    Arc::new(RequestGuard::new(
        ThrottleConfig::default()
            .with_identified(TierLimits::identified().with_read_timeout(seed))
            .with_reexec_timeout(triggered),
        AbuseConfig::default(),
    ))
}

fn full_manager(
    connector_pool: Pool<AsyncPgConnection>,
    catalog_ddl: &str,
    schema_ddl: &str,
    auth: RosterAuth,
    guard: Arc<RequestGuard>,
    snapshot_pool: Pool<AsyncPgConnection>,
    write_pool: Pool<AsyncPgConnection>,
) -> Arc<Manager> {
    ManagerBuilder::new(
        Materializer::builder(catalog_ddl)
            .with_write_catalog(RuntimeWritableCatalog::default())
            .with_read_connector(PgReadConnector::with_session_setup(connector_pool.clone()))
            .build()
            .expect("build materializer"),
        PgSnapshotSource::from_ddl(snapshot_pool, schema_ddl).expect("snapshot source"),
        auth,
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(connector_pool),
        pg_write_target::<ConnettoDefaults>(write_pool, schema_ddl).expect("build write target"),
    )
    .with_guard(guard)
    .build()
}

/// The emulated source as the ingest loop's feed, which no registration captures through.
struct Emu(PgSqliteEmuSource);

scripted_feed!(Emu);

impl CdcSource for Emu {
    type Commit = PgCommit;
    type Event = PgChangeEvent;
    type Relation = <PgSqliteEmuSource as CdcSource>::Relation;
    type Error = <PgSqliteEmuSource as CdcSource>::Error;

    fn next_item(
        &mut self,
    ) -> impl Future<Output = Result<Option<subql::SourceItemOf<Self>>, Self::Error>> + Send {
        self.0.next_item()
    }

    fn ack(
        &mut self,
        upto: PgCommitPosition,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.0.ack(upto)
    }
}

/// The ingest loop on its own task, with the reconnect events it reported.
struct WatchedIngest {
    task: tokio::task::JoinHandle<()>,
    read_retrying: Arc<AtomicBool>,
    stream_retry: Arc<AtomicBool>,
    gave_up: Arc<AtomicBool>,
}

impl WatchedIngest {
    fn spawn<Src>(manager: &Arc<Manager>, mut source: Src) -> Self
    where
        Src: connetto_server::durable::AlignedFeed + 'static,
        Src::Relation: connetto_server::drift::StreamSignal,
        Src::Error: core::fmt::Display,
    {
        let read_retrying = Arc::new(AtomicBool::new(false));
        let stream_retry = Arc::new(AtomicBool::new(false));
        let gave_up = Arc::new(AtomicBool::new(false));
        let flags = (
            Arc::clone(&read_retrying),
            Arc::clone(&stream_retry),
            Arc::clone(&gave_up),
        );
        let manager = Arc::clone(manager);
        let task = tokio::spawn(
            async move {
                let (read_retrying, stream_retry, gave_up) = flags;
                let _ = manager
                    .ingest(&mut source, &mut |event| match event {
                        ReconnectEvent::ReadRetrying { .. } => {
                            read_retrying.store(true, Ordering::Relaxed);
                        }
                        ReconnectEvent::Retrying { .. } => {
                            stream_retry.store(true, Ordering::Relaxed);
                        }
                        ReconnectEvent::GaveUp { .. } => gave_up.store(true, Ordering::Relaxed),
                        ReconnectEvent::AuthRetrying { .. } => {}
                    })
                    .await;
            }
            .instrument(tracing::Span::current()),
        );
        Self {
            task,
            read_retrying,
            stream_retry,
            gave_up,
        }
    }

    /// Delivery pauses for the database within `within`, and stays paused in place: the read retries while the change stream neither reconnects nor gives up.
    async fn assert_paused_in_place(&self, client: &mut Client, within: Duration) {
        let paused = tokio::time::timeout(within, client.next_control())
            .await
            .expect("DeliveryPaused in time");
        assert!(
            matches!(
                paused,
                ControlMessage::DeliveryPaused {
                    cause: PauseCause::DatabaseUnreachable
                }
            ),
            "expected DeliveryPaused(DatabaseUnreachable), got {paused:?}"
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            self.read_retrying.load(Ordering::Relaxed),
            "the read retries in place while the database refuses it"
        );
        assert!(
            !self.stream_retry.load(Ordering::Relaxed),
            "the change stream must not be reconnected"
        );
        assert!(
            !self.gave_up.load(Ordering::Relaxed),
            "the ingest loop must not give up"
        );
    }

    /// The held event's re-execution answers `value`, then delivery resumes, with nothing ended.
    async fn assert_resumed_with(self, client: &mut Client, value: i64) {
        // AggregateUpdate is sent inside the dispatch, DeliveryResumed after it returns.
        let reexec = tokio::time::timeout(Duration::from_secs(10), client.next_control())
            .await
            .expect("AggregateUpdate within 10 s");
        let ControlMessage::AggregateUpdate(result) = reexec else {
            panic!("expected AggregateUpdate after resume, got {reexec:?}");
        };
        assert_eq!(super::reexec::integer(&result), value);
        let resumed = tokio::time::timeout(Duration::from_secs(5), client.next_control())
            .await
            .expect("DeliveryResumed within 5 s");
        assert!(
            matches!(resumed, ControlMessage::DeliveryResumed),
            "expected DeliveryResumed, got {resumed:?}"
        );
        self.task.abort();
    }
}

/// Dropping column n poisons re-execution of SELECT MIN(n): the database returns
/// 42703, a code outside the transient list, which is `ReadFailure::Deterministic`.
/// The session refuses the subscription at the first failure (attempts=1,
/// class=deterministic in the log), while a sibling `SELECT *` subscription
/// receives its live patch from the same event unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poisoned_computed_read_ends_alone_without_a_retry() {
    crate::logging::with_capture(
        "a_poisoned_computed_read_ends_alone_without_a_retry",
        |logs| async move {
            let fixture = Fixture::acquire().await;
            fixture.exec("DROP TABLE IF EXISTS counts CASCADE").await;
            fixture
                .exec("CREATE TABLE counts (id INT PRIMARY KEY, n INT)")
                .await;
            fixture
                .exec("INSERT INTO counts (id, n) VALUES (10, 10)")
                .await;

            let pool = fixture.admin().clone();
            let manager = full_manager(
                pool.clone(),
                DDL,
                DDL,
                RosterAuth::granting("reader", crate::served_tables(DDL)),
                guard(Duration::from_secs(30), Duration::from_secs(30)),
                pool.clone(),
                pool,
            );

            let mut computed_client = connect_to(&manager);
            computed_client
                .handshake_with(
                    "aggregator",
                    &format!("user:{}", connetto_test_harness::ids::user("aggregator")),
                )
                .await;
            computed_client
                .subscribe("cheapest", "SELECT MIN(n) FROM counts")
                .await;
            computed_client.expect_aggregate_columns("cheapest").await;
            let ControlMessage::AggregateUpdate(seeded) = computed_client.next_control().await
            else {
                panic!("expected aggregate seed");
            };
            assert_eq!(super::reexec::integer(&seeded), 10);

            let mut row_client = connect_to(&manager);
            row_client
                .handshake_with(
                    "reader",
                    &format!("user:{}", connetto_test_harness::ids::user("reader")),
                )
                .await;
            row_client.subscribe("rows", "SELECT * FROM counts").await;
            row_client.expect_snapshot("rows").await;

            // Drop column n from Postgres; the next connector re-execution of
            // SELECT MIN(n) FROM counts fails with 42703, arriving as
            // `ReadFailure::Deterministic`.
            fixture.exec("ALTER TABLE counts DROP COLUMN n").await;

            let mut source = PgSqliteEmuSource::open_in_memory(DDL).expect("open emu source");
            // Stage the extreme row in the emulator so DELETE can reference it,
            // then discard that CDC event without dispatching it.
            source
                .execute_sql("INSERT INTO counts (id, n) VALUES (10, 10)")
                .expect("seed emu");
            source.drain().expect("drain emu");

            // Deleting the tracked extreme forces a re-execution, which now
            // fails because column n is gone from Postgres.
            source
                .execute_sql("DELETE FROM counts WHERE id = 10")
                .expect("execute dml");
            let at = fixture.commit_now().await;
            while let Some(item) = source.next_item().await.expect("poll source") {
                let SourceItem::Event(event) = item else {
                    continue;
                };
                manager
                    .dispatch_event(&committed_at(event, at))
                    .await
                    .unwrap_or_else(|err| panic!("dispatch failed: {err:?}"));
            }

            let ControlMessage::NonFatalError(refusal) = computed_client.next_control().await
            else {
                panic!("expected refusal of the poisoned subscription");
            };
            assert_eq!(refusal.related_to.as_deref(), Some("cheapest"));
            assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);

            let log_lines = logs.lines();
            let refused_log = log_lines.iter().any(|line| {
                line["message"]
                    == "a computed subscription's read was refused, ending the subscription"
                    && line["sub_id"] == "cheapest"
                    && line["class"] == "deterministic"
                    && line["attempts"].as_u64() == Some(1)
            });
            assert!(
                refused_log,
                "log must record sub_id=cheapest class=deterministic attempts=1: {log_lines:?}"
            );

            let live = row_client.wait_for_live(Duration::from_secs(5)).await;
            assert_eq!(live.sub_id, "rows");
        },
    )
    .await;
}

/// A transient connector failure pauses delivery in place and resumes once the
/// database is reachable again, without ending the subscription or touching
/// the change stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transient_read_pause_resumes_delivery_without_ending_anything() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP TABLE IF EXISTS counts CASCADE").await;
    fixture
        .exec("CREATE TABLE counts (id INT PRIMARY KEY, n INT)")
        .await;
    fixture
        .exec("INSERT INTO counts (id, n) VALUES (10, 10)")
        .await;

    let tiny_pool = Pool::builder()
        .max_size(1)
        // Opened at build, so the 150 ms checkout bounds only the outage and never the first connect.
        .min_idle(1)
        .connection_timeout(Duration::from_millis(150))
        .build(AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            fixture.admin_url().to_owned(),
        ))
        .await
        .expect("build tiny pool");

    let manager = full_manager(
        tiny_pool.clone(),
        DDL,
        DDL,
        RosterAuth::granting_nobody(crate::served_tables(DDL)),
        guard(Duration::from_secs(30), Duration::from_secs(30)),
        fixture.admin().clone(),
        fixture.admin().clone(),
    );

    let mut client = connect_to(&manager);
    client
        .handshake_with(
            "watcher",
            &format!("user:{}", connetto_test_harness::ids::user("watcher")),
        )
        .await;
    client
        .subscribe("smallest", "SELECT MIN(n) FROM counts")
        .await;
    client.expect_aggregate_columns("smallest").await;
    let ControlMessage::AggregateUpdate(seeded) = client.next_control().await else {
        panic!("expected aggregate seed");
    };
    assert_eq!(super::reexec::integer(&seeded), 10);

    // Process INSERT before holding the pool so the connector can re-execute.
    let mut source = PgSqliteEmuSource::open_in_memory(DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO counts (id, n) VALUES (1, 1)")
        .expect("stage insert");
    let at = fixture.commit_now().await;
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager
            .dispatch_event(&committed_at(event, at))
            .await
            .expect("dispatch insert");
    }
    let ControlMessage::AggregateUpdate(_) = client.next_control().await else {
        panic!("expected AggregateUpdate from INSERT");
    };

    // Hold the pool's only connection; the DELETE re-execution below times out.
    let held = tiny_pool.get().await.expect("hold the only connection");

    // Stage just the DELETE of the extreme so the next re-execution needs the pool.
    source
        .execute_sql("DELETE FROM counts WHERE id = 1")
        .expect("stage delete");

    let ingest = WatchedIngest::spawn(&manager, Emu(source));
    ingest
        .assert_paused_in_place(&mut client, Duration::from_secs(3))
        .await;
    drop(held);
    ingest.assert_resumed_with(&mut client, 10).await;
}

/// The catalog shape of the gated view below, as the materializer and the emulator see it.
const GATED_DDL: &str = "CREATE TABLE gated (id INT PRIMARY KEY, n INT)";

/// A listed code raised by Postgres itself pauses delivery and resumes it once
/// the database stops raising it, ending nothing (R106 decision 1).
///
/// `gated` is a view over `gated_base` whose rows pass through a function that
/// raises `40P01` (`deadlock_detected`) while `gated_fail` holds a row, so the
/// re-execution fails with exactly that code and nothing else differs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_listed_code_raised_for_real_pauses_and_resumes_delivery() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP VIEW IF EXISTS gated").await;
    fixture.exec("DROP FUNCTION IF EXISTS gated_open()").await;
    fixture
        .exec("DROP TABLE IF EXISTS gated_base, gated_fail CASCADE")
        .await;
    fixture
        .exec("CREATE TABLE gated_base (id INT PRIMARY KEY, n INT)")
        .await;
    fixture.exec("CREATE TABLE gated_fail (on_ INT)").await;
    fixture
        .exec(
            "CREATE FUNCTION gated_open() RETURNS boolean LANGUAGE plpgsql VOLATILE AS $$ \
             BEGIN \
               IF EXISTS (SELECT 1 FROM gated_fail) THEN \
                 RAISE EXCEPTION 'a deadlock stand-in' USING ERRCODE = '40P01'; \
               END IF; \
               RETURN true; \
             END $$",
        )
        .await;
    fixture
        .exec("CREATE VIEW gated AS SELECT id, n FROM gated_base WHERE gated_open()")
        .await;
    fixture
        .exec("INSERT INTO gated_base (id, n) VALUES (10, 10)")
        .await;

    let pool = fixture.admin().clone();
    let manager = full_manager(
        pool.clone(),
        GATED_DDL,
        GATED_DDL,
        RosterAuth::granting_nobody(crate::served_tables(GATED_DDL)),
        guard(Duration::from_secs(30), Duration::from_secs(30)),
        pool.clone(),
        pool,
    );

    let mut client = connect_to(&manager);
    client
        .handshake_with(
            "watcher",
            &format!("user:{}", connetto_test_harness::ids::user("watcher")),
        )
        .await;
    client
        .subscribe("smallest", "SELECT MIN(n) FROM gated")
        .await;
    client.expect_aggregate_columns("smallest").await;
    let ControlMessage::AggregateUpdate(seeded) = client.next_control().await else {
        panic!("expected aggregate seed");
    };
    assert_eq!(super::reexec::integer(&seeded), 10);

    // The emulator builds the DELETE of the seeded extreme, which forces a
    // re-execution, and the event is stamped where Postgres can place it.
    let mut emu = PgSqliteEmuSource::open_in_memory(GATED_DDL).expect("open emu source");
    emu.execute_sql("INSERT INTO gated (id, n) VALUES (10, 10)")
        .expect("seed emu");
    emu.drain().expect("drain emu");
    emu.execute_sql("DELETE FROM gated WHERE id = 10")
        .expect("stage delete");
    let mut delete = None;
    while let Some(item) = emu.next_item().await.expect("poll emu") {
        if let SourceItem::Event(event) = item {
            delete = Some(event);
        }
    }
    let delete = delete.expect("the delete event");

    fixture
        .exec("INSERT INTO gated_fail (on_) VALUES (1)")
        .await;
    let source = OneEvent(Some(committed_at(delete, fixture.commit_now().await)));

    let ingest = WatchedIngest::spawn(&manager, source);
    ingest
        .assert_paused_in_place(&mut client, Duration::from_secs(5))
        .await;
    fixture.exec("DELETE FROM gated_fail").await;
    // Postgres still holds the row, so the re-execution answers the same extreme.
    ingest.assert_resumed_with(&mut client, 10).await;
}

const PAIR_DDL: &str = "CREATE TABLE counts (id INT PRIMARY KEY, n INT, m INT)";

/// A subscribed client that has received its seed.
async fn seeded(
    manager: &Arc<Manager>,
    label: &str,
    sql: &str,
    seed: connetto_core::messages::SqliteValue,
) -> Client {
    let mut client = connect_to(manager);
    client
        .handshake_with(
            label,
            &format!("user:{}", connetto_test_harness::ids::user(label)),
        )
        .await;
    client.subscribe(label, sql).await;
    client.expect_aggregate_columns(label).await;
    let ControlMessage::AggregateUpdate(update) = client.next_control().await else {
        panic!("expected the {label} seed");
    };
    assert_eq!(
        update.change,
        connetto_core::messages::AggregateChange::Replace {
            rows: vec![vec![seed]]
        }
    );
    client
}

/// The next aggregate value a client receives within five seconds.
async fn next_value(client: &mut Client) -> i64 {
    let control = tokio::time::timeout(Duration::from_secs(5), client.next_control())
        .await
        .expect("an update within 5 s");
    let ControlMessage::AggregateUpdate(update) = control else {
        panic!("expected an aggregate update, got {control:?}");
    };
    super::reexec::integer(&update)
}

/// Nothing more reaches a client for half a second.
async fn assert_quiet(client: &mut Client) {
    let extra = tokio::time::timeout(Duration::from_millis(500), client.next_control()).await;
    assert!(extra.is_err(), "unexpected further control {extra:?}");
}

/// One poisoned read among siblings: the event folds once, so the count moves
/// by one, and the healthy sibling read keeps its answer while the poisoned
/// subscription alone ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_poisoned_read_neither_refolds_the_event_nor_loses_a_sibling_answer() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP TABLE IF EXISTS counts CASCADE").await;
    fixture.exec(PAIR_DDL).await;
    fixture
        .exec("INSERT INTO counts VALUES (10, 10, 10), (20, 20, 20)")
        .await;
    let pool = fixture.admin().clone();
    let manager = full_manager(
        pool.clone(),
        PAIR_DDL,
        PAIR_DDL,
        RosterAuth::granting("reader", crate::served_tables(PAIR_DDL)),
        guard(Duration::from_secs(30), Duration::from_secs(30)),
        pool.clone(),
        pool,
    );
    let mut poisoned = seeded(
        &manager,
        "poisoned",
        "SELECT MIN(n) FROM counts",
        connetto_core::messages::SqliteValue::Integer(10),
    )
    .await;
    let mut healthy = seeded(
        &manager,
        "healthy",
        "SELECT MIN(m) FROM counts",
        connetto_core::messages::SqliteValue::Integer(10),
    )
    .await;
    let mut counter = seeded(
        &manager,
        "counter",
        "SELECT COUNT(*) FROM counts",
        connetto_core::messages::SqliteValue::Integer(2),
    )
    .await;

    fixture.exec("ALTER TABLE counts DROP COLUMN n").await;
    fixture.exec("DELETE FROM counts WHERE id = 10").await;
    let mut source = PgSqliteEmuSource::open_in_memory(PAIR_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO counts VALUES (10, 10, 10)")
        .expect("stage the deleted row");
    source.drain().expect("drain emu");
    source
        .execute_sql("DELETE FROM counts WHERE id = 10")
        .expect("delete the extreme");
    let at = fixture.commit_now().await;
    while let Some(item) = source.next_item().await.expect("poll source") {
        if let SourceItem::Event(event) = item {
            manager
                .dispatch_event(&committed_at(event, at))
                .await
                .expect("dispatch");
        }
    }

    let ControlMessage::NonFatalError(refusal) = poisoned.next_control().await else {
        panic!("expected the poisoned subscription's refusal");
    };
    assert_eq!(refusal.related_to.as_deref(), Some("poisoned"));
    assert_eq!(next_value(&mut counter).await, 1);
    assert_quiet(&mut counter).await;
    assert_eq!(next_value(&mut healthy).await, 20);
    assert_quiet(&mut healthy).await;
}

/// A transient read outage holds the event, and the retry after it drains the
/// held read without folding the event a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transient_read_pause_folds_the_held_event_once() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP TABLE IF EXISTS counts CASCADE").await;
    fixture.exec(DDL).await;
    fixture
        .exec("INSERT INTO counts VALUES (10, 10), (1, 1)")
        .await;
    let tiny_pool = Pool::builder()
        .max_size(1)
        .min_idle(1)
        .connection_timeout(Duration::from_millis(150))
        .build(AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            fixture.admin_url().to_owned(),
        ))
        .await
        .expect("build tiny pool");
    let manager = full_manager(
        tiny_pool.clone(),
        DDL,
        DDL,
        RosterAuth::granting_nobody(crate::served_tables(DDL)),
        guard(Duration::from_secs(30), Duration::from_secs(30)),
        fixture.admin().clone(),
        fixture.admin().clone(),
    );
    let mut smallest = seeded(
        &manager,
        "smallest",
        "SELECT MIN(n) FROM counts",
        connetto_core::messages::SqliteValue::Integer(1),
    )
    .await;
    let mut counter = seeded(
        &manager,
        "counter",
        "SELECT COUNT(*) FROM counts",
        connetto_core::messages::SqliteValue::Integer(2),
    )
    .await;

    let mut source = PgSqliteEmuSource::open_in_memory(DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO counts VALUES (1, 1)")
        .expect("stage the deleted row");
    source.drain().expect("drain emu");
    source
        .execute_sql("DELETE FROM counts WHERE id = 1")
        .expect("delete the extreme");
    let mut delete = None;
    while let Some(item) = source.next_item().await.expect("poll source") {
        if let SourceItem::Event(event) = item {
            delete = Some(event);
        }
    }
    fixture.exec("DELETE FROM counts WHERE id = 1").await;
    let delete = committed_at(
        delete.expect("the delete event"),
        fixture.commit_now().await,
    );
    let held = tiny_pool.get().await.expect("hold the only connection");
    let serving = Arc::clone(&manager);
    let ingest = tokio::spawn(async move {
        let _ = serving
            .ingest(&mut OneEvent(Some(delete)), &mut |_| {})
            .await;
    });

    let paused = tokio::time::timeout(Duration::from_secs(3), smallest.next_control())
        .await
        .expect("DeliveryPaused within 3 s");
    assert!(
        matches!(
            paused,
            ControlMessage::DeliveryPaused {
                cause: PauseCause::DatabaseUnreachable
            }
        ),
        "expected DeliveryPaused, got {paused:?}"
    );
    tokio::time::sleep(Duration::from_millis(400)).await;
    drop(held);

    assert_eq!(next_value(&mut smallest).await, 10);
    let mut counts = Vec::new();
    loop {
        let control = tokio::time::timeout(Duration::from_secs(5), counter.next_control())
            .await
            .expect("a control within 5 s");
        match control {
            ControlMessage::AggregateUpdate(update) => counts.push(super::reexec::integer(&update)),
            ControlMessage::DeliveryResumed => break,
            ControlMessage::DeliveryPaused { .. } => {}
            other => panic!("unexpected control {other:?}"),
        }
    }
    assert_eq!(counts, [1]);
    assert_quiet(&mut counter).await;
    ingest.abort();
}
const CODELESS_DDL: &str = "CREATE TABLE mins (id INT PRIMARY KEY, n DOUBLE PRECISION); \
                            CREATE TABLE counts (id INT PRIMARY KEY, n INT)";

diesel::table! {
    mins (id) {
        id -> Integer,
        n -> Nullable<Double>,
    }
}

diesel::table! {
    pg_stat_user_tables (relname) {
        relname -> Text,
        seq_scan -> BigInt,
        idx_scan -> BigInt,
    }
}

/// The scans Postgres has recorded against one table, read on the connection that made them after a forced stats flush.
async fn table_scans(pool: &Pool<AsyncPgConnection>, table: &str) -> i64 {
    let mut conn = pool.get().await.expect("the read connection");
    // A stats function the diesel DSL cannot name, so raw SQL is the only form.
    sql_query("SELECT pg_stat_force_next_flush()")
        .execute(&mut conn)
        .await
        .expect("force the stats flush");
    let scans: (i64, i64) = pg_stat_user_tables::table
        .select((pg_stat_user_tables::seq_scan, pg_stat_user_tables::idx_scan))
        .filter(pg_stat_user_tables::relname.eq(table))
        .get_result(&mut conn)
        .await
        .expect("the table's scan count");
    scans.0 + scans.1
}

/// A codeless deserialization failure costs exactly one re-read and then
/// refuses the subscription alone (R89 decision 1, R106 decision 2).
#[expect(
    clippy::too_many_lines,
    reason = "The trigger, the retry, the refusal and the sibling's flow form one scenario."
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_codeless_computed_read_retries_once_then_refuses_alone() {
    let fixture = Fixture::acquire().await;
    fixture
        .exec("DROP TABLE IF EXISTS mins, counts CASCADE")
        .await;
    fixture.exec(CODELESS_DDL).await;
    fixture
        .exec(
            "INSERT INTO mins (id, n) VALUES (1, 1.0), (10, 10.0); \
               INSERT INTO counts (id, n) VALUES (1, 1), (10, 10)",
        )
        .await;

    // One connection serves the seeds, the mirror delete and the re-reads, so one backend's stats count the reads this test measures.
    let reads = Pool::builder()
        .max_size(1)
        .min_idle(1)
        .build(AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            fixture.admin_url().to_owned(),
        ))
        .await
        .expect("build the read pool");

    let manager = full_manager(
        reads.clone(),
        CODELESS_DDL,
        CODELESS_DDL,
        RosterAuth::granting("reader", crate::served_tables(CODELESS_DDL)),
        guard(Duration::from_secs(30), Duration::from_secs(30)),
        fixture.admin().clone(),
        fixture.admin().clone(),
    );

    let mut smallest = seeded(
        &manager,
        "smallest",
        "SELECT MIN(n) FROM mins",
        connetto_core::messages::SqliteValue::Real(1.0),
    )
    .await;
    let mut counter = seeded(
        &manager,
        "counter",
        "SELECT COUNT(*) FROM counts",
        connetto_core::messages::SqliteValue::Integer(2),
    )
    .await;

    // n is now money, a type with no subql value, so decoding the re-executed MIN projection fails without a SQLSTATE and is classified Other.
    {
        let mut conn = reads.get().await.expect("the read connection");
        // The column retype is DDL the diesel DSL cannot express, so raw SQL is the only form.
        sql_query("ALTER TABLE mins ALTER COLUMN n TYPE money USING n::numeric::money")
            .execute(&mut conn)
            .await
            .expect("retype the column");
        delete(mins::table.filter(mins::id.eq(1)))
            .execute(&mut conn)
            .await
            .expect("mirror the delete");
    }
    let base = table_scans(&reads, "mins").await;

    let mut source = PgSqliteEmuSource::open_in_memory(CODELESS_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO mins (id, n) VALUES (1, 1.0)")
        .expect("seed emu");
    source.drain().expect("drain emu");
    source
        .execute_sql("DELETE FROM mins WHERE id = 1")
        .expect("stage delete");
    let mut delete = None;
    while let Some(item) = source.next_item().await.expect("poll source") {
        if let SourceItem::Event(event) = item {
            delete = Some(event);
        }
    }
    let delete = committed_at(
        delete.expect("the delete event"),
        fixture.commit_now().await,
    );

    let ingest = WatchedIngest::spawn(&manager, OneEvent(Some(delete)));

    // Nothing pauses or updates the poisoned subscription before its one retry is spent, so the refusal is its first and only frame.
    let refused = tokio::time::timeout(Duration::from_secs(15), smallest.next_control())
        .await
        .expect("the refusal within 15 s");
    let ControlMessage::NonFatalError(refusal) = refused else {
        panic!("expected the codeless subscription's refusal");
    };
    assert_eq!(refusal.related_to.as_deref(), Some("smallest"));
    assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);
    assert_quiet(&mut smallest).await;

    // The ingest loop spent the retry in place, so it ends the event without reconnecting the stream or giving up.
    ingest.task.await.expect("the ingest loop ends normally");
    assert!(
        !ingest.read_retrying.load(Ordering::Relaxed),
        "a codeless read fails in place, it does not pause delivery"
    );
    assert!(
        !ingest.stream_retry.load(Ordering::Relaxed),
        "the change stream must not be reconnected"
    );
    assert!(
        !ingest.gave_up.load(Ordering::Relaxed),
        "the ingest loop must not give up"
    );

    // R89's rule costs the poisoned query one extra read, so the table sees the first read and its retry and nothing else.
    assert_eq!(
        table_scans(&reads, "mins").await - base,
        2,
        "the poisoned query's re-reads cost its one retry and nothing more"
    );

    // The stream flows on, so a second delete still reaches the sibling.
    fixture.exec("DELETE FROM counts WHERE id = 10").await;
    let mut second = PgSqliteEmuSource::open_in_memory(CODELESS_DDL).expect("open emu source");
    second
        .execute_sql("INSERT INTO counts (id, n) VALUES (10, 10)")
        .expect("seed emu");
    second.drain().expect("drain emu");
    second
        .execute_sql("DELETE FROM counts WHERE id = 10")
        .expect("stage delete");
    let mut second_delete = None;
    while let Some(item) = second.next_item().await.expect("poll source") {
        if let SourceItem::Event(event) = item {
            second_delete = Some(event);
        }
    }
    let second_delete = committed_at(
        second_delete.expect("the second delete event"),
        fixture.commit_now().await,
    );
    manager
        .dispatch_event(&second_delete)
        .await
        .unwrap_or_else(|err| panic!("dispatch failed: {err:?}"));
    assert_eq!(next_value(&mut counter).await, 1);
    assert_quiet(&mut counter).await;
    assert_quiet(&mut smallest).await;
}
