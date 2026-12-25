//! R89 and R106 read-failure classification end-to-end tests.
//!
//! Needs Docker.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use connetto_core::messages::{
    ControlMessage, PauseCause, SUBSCRIPTION_REFUSED, SubscriptionShape, SubscriptionSpec,
};
use connetto_core::test_support::TestGrantChecker;
use connetto_server::{
    AbuseConfig, ManagerBuilder, Materializer, PgReadConnector, PgSnapshotSource, ReconnectEvent,
    RequestGuard, RuntimeWritableCatalog, SessionManager, ThrottleConfig, TierLimits,
    pg_write_target,
};
use connetto_test_harness::change_feed::ChangeFeed;
use connetto_test_harness::{Client, ConnettoDefaults, Fixture, RosterAuth, committed_at};
use diesel::prelude::{ExpressionMethods, QueryDsl};
use diesel::{delete, sql_query};
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::bb8::Pool;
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
        Materializer::builder(connetto_test_harness::catalog(catalog_ddl))
            .with_write_catalog(RuntimeWritableCatalog::default())
            .with_read_connector(PgReadConnector::with_session_setup(connector_pool.clone()))
            .build()
            .expect("build materializer"),
        PgSnapshotSource::new(snapshot_pool, connetto_test_harness::catalog(schema_ddl))
            .expect("snapshot source"),
        auth,
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(connector_pool),
        pg_write_target::<ConnettoDefaults>(write_pool, connetto_test_harness::catalog(schema_ddl)),
    )
    .with_guard(guard)
    .build()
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
    client
        .subscribe_spec(
            label,
            SubscriptionSpec::new(sql).with_shape(SubscriptionShape::Scalar),
        )
        .await;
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
    let mut feed = ChangeFeed::default();
    let counts = feed.table("counts", &["id"]);
    feed.commit([counts.insert(&[("id", "10"), ("n", "10"), ("m", "10")])]);
    let event = feed.one(counts.delete(&[("id", "10"), ("n", "10"), ("m", "10")]));
    manager
        .dispatch_event(&committed_at(event, fixture.commit_now().await))
        .await
        .expect("dispatch");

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

    let mut feed = ChangeFeed::default();
    let counts = feed.table("counts", &["id"]);
    feed.commit([counts.insert(&[("id", "1"), ("n", "1")])]);
    let delete = feed.one(counts.delete(&[("id", "1"), ("n", "1")]));
    fixture.exec("DELETE FROM counts WHERE id = 1").await;
    let delete = committed_at(delete, fixture.commit_now().await);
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

    let mut feed = ChangeFeed::default();
    let minimums = feed.table("mins", &["id"]);
    feed.commit([minimums.insert(&[("id", "1"), ("n", "1")])]);
    let delete = committed_at(
        feed.one(minimums.delete(&[("id", "1"), ("n", "1")])),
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
    let mut second = ChangeFeed::default();
    let counts = second.table("counts", &["id"]);
    second.commit([counts.insert(&[("id", "10"), ("n", "10")])]);
    let second_delete = committed_at(
        second.one(counts.delete(&[("id", "10"), ("n", "10")])),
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
