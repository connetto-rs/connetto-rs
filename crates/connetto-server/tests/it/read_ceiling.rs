//! R58: what one read costs, and what happens when it costs too much.
//!
//! A read larger than one delivery is served completely, in keyset pages the
//! client's own acknowledgements pace, and nothing is ever answered with its
//! first rows. A page is shaped by a byte budget rather than a row count, so a
//! table of wide rows pages smaller than a narrow one under the same budget. A
//! row above the ceiling, a table whose typical row is already above it, and a
//! read whose plan needs a sort are all refused, each with the one fixed phrase
//! on the wire and the cause in the log.
//!
//! Needs Docker: the fixture starts its own Postgres.

use std::sync::Arc;
use std::time::Duration;

use connetto_core::codec::encode_control;
use connetto_core::messages::{BulkMessage, ControlMessage, SUBSCRIPTION_REFUSED};
use connetto_core::test_support::TestGrantChecker;
use connetto_core::traits::IncomingFrame;
use connetto_server::{
    AbuseConfig, ManagerBuilder, Materializer, NoConnector, PgSnapshotSource, RequestGuard,
    SessionManager, ThrottleConfig, TierLimits, pg_write_target,
};
use connetto_test_harness::{Client, ConnettoDefaults, Fixture, RosterAuth};
use pg_walstream::{ChangeEvent, Lsn};
use sqlite_diff_rs::{ParsedDiffSet, PatchsetOp, Value};
use subql::{PgChangeEvent, PgCommitPosition, PgLsn, PgXid};

const PG_DDL: &str = "CREATE TABLE things (id INT PRIMARY KEY, body TEXT); \
                      CREATE TABLE narrow (id INT PRIMARY KEY, n INT); \
                      CREATE TABLE counts (id INT PRIMARY KEY, n INT); \
                      CREATE TABLE at_tz (k TIMESTAMPTZ PRIMARY KEY, n INT); \
                      CREATE TABLE at_local (k TIMESTAMP PRIMARY KEY, n INT); \
                      CREATE TABLE on_day (k DATE PRIMARY KEY, n INT); \
                      CREATE TABLE at_time (k TIME PRIMARY KEY, n INT);";

/// The manager these tests serve: the real Postgres read, a policy the initial
/// read never consults, and no re-execution connector.
type Manager = SessionManager<PgSnapshotSource, RosterAuth, ConnettoDefaults>;

/// The read limits one tier gets, as this test wants them.
fn limits(page_bytes: u64, row_ceiling: u64, timeout: Duration) -> Arc<RequestGuard> {
    let tier = TierLimits::identified()
        .with_page_bytes(page_bytes)
        .with_row_ceiling(row_ceiling)
        .with_read_timeout(timeout);
    Arc::new(RequestGuard::new(
        ThrottleConfig::default().with_identified(tier),
        AbuseConfig::default(),
    ))
}

/// A manager reading `PG_DDL`'s tables out of the fixture under `guard`.
///
/// No CDC ingest and no replication slot: every assertion here is about the
/// initial read, which the live path never touches.
fn manager(fixture: &Fixture, guard: Arc<RequestGuard>) -> Arc<Manager> {
    let snapshot =
        PgSnapshotSource::from_ddl(fixture.admin().clone(), PG_DDL).expect("snapshot source");
    ManagerBuilder::new(
        Materializer::builder(PG_DDL)
            .build()
            .expect("build materializer"),
        snapshot,
        RosterAuth::granting_nobody(crate::served_tables(PG_DDL)),
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
            .expect("build write target"),
    )
    .with_guard(guard)
    .build()
}

/// One in-process client on its own session.
fn connect(manager: &Arc<Manager>) -> Client {
    super::loopback_session::connect(|end| Arc::clone(manager).serve(end))
}

/// Drain one subscription's initial read the way a real client does: apply each
/// page, acknowledge it, and take the next one. Returns the ids each page
/// carried, page by page.
///
/// The acknowledgement is what makes a paged read progress, so a drain that
/// forgets it hangs rather than failing.
async fn drain_pages(client: &mut Client, sub_id: &str) -> Vec<Vec<i64>> {
    drain_pages_at(client, sub_id, 0).await
}

/// [`drain_pages`], returning the integer at `column` of each row.
async fn drain_pages_at(client: &mut Client, sub_id: &str, column: usize) -> Vec<Vec<i64>> {
    let ControlMessage::SnapshotBegin(begin) = client.next_control().await else {
        panic!("expected a snapshot begin");
    };
    assert_eq!(begin.sub_id, sub_id);
    let mut pages = Vec::new();
    loop {
        match client.recv().await {
            Some(IncomingFrame::Bulk(BulkMessage::SnapshotPatch(patch))) => {
                assert_eq!(patch.sub_id, sub_id);
                pages.push(ints_in(&patch.patchset_zstd, column));
                client.ack_credits(1).await;
            }
            Some(IncomingFrame::Control(ControlMessage::SnapshotEnd(end))) => {
                assert_eq!(end.sub_id, sub_id);
                return pages;
            }
            other => panic!("expected a page or the end of the read, got {other:?}"),
        }
    }
}

/// The integer at `column` of each row one delivered page carries, in
/// delivery order.
fn ints_in(payload: &[u8], column: usize) -> Vec<i64> {
    let raw = zstd::decode_all(payload).expect("decompress the page");
    let ParsedDiffSet::Patchset(set) = ParsedDiffSet::parse(&raw).expect("parse the page") else {
        panic!("a snapshot page is a patchset");
    };
    set.iter()
        .map(|op| match op {
            PatchsetOp::Insert { values, .. } => match values.get(column) {
                Some(Value::Integer(id)) => *id,
                other => panic!("column {column} is an integer, got {other:?}"),
            },
            other => panic!("a snapshot page carries inserts only, got {other:?}"),
        })
        .collect()
}

/// Fill `things` with `rows` rows whose body is `width` characters.
async fn fill(fixture: &Fixture, rows: i32, width: usize) {
    fixture.exec("DROP TABLE IF EXISTS things CASCADE").await;
    fixture
        .exec("CREATE TABLE things (id INT PRIMARY KEY, body TEXT)")
        .await;
    fixture
        .exec(&format!(
            "INSERT INTO things (id, body) \
             SELECT g, repeat('x', {width}) FROM generate_series(1, {rows}) AS g"
        ))
        .await;
    // Statistics, so the predicted width is the table's own rather than its
    // type defaults.
    fixture.exec("ANALYZE things").await;
}

/// The whole read arrives, in more than one page, with every row exactly once.
///
/// This is the phase's central claim: a client may subscribe to more than it can
/// receive at once and still receive all of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_over_the_budget_arrives_completely_in_pages() {
    let fixture = Fixture::acquire().await;
    fill(&fixture, 200, 64).await;
    let manager = manager(&fixture, limits(512, 32 * 1024, Duration::from_secs(30)));

    let mut client = connect(&manager);
    client
        .handshake_with(
            "pager",
            &format!("user:{}", connetto_test_harness::ids::user("pager")),
        )
        .await;
    client.subscribe("all", "SELECT * FROM things").await;
    let pages = drain_pages(&mut client, "all").await;

    assert!(
        pages.len() > 1,
        "a 200 row read under a 512 byte budget must take several pages, took {}",
        pages.len()
    );
    let mut delivered: Vec<i64> = pages.iter().flatten().copied().collect();
    delivered.sort_unstable();
    assert_eq!(
        delivered,
        (1..=200).collect::<Vec<i64>>(),
        "every row arrives exactly once across the pages"
    );
}

/// A read keyed by a date or time pages like an integer-keyed one: each page
/// resumes past the last key it delivered, compared as the key's own type.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_keyed_by_a_date_or_time_arrives_completely_in_pages() {
    let fixture = Fixture::acquire().await;
    let tables = [
        (
            "at_tz",
            "TIMESTAMPTZ",
            "timestamptz '2026-01-01 00:00:00+00' + g * interval '1 minute'",
        ),
        (
            "at_local",
            "TIMESTAMP",
            "timestamp '2026-01-01 00:00:00' + g * interval '1 minute'",
        ),
        ("on_day", "DATE", "date '2026-01-01' + g"),
        (
            "at_time",
            "TIME",
            "time '00:00:00' + g * interval '1 second'",
        ),
    ];
    for (table, kind, key) in tables {
        fixture
            .exec(&format!(
                "CREATE TABLE {table} (k {kind} PRIMARY KEY, n INT)"
            ))
            .await;
        fixture
            .exec(&format!(
                "INSERT INTO {table} (k, n) SELECT {key}, g FROM generate_series(1, 200) AS g"
            ))
            .await;
        fixture.exec(&format!("ANALYZE {table}")).await;
    }
    let manager = manager(&fixture, limits(512, 32 * 1024, Duration::from_secs(30)));

    for (table, _, _) in tables {
        let mut client = connect(&manager);
        client
            .handshake_with(
                "pager",
                &format!("user:{}", connetto_test_harness::ids::user("pager")),
            )
            .await;
        client
            .subscribe(table, &format!("SELECT * FROM {table}"))
            .await;
        let pages = drain_pages_at(&mut client, table, 1).await;
        assert!(
            pages.len() > 1,
            "{table}: a 200 row read under a 512 byte budget must take several pages, took {}",
            pages.len()
        );
        let mut delivered: Vec<i64> = pages.iter().flatten().copied().collect();
        delivered.sort_unstable();
        assert_eq!(
            delivered,
            (1..=200).collect::<Vec<i64>>(),
            "{table}: every row arrives exactly once across the pages"
        );
    }
}

/// The same byte budget over wider rows produces smaller pages, because the page
/// is sized from the width Postgres predicts rather than from a row count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wide_rows_page_smaller_under_the_same_budget() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP TABLE IF EXISTS narrow CASCADE").await;
    fixture
        .exec("CREATE TABLE narrow (id INT PRIMARY KEY, n INT)")
        .await;
    fixture
        .exec("INSERT INTO narrow (id, n) SELECT g, g FROM generate_series(1, 400) AS g")
        .await;
    fixture.exec("ANALYZE narrow").await;
    fill(&fixture, 400, 512).await;
    let manager = manager(
        &fixture,
        limits(8 * 1024, 32 * 1024, Duration::from_secs(30)),
    );

    let mut client = connect(&manager);
    client
        .handshake_with(
            "shapes",
            &format!("user:{}", connetto_test_harness::ids::user("shapes")),
        )
        .await;
    client.subscribe("n", "SELECT * FROM narrow").await;
    let narrow = drain_pages(&mut client, "n").await;
    client.subscribe("w", "SELECT * FROM things").await;
    let wide = drain_pages(&mut client, "w").await;

    let first_narrow = narrow.first().expect("a narrow page").len();
    let first_wide = wide.first().expect("a wide page").len();
    assert!(
        first_narrow > first_wide,
        "the same budget must fit more narrow rows than wide ones, got {first_narrow} and {first_wide}"
    );
}

/// A single row above the ceiling is refused, and the log carries the three
/// numbers that say whether the ceiling is set too low or the schema stores
/// file-shaped data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_above_the_ceiling_is_refused_and_the_log_names_three_numbers() {
    crate::logging::with_capture(
        "a_row_above_the_ceiling_is_refused_and_the_log_names_three_numbers",
        |logs| async move {
            let fixture = Fixture::acquire().await;
            fixture.exec("DROP TABLE IF EXISTS things CASCADE").await;
            fixture
                .exec("CREATE TABLE things (id INT PRIMARY KEY, body TEXT)")
                .await;
            // One outlier among ten thousand ordinary rows, so the table's average
            // stays well under the ceiling and it is the row itself that trips it. The
            // outlier takes the lowest key, so it lands in the first page and the
            // refusal comes before anything is sent.
            fixture
                .exec("INSERT INTO things (id, body) VALUES (1, repeat('x', 200000))")
                .await;
            fixture
                .exec(
                    "INSERT INTO things (id, body) \
                     SELECT g, repeat('x', 8) FROM generate_series(2, 10000) AS g",
                )
                .await;
            fixture.exec("ANALYZE things").await;
            let manager = manager(&fixture, limits(8 * 1024, 4096, Duration::from_secs(30)));

            let mut client = connect(&manager);
            client
                .handshake_with(
                    "wide",
                    &format!("user:{}", connetto_test_harness::ids::user("wide")),
                )
                .await;
            client.subscribe("all", "SELECT * FROM things").await;

            let ControlMessage::NonFatalError(refusal) = client.next_control().await else {
                panic!("a row above the ceiling must be refused, with nothing sent ahead of it");
            };
            assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);

            let named = logs.lines().into_iter().any(|line| {
                line["message"] == "read refused"
                    && line["cause"].as_str().is_some_and(|cause| {
                        cause.contains("200004 bytes")
                            && cause.contains("4096 byte ceiling")
                            && cause.contains("averaging")
                    })
            });
            assert!(
                named,
                "the log names the row, the ceiling and the table average: {:?}",
                logs.lines()
            );
        },
    )
    .await;
}

/// A table whose predicted average row is already above the ceiling is refused
/// before a single row is read, which is the one refusal the estimate pays for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_table_wider_than_the_ceiling_is_refused_before_the_read() {
    crate::logging::with_capture(
        "a_table_wider_than_the_ceiling_is_refused_before_the_read",
        |logs| async move {
            let fixture = Fixture::acquire().await;
            fixture.exec("DROP TABLE IF EXISTS things CASCADE").await;
            fixture
                .exec("CREATE TABLE things (id INT PRIMARY KEY, body TEXT)")
                .await;
            // Stored out of line and uncompressed, so the planner's predicted width is
            // the value's own. A repeated character compresses to almost nothing, and
            // the planner then predicts a width two orders of magnitude under the row
            // as it arrives, which is why the ceiling on a delivered row is measured on
            // the bytes rather than taken from the estimate.
            fixture
                .exec("ALTER TABLE things ALTER COLUMN body SET STORAGE EXTERNAL")
                .await;
            fixture
                .exec(
                    "INSERT INTO things (id, body) \
                     SELECT g, repeat('x', 4096) FROM generate_series(1, 20) AS g",
                )
                .await;
            fixture.exec("ANALYZE things").await;
            let manager = manager(&fixture, limits(8 * 1024, 64, Duration::from_secs(30)));

            let mut client = connect(&manager);
            client
                .handshake_with(
                    "tooWide",
                    &format!("user:{}", connetto_test_harness::ids::user("too-wide")),
                )
                .await;
            client.subscribe("all", "SELECT * FROM things").await;

            let ControlMessage::NonFatalError(refusal) = client.next_control().await else {
                panic!("a table above the ceiling must be refused");
            };
            assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);
            let named = logs.lines().into_iter().any(|line| {
                line["message"] == "read refused"
                    && line["cause"]
                        .as_str()
                        .is_some_and(|cause| cause.contains("the table's average row is"))
            });
            assert!(
                named,
                "the log says the refusal came from the estimate: {:?}",
                logs.lines()
            );
        },
    )
    .await;
}

/// A read whose plan needs a sort is stopped by the time limit rather than
/// running to completion, because a row cap bounds connetto's memory and the
/// wire and not Postgres's work. The cancellation is known by its `57014`, so
/// the log names the time limit rather than a backend failure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sort_shaped_read_is_stopped_by_the_time_limit() {
    crate::logging::with_capture(
        "a_sort_shaped_read_is_stopped_by_the_time_limit",
        |logs| async move {
            let fixture = Fixture::acquire().await;
            fill(&fixture, 40_000, 200).await;
            let manager = manager(
                &fixture,
                limits(8 * 1024, 32 * 1024, Duration::from_millis(1)),
            );

            let mut client = connect(&manager);
            client
                .handshake_with(
                    "sorter",
                    &format!("user:{}", connetto_test_harness::ids::user("sorter")),
                )
                .await;
            // `body` carries no index, so the plan sorts the whole table to return one
            // page of it.
            client
                .subscribe("sorted", "SELECT * FROM things ORDER BY body")
                .await;

            let ControlMessage::NonFatalError(refusal) = client.next_control().await else {
                panic!("a read past its time limit must be refused");
            };
            assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);
            let lines = logs.lines();
            let timed_out = lines.iter().any(|line| {
                line["message"] == "snapshot failed"
                    && line["sub_id"] == "sorted"
                    && line["error"]
                        .as_str()
                        .is_some_and(|error| error.starts_with("the read ran past its"))
            });
            assert!(timed_out, "the refusal is the time limit: {lines:?}");
        },
    )
    .await;
}

/// Every read refusal is the same bytes on the wire, whatever stopped it.
///
/// R38's invariant has no exceptions, so a caller cannot tell a ceiling from a
/// time limit, and a developer reads the difference in the log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_refusals_are_byte_identical_across_causes() {
    let fixture = Fixture::acquire().await;
    fill(&fixture, 4_000, 200).await;
    // A ceiling under any row's size and a time limit under any read's
    // duration, so both causes are reachable on one server.
    let manager = manager(&fixture, limits(8 * 1024, 1, Duration::from_millis(1)));

    let mut client = connect(&manager);
    client
        .handshake_with(
            "causes",
            &format!("user:{}", connetto_test_harness::ids::user("causes")),
        )
        .await;
    client.subscribe("probe", "SELECT * FROM things").await;
    let ceiling = client.next_control().await;
    client
        .subscribe("probe", "SELECT * FROM things ORDER BY body")
        .await;
    let timeout = client.next_control().await;

    for refusal in [&ceiling, &timeout] {
        let ControlMessage::NonFatalError(err) = refusal else {
            panic!("the refusal is the first and only reply: {refusal:?}");
        };
        assert_eq!(err.related_to.as_deref(), Some("probe"));
        assert_eq!(err.detail, SUBSCRIPTION_REFUSED);
    }
    assert_eq!(
        encode_control(&ceiling).expect("encode"),
        encode_control(&timeout).expect("encode"),
        "a ceiling and a time limit must refuse identically"
    );
}

/// A subscription the server has to replace, over a table this tier refuses,
/// ends rather than retrying a refusal for ever.
///
/// Replacing a subscription retries a failed read, because until the
/// replacement lands the client is holding rows it may no longer see. A refusal
/// is not an outage: retrying it would replace nothing, for ever, one log line
/// at a time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_replacement_ends_the_subscription_instead_of_retrying() {
    crate::logging::with_capture(
        "a_refused_replacement_ends_the_subscription_instead_of_retrying",
        |logs| async move {
            let fixture = Fixture::acquire().await;
            fill(&fixture, 40, 64).await;
            let serving = manager(
                &fixture,
                limits(8 * 1024, 32 * 1024, Duration::from_secs(30)),
            );

            let mut client = connect(&serving);
            client
                .handshake_with(
                    "replaced",
                    &format!("user:{}", connetto_test_harness::ids::user("replaced")),
                )
                .await;
            client.subscribe("all", "SELECT * FROM things").await;
            let pages = drain_pages(&mut client, "all").await;
            assert!(!pages.is_empty(), "the first read is served");

            // A row past the ceiling, taking the lowest key so the replacement
            // is refused in its first page with nothing sent ahead of it.
            fixture
                .exec("INSERT INTO things (id, body) VALUES (0, repeat('x', 200000))")
                .await;
            // A truncate is served as a replacement rather than as a patch that
            // applies nothing (R48).
            serving
                .dispatch_event(&PgChangeEvent::new(
                    ChangeEvent::truncate(vec![Arc::from("things")], false, false, Lsn::new(1)),
                    PgCommitPosition::new(PgLsn(1), PgXid(1), 1),
                ))
                .await
                .expect("dispatch the truncate");

            let ControlMessage::NonFatalError(refusal) = client.next_control().await else {
                panic!("the replacement read is refused");
            };
            assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);
            let lines = logs.lines();
            let ended = lines.iter().any(|line| {
                line["message"] == "replacing a subscription was refused, ending it"
                    && line["sub_id"] == "all"
            });
            assert!(ended, "the refusal ended the subscription: {lines:?}");
            let retried = lines.iter().any(|line| {
                line["message"] == "replacing a subscription failed, retrying"
                    && line["sub_id"] == "all"
            });
            assert!(!retried, "a refused read is never retried");
        },
    )
    .await;
}

/// The aggregate half of the same ceiling (R81).
///
/// An aggregate never snapshots, so none of the machinery above touches it: its
/// seed and every re-execution triggered by a change run their own query
/// through the connector. The seed spends the subscribing caller's tier, and a
/// triggered read spends the server's shorter bound, because a trigger is
/// awaited on the loop that fans every patch to every client.
mod aggregates {
    use super::PG_DDL;
    use std::sync::Arc;
    use std::time::Duration;

    use connetto_core::messages::{ControlMessage, SUBSCRIPTION_REFUSED};
    use connetto_core::test_support::TestGrantChecker;
    use connetto_server::{
        AbuseConfig, ManagerBuilder, Materializer, PgReadConnector, PgSnapshotSource, RequestGuard,
        RuntimeWritableCatalog, SessionManager, ThrottleConfig, TierLimits, pg_write_target,
    };
    use connetto_test_harness::{Client, ConnettoDefaults, Fixture, RosterAuth, committed_at};
    use subql::{CdcSource, PgSqliteEmuSource, SourceItem};

    /// A manager whose aggregates read through connetto's own connector.
    type Manager = SessionManager<PgSnapshotSource, RosterAuth, ConnettoDefaults, PgReadConnector>;

    /// One in-process client on its own session, over the manager type that carries a connector.
    fn connect_to(manager: &Arc<Manager>) -> Client {
        crate::loopback_session::connect(|end| Arc::clone(manager).serve(end))
    }
    /// A guard whose tier reads may take `seed` and whose triggered
    /// re-executions may take `triggered`.
    fn guard(seed: Duration, triggered: Duration) -> Arc<RequestGuard> {
        Arc::new(RequestGuard::new(
            ThrottleConfig::default()
                .with_identified(TierLimits::identified().with_read_timeout(seed))
                .with_reexec_timeout(triggered),
            AbuseConfig::default(),
        ))
    }

    fn manager(fixture: &Fixture, guard: Arc<RequestGuard>) -> Arc<Manager> {
        let pool = fixture.admin().clone();
        ManagerBuilder::new(
            Materializer::builder(PG_DDL)
                .with_write_catalog(RuntimeWritableCatalog::default())
                .with_read_connector(PgReadConnector::with_session_setup(pool.clone()))
                .build()
                .expect("build materializer"),
            PgSnapshotSource::from_ddl(pool.clone(), PG_DDL).expect("snapshot source"),
            // An aggregate result is global, so the policy never sees it.
            RosterAuth::granting_nobody(crate::served_tables(PG_DDL)),
            Arc::new(TestGrantChecker),
            PgReadConnector::with_session_setup(pool.clone()),
            pg_write_target::<ConnettoDefaults>(pool, PG_DDL).expect("build write target"),
        )
        .with_guard(guard)
        .build()
    }

    /// Enough rows that `MIN(n)` on an unindexed column cannot finish inside a
    /// millisecond, since the plan has to read every one of them.
    async fn fill_counts(fixture: &Fixture, rows: u32) {
        fixture.exec("DROP TABLE IF EXISTS counts CASCADE").await;
        fixture
            .exec("CREATE TABLE counts (id INT PRIMARY KEY, n INT)")
            .await;
        fixture
            .exec(&format!(
                "INSERT INTO counts (id, n) SELECT g, g FROM generate_series(1, {rows}) AS g"
            ))
            .await;
        fixture.exec("ANALYZE counts").await;
    }

    /// Remove the row holding the current extreme, which is what makes subql
    /// re-execute rather than fold: the answer is no longer derivable from the
    /// value it holds.
    async fn retire_the_extreme(
        fixture: &Fixture,
        source: &mut PgSqliteEmuSource,
        manager: &Arc<Manager>,
    ) {
        for sql in [
            "INSERT INTO counts (id, n) VALUES (1, 1)",
            "DELETE FROM counts WHERE id = 1",
        ] {
            source.execute_sql(sql).expect("execute dml");
            let at = fixture.commit_now().await;
            while let Some(item) = source.next_item().await.expect("poll source") {
                let SourceItem::Event(event) = item else {
                    continue;
                };
                manager
                    .dispatch_event(&committed_at(event, at))
                    .await
                    .expect("dispatch");
            }
        }
    }

    /// A seed the caller's own tier cannot afford is refused, like any read.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_seed_past_the_callers_own_limit_is_refused() {
        let fixture = Fixture::acquire().await;
        fill_counts(&fixture, 200_000).await;
        let manager = manager(
            &fixture,
            guard(Duration::from_millis(1), Duration::from_secs(30)),
        );

        let mut client = connect_to(&manager);
        client
            .handshake_with(
                "seeder",
                &format!("user:{}", connetto_test_harness::ids::user("seeder")),
            )
            .await;
        client
            .subscribe("cheapest", "SELECT MIN(n) FROM counts")
            .await;

        let ControlMessage::NonFatalError(refusal) = client.next_control().await else {
            panic!("a seed past its limit must be refused");
        };
        assert_eq!(refusal.related_to.as_deref(), Some("cheapest"));
        assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);
    }

    /// A triggered re-execution is bounded by the server's number, not the
    /// caller's, and exceeding it ends the subscription.
    ///
    /// The tier here is generous enough to seed, so the only thing that can stop
    /// the read the change triggers is the shorter shared bound. What the client
    /// then gets is one refusal carrying the same fixed phrase every other
    /// refusal carries, and the log carries the cause.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_triggered_read_past_the_shared_bound_ends_the_subscription() {
        crate::logging::with_capture(
            "a_triggered_read_past_the_shared_bound_ends_the_subscription",
            |logs| async move {
                let fixture = Fixture::acquire().await;
                fill_counts(&fixture, 200_000).await;
                let manager = manager(
                    &fixture,
                    guard(Duration::from_secs(30), Duration::from_millis(1)),
                );

                let mut client = connect_to(&manager);
                client
                    .handshake_with(
                        "watcher",
                        &format!("user:{}", connetto_test_harness::ids::user("watcher")),
                    )
                    .await;
                client
                    .subscribe("cheapest", "SELECT MIN(n) FROM counts")
                    .await;
                client.expect_aggregate_columns("cheapest").await;
                let ControlMessage::AggregateUpdate(seeded) = client.next_control().await else {
                    panic!(
                        "the seed is served under the caller's own tier: {:?}",
                        logs.lines()
                    );
                };
                assert_eq!(super::super::reexec::integer(&seeded), 1);

                let mut source =
                    PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
                retire_the_extreme(&fixture, &mut source, &manager).await;

                let ControlMessage::NonFatalError(refusal) = client.next_control().await else {
                    panic!("a triggered read past the shared bound must be refused");
                };
                assert_eq!(refusal.related_to.as_deref(), Some("cheapest"));
                assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);
                let named = logs.lines().into_iter().any(|line| {
                    line["message"]
                        == "a computed subscription's read was refused, ending the subscription"
                        && line["sub_id"] == "cheapest"
                        && line["class"] == "timeout"
                        && line["attempts"].as_u64() == Some(1)
                });
                assert!(
                    named,
                    "the log names the subscription and the timeout class"
                );
            },
        )
        .await;
    }

    /// The same trigger under a bound it fits delivers a value, which is what
    /// makes the test above about the limit rather than about the trigger.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_triggered_read_inside_the_bound_is_delivered() {
        let fixture = Fixture::acquire().await;
        fill_counts(&fixture, 200_000).await;
        let manager = manager(
            &fixture,
            guard(Duration::from_secs(30), Duration::from_secs(30)),
        );

        let mut client = connect_to(&manager);
        client
            .handshake_with(
                "patient",
                &format!("user:{}", connetto_test_harness::ids::user("patient")),
            )
            .await;
        client
            .subscribe("cheapest", "SELECT MIN(n) FROM counts")
            .await;
        client.expect_aggregate_columns("cheapest").await;
        let ControlMessage::AggregateUpdate(_) = client.next_control().await else {
            panic!("expected the seed");
        };

        let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
        retire_the_extreme(&fixture, &mut source, &manager).await;

        // Postgres still holds every row, so the re-execution answers the same
        // extreme. The assertion is that it answered at all.
        let ControlMessage::AggregateUpdate(again) = client.next_control().await else {
            panic!("a triggered read inside the bound is delivered");
        };
        assert_eq!(super::super::reexec::integer(&again), 1);
    }
}
