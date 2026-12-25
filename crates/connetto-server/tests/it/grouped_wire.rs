//! R82: grouped delivery over the wire, end to end.
//!
//! A grouped fold's seeds and deltas reach the client as keyed upserts, a
//! group emptied by a change arrives as a keyed removal, and a subscription
//! whose groups outgrow the fold budget demotes to whole re-reads with the
//! transition in the log and nothing on the wire beyond the answers.
//!
//! Needs Docker: the fixture starts its own Postgres.

use std::sync::Arc;
use std::time::Duration;

use connetto_core::messages::{
    AggregateChange, ControlMessage, SqliteValue, SubscriptionShape, SubscriptionSpec,
};
use connetto_core::test_support::TestGrantChecker;
use connetto_server::{
    AbuseConfig, ManagerBuilder, Materializer, PgReadConnector, PgSnapshotSource, RequestGuard,
    RuntimeWritableCatalog, SessionConfig, SessionManager, ThrottleConfig, TierLimits,
    pg_write_target,
};
use connetto_test_harness::change_feed::{Change, ChangeFeed};
use connetto_test_harness::{Client, ConnettoDefaults, Fixture, RosterAuth, committed_at};

const PG_DDL: &str = "CREATE TABLE orders (id INT PRIMARY KEY, status TEXT);";

/// A manager whose computed subscriptions read through connetto's connector.
type Manager = SessionManager<PgSnapshotSource, RosterAuth, ConnettoDefaults, PgReadConnector>;

fn manager(fixture: &Fixture) -> Arc<Manager> {
    manager_with_session(fixture, SessionConfig::default())
}

fn manager_with_session(fixture: &Fixture, session: SessionConfig) -> Arc<Manager> {
    manager_with_ddl(fixture, session, PG_DDL)
}

fn manager_with_ddl(fixture: &Fixture, session: SessionConfig, ddl: &str) -> Arc<Manager> {
    let guard = Arc::new(RequestGuard::new(
        ThrottleConfig::default()
            .with_identified(TierLimits::identified().with_read_timeout(Duration::from_secs(30))),
        AbuseConfig::default(),
    ));
    let pool = fixture.admin().clone();
    ManagerBuilder::new(
        Materializer::builder(connetto_test_harness::catalog(ddl))
            .with_write_catalog(RuntimeWritableCatalog::default())
            .with_read_connector(PgReadConnector::with_session_setup(pool.clone()))
            .build()
            .expect("build materializer"),
        PgSnapshotSource::new(pool.clone(), connetto_test_harness::catalog(ddl))
            .expect("snapshot source"),
        // A grouped count is global, so the policy never sees it.
        RosterAuth::granting_nobody(crate::served_tables(ddl)),
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(pool.clone()),
        pg_write_target::<ConnettoDefaults>(pool, connetto_test_harness::catalog(ddl)),
    )
    .with_guard(guard)
    .with_session(session)
    .build()
}

/// One in-process client on its own session.
fn connect(manager: &Arc<Manager>) -> Client {
    super::loopback_session::connect(|end| Arc::clone(manager).serve(end))
}

/// Pump the client for exactly `n` aggregate frames on `sub_id`.
async fn take_aggregates(
    client: &mut Client,
    sub_id: &str,
    n: usize,
) -> Vec<connetto_core::messages::AggregateUpdate> {
    let mut frames = Vec::with_capacity(n);
    while frames.len() < n {
        let ControlMessage::AggregateUpdate(update) = client.next_control().await else {
            panic!("expected an aggregate frame, {} of {n} seen", frames.len());
        };
        assert_eq!(update.sub_id, sub_id);
        frames.push(update);
    }
    frames
}

/// Run `sql` on the fixture's Postgres and dispatch `change`, the event it produced, stamped at that commit.
async fn apply(
    fixture: &Fixture,
    manager: &Arc<Manager>,
    feed: &mut ChangeFeed,
    sql: &str,
    change: Change,
) {
    fixture.exec(sql).await;
    let at = fixture.commit_now().await;
    manager
        .dispatch_event(&committed_at(feed.one(change), at))
        .await
        .expect("dispatch");
}

/// Seeds and deltas arrive keyed, a group born on the change stream arrives as a new keyed upsert, and emptying it again arrives as a keyed removal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grouped_subscription_delivers_per_group_deltas_with_the_key_populated() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP TABLE IF EXISTS orders CASCADE").await;
    fixture
        .exec("CREATE TABLE orders (id INT PRIMARY KEY, status TEXT)")
        .await;
    fixture
        .exec("INSERT INTO orders VALUES (1, 'open'), (2, 'open')")
        .await;
    let manager = manager(&fixture);

    let mut client = connect(&manager);
    client
        .handshake_with(
            "counter",
            &format!("user:{}", connetto_test_harness::ids::user("counter")),
        )
        .await;
    client
        .subscribe_spec(
            "by-status",
            SubscriptionSpec::new("SELECT status, COUNT(*) FROM orders GROUP BY status")
                .with_shape(SubscriptionShape::Groups),
        )
        .await;

    let columns = client.expect_aggregate_columns("by-status").await;
    assert_eq!(columns.columns.len(), 2);
    // The one seeded group arrives as a keyed upsert.
    let seed = take_aggregates(&mut client, "by-status", 1).await.remove(0);
    let AggregateChange::Upsert { key: open_key, row } = seed.change else {
        panic!("expected keyed seed");
    };
    assert_eq!(
        row,
        vec![
            SqliteValue::Text("open".to_owned()),
            SqliteValue::Integer(2)
        ]
    );

    let mut feed = ChangeFeed::default();
    let orders = feed.table("orders", &["id"]);
    apply(
        &fixture,
        &manager,
        &mut feed,
        "INSERT INTO orders VALUES (4, 'open')",
        orders.insert(&[("id", "4"), ("status", "open")]),
    )
    .await;
    let grew = take_aggregates(&mut client, "by-status", 1).await.remove(0);
    assert_eq!(
        grew.change,
        AggregateChange::Upsert {
            key: open_key.clone(),
            row: vec![
                SqliteValue::Text("open".to_owned()),
                SqliteValue::Integer(3)
            ],
        }
    );

    apply(
        &fixture,
        &manager,
        &mut feed,
        "INSERT INTO orders VALUES (100, 'done')",
        orders.insert(&[("id", "100"), ("status", "done")]),
    )
    .await;
    let born = take_aggregates(&mut client, "by-status", 1).await.remove(0);
    let AggregateChange::Upsert { key: done_key, row } = born.change else {
        panic!("expected keyed birth");
    };
    assert_ne!(done_key, open_key);
    assert_eq!(
        row,
        vec![
            SqliteValue::Text("done".to_owned()),
            SqliteValue::Integer(1)
        ]
    );
    apply(
        &fixture,
        &manager,
        &mut feed,
        "DELETE FROM orders WHERE id = 100",
        orders.delete(&[("id", "100"), ("status", "done")]),
    )
    .await;
    let removed = take_aggregates(&mut client, "by-status", 1).await.remove(0);
    assert_eq!(removed.change, AggregateChange::Remove { key: done_key });
}

/// The R82 done-when, second half: a seed past the group budget demotes at
/// install, the client keeps answering with full results (one row-shaped
/// frame carrying every group, produced by the whole re-read the demotion
/// asked for), and the log carries the transition the client is never told
/// about.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_demoted_subscription_answers_whole_and_logs_the_transition() {
    crate::logging::with_capture("a_demoted_subscription_answers_whole_and_logs_the_transition", |logs| async move {
            let fixture = Fixture::acquire().await;
            fixture.exec("DROP TABLE IF EXISTS orders CASCADE").await;
            fixture
                .exec("CREATE TABLE orders (id INT PRIMARY KEY, status TEXT)")
                .await;
            // One row per group, past the fold budget of 1024 groups.
            fixture
                .exec("INSERT INTO orders SELECT g, 'status-' || g FROM generate_series(1, 1025) AS g")
                .await;
            let manager = manager(&fixture);

            let mut client = connect(&manager);
            client.handshake_with("wide", &format!("user:{}", connetto_test_harness::ids::user("wide"))).await;
            client
                .subscribe_spec(
                    "by-status",
                    SubscriptionSpec::new("SELECT status, COUNT(*) FROM orders GROUP BY status")
                        .with_shape(SubscriptionShape::Groups),
                )
                .await;

            let columns = client.expect_aggregate_columns("by-status").await;
            assert_eq!(columns.columns.len(), 2);
            // The demoted first answer is one whole row-shaped frame, not keyed
            // upserts: the fold is gone, the whole re-read is the tier now.
            let whole = take_aggregates(&mut client, "by-status", 1).await.remove(0);
            let AggregateChange::Replace { rows } = whole.change else {
                panic!("expected whole answer");
            };
            assert_eq!(rows.len(), 1025, "every group is in the whole answer");
            assert!(rows.iter().all(|row| matches!(row.as_slice(), [SqliteValue::Text(_), SqliteValue::Integer(1)])));

            let named = logs
                .lines()
                .into_iter()
                .any(|line| line["message"] == "subscription changed maintenance tier");
            assert!(named, "the log names the transition");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_groups_keep_their_cells_and_distinct_keys_on_the_wire() {
    for (column_type, values, expected) in [
        (
            "UUID",
            "'00010203-0405-0607-0809-0a0b0c0d0e0f'",
            vec![(0_u8..16).collect::<Vec<_>>()],
        ),
        (
            "BYTEA",
            "'\\x80'), (2, '\\x81'",
            vec![vec![0x80], vec![0x81]],
        ),
    ] {
        let fixture = Fixture::acquire().await;
        fixture.exec("DROP TABLE IF EXISTS orders CASCADE").await;
        let ddl = format!("CREATE TABLE orders (id INT PRIMARY KEY, category {column_type});");
        fixture.exec(&ddl).await;
        fixture
            .exec(&format!("INSERT INTO orders VALUES (1, {values})"))
            .await;
        let manager = manager_with_ddl(&fixture, SessionConfig::default(), &ddl);
        let mut client = connect(&manager);
        client
            .handshake_with(
                "binary",
                &format!("user:{}", connetto_test_harness::ids::user("binary")),
            )
            .await;
        client
            .subscribe_spec(
                "groups",
                SubscriptionSpec::new("SELECT category, COUNT(*) FROM orders GROUP BY category")
                    .with_shape(SubscriptionShape::Groups),
            )
            .await;
        let columns = client.expect_aggregate_columns("groups").await;
        assert_eq!(columns.columns.len(), 2);
        assert_eq!(
            columns.columns[0],
            connetto_core::messages::ColumnType::Blob
        );
        let answers = take_aggregates(&mut client, "groups", expected.len()).await;
        let mut keys = Vec::new();
        let mut actual = Vec::new();
        for answer in answers {
            let AggregateChange::Upsert { key, row } = answer.change else {
                panic!("expected keyed binary group");
            };
            assert!(!keys.contains(&key));
            keys.push(key);
            let [SqliteValue::Blob(bytes), SqliteValue::Integer(1)] = row.as_slice() else {
                panic!("expected binary group and count");
            };
            actual.push(bytes.clone());
        }
        actual.sort();
        assert_eq!(actual, expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_grouped_answer_declares_columns_before_a_group_is_born() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP TABLE IF EXISTS orders CASCADE").await;
    fixture.exec(PG_DDL).await;
    let manager = manager(&fixture);
    let mut client = connect(&manager);
    client
        .handshake_with(
            "empty",
            &format!("user:{}", connetto_test_harness::ids::user("empty")),
        )
        .await;
    client
        .subscribe_spec(
            "groups",
            SubscriptionSpec::new("SELECT status, COUNT(*) FROM orders GROUP BY status")
                .with_shape(SubscriptionShape::Groups),
        )
        .await;
    let columns = client.expect_aggregate_columns("groups").await;
    assert_eq!(columns.columns.len(), 2);
    assert_eq!(
        columns.columns[0],
        connetto_core::messages::ColumnType::Text
    );
    assert!(matches!(client.barrier(41).await, ControlMessage::Pong(pong) if pong.nonce == 41));
    let mut feed = ChangeFeed::default();
    let orders = feed.table("orders", &["id"]);
    apply(
        &fixture,
        &manager,
        &mut feed,
        "INSERT INTO orders VALUES (1, 'new')",
        orders.insert(&[("id", "1"), ("status", "new")]),
    )
    .await;
    let update = take_aggregates(&mut client, "groups", 1).await.remove(0);
    let AggregateChange::Upsert { row, .. } = update.change else {
        panic!("expected new group");
    };
    assert_eq!(
        row,
        vec![SqliteValue::Text("new".to_owned()), SqliteValue::Integer(1)]
    );
}
