//! Materializer-level coverage for the fold aggregate path.
//!
//! Tests registration classification (fold aggregate versus row) and the
//! in-process fold, calling the public [`Materializer`] API directly without
//! the session, routing, or transport layers, so a regression in the register
//! split or the dispatch fold surfaces here before the full end-to-end loop.

use connetto_core::messages::{AggregateChange, SqliteValue};
use connetto_server::{Materializer, Registration, SeedPlan};
use connetto_test_harness::change_feed::ChangeFeed;
use subql::backend::{ScalarFamily, Value as PgValue};

const PG_DDL: &str = "CREATE TABLE orders (id INT PRIMARY KEY, quantity INT, ts TIMESTAMPTZ);";

#[test]
fn register_classifies_fold_aggregate_and_row() {
    let mut mat = Materializer::builder(connetto_test_harness::catalog(PG_DDL))
        .build()
        .expect("build materializer");

    let Registration::Computed(cap) = mat
        .register(1, "SELECT COUNT(*) FROM orders")
        .expect("register count")
    else {
        panic!("COUNT(*) should register as a computed subscription");
    };
    assert_eq!(cap.consumer_id, 1);
    let SeedPlan::Fold { bootstrap } = &cap.seed else {
        panic!("ungrouped COUNT(*) should seed as a fold");
    };
    assert_eq!(bootstrap.group_columns, 0, "COUNT(*) is ungrouped");
    assert_eq!(bootstrap.kinds, vec![ScalarFamily::Int]);
    assert!(
        bootstrap.query.sql().contains("COUNT(*)"),
        "bootstrap SQL should carry the aggregate, got {:?}",
        bootstrap.query,
    );

    let row = mat
        .register(2, "SELECT * FROM orders WHERE quantity > 0")
        .expect("register row");
    assert!(
        matches!(row, Registration::Row(_)),
        "SELECT * should register as a row subscription",
    );
}

#[tokio::test]
async fn install_fold_seed_delivers_initial_computed_value() {
    let mut mat = Materializer::builder(connetto_test_harness::catalog(PG_DDL))
        .build()
        .expect("build materializer");
    let Registration::Computed(cap) = mat
        .register(1, "SELECT COUNT(*) FROM orders")
        .expect("register")
    else {
        panic!("expected a computed subscription");
    };
    let SeedPlan::Fold { .. } = &cap.seed else {
        panic!("expected a fold seed plan");
    };

    // The seed delivers the initial count.
    let seeded = mat
        .install_fold_seed(cap.subscription_id, vec![vec![PgValue::Int(0)]], None)
        .expect("seed fold");
    assert!(
        !seeded.needs_snapshot,
        "COUNT(*) fold should not demote to snapshot"
    );
    assert_eq!(
        seeded.changes[0].change,
        AggregateChange::Replace {
            rows: vec![vec![SqliteValue::Integer(0)]]
        },
    );

    // Seeding with a non-zero count delivers the actual count.
    let Registration::Computed(cap2) = mat
        .register(2, "SELECT COUNT(*) FROM orders")
        .expect("register second")
    else {
        panic!("expected a computed subscription");
    };
    let seeded2 = mat
        .install_fold_seed(cap2.subscription_id, vec![vec![PgValue::Int(42)]], None)
        .expect("seed second fold");
    assert_eq!(
        seeded2
            .changes
            .iter()
            .map(|change| change.change.clone())
            .collect::<Vec<_>>(),
        vec![AggregateChange::Replace {
            rows: vec![vec![SqliteValue::Integer(42)]]
        }],
        "seed with 42 delivers 42"
    );
}

/// R82's demotion assertion: a seed whose groups already exceed the budget
/// demotes at install, answering by whole re-read from then on, with the
/// transition logged and counted rather than told to the client.
#[tokio::test]
async fn a_seed_past_the_group_budget_demotes_to_a_whole_read() {
    const GROUPED_DDL: &str =
        "CREATE TABLE orders (id INT PRIMARY KEY, quantity INT, status TEXT);";
    let mut mat = Materializer::builder(connetto_test_harness::catalog(GROUPED_DDL))
        .build()
        .expect("build materializer");
    let Registration::Computed(cap) = mat
        .register(1, "SELECT status, COUNT(*) FROM orders GROUP BY status")
        .expect("register grouped")
    else {
        panic!("expected a computed subscription");
    };
    // One row per group, one past subql's default budget of 1024.
    let rows: Vec<Vec<PgValue<subql::backend::Postgres>>> = (0..=1024)
        .map(|group| {
            vec![
                PgValue::String(format!("g{group}")),
                PgValue::Int(1),
                PgValue::Int(1),
            ]
        })
        .collect();
    let seeded = mat
        .install_fold_seed(cap.subscription_id, rows, None)
        .expect("an over-budget seed demotes rather than failing");
    assert!(
        seeded.needs_snapshot,
        "the demotion leaves the first answer to the follow-up whole read",
    );
    assert!(
        seeded.changes.is_empty(),
        "no per-group values are delivered for a demoted seed",
    );
}

/// An insert into `orders` carrying `columns`, as the stream would deliver it.
fn orders_insert(columns: &[(&str, &str)], ordinal: u64) -> subql::PgChangeEvent {
    let mut feed = ChangeFeed::default();
    let orders = feed.table("orders", &["id"]);
    let change = feed.one(orders.insert(columns)).into_change();
    subql::PgChangeEvent::new(
        change,
        subql::PgCommitPosition::new(subql::PgLsn(1), subql::PgXid(1), ordinal),
    )
}

/// An event the wire cannot encode applies through the engine without a
/// patch, so the fold still counts it, the oplog keeps the event as a marker
/// the catchup refuses against, and the dispatch never fails on it.
#[tokio::test]
async fn an_event_that_cannot_be_encoded_is_applied_without_a_patch() {
    let mut mat = Materializer::builder(connetto_test_harness::catalog(PG_DDL))
        .build()
        .expect("build materializer");
    let Registration::Computed(cap) = mat
        .register(1, "SELECT COUNT(*) FROM orders")
        .expect("register")
    else {
        panic!("expected a computed subscription");
    };
    mat.install_fold_seed(cap.subscription_id, vec![vec![PgValue::Int(0)]], None)
        .expect("seed fold");

    // A `timestamptz` infinity, a value Postgres can hold but the wire
    // cannot carry, so the fold cannot encode the event.
    let drifted = orders_insert(&[("id", "1"), ("quantity", "10"), ("ts", "infinity")], 1);
    let dispatched = mat
        .dispatch(&drifted)
        .await
        .expect("an unencodable event no longer fails the dispatch");
    assert!(
        dispatched.patches.is_empty(),
        "the unencodable event owes no patch, and the dispatch owed one"
    );
    assert!(
        dispatched
            .record
            .as_ref()
            .is_some_and(|record| record.payload().is_none()),
        "the oplog keeps the unencodable event as a marker without a payload"
    );
    assert_eq!(
        dispatched.computed[0].change,
        AggregateChange::Replace {
            rows: vec![vec![SqliteValue::Integer(1)]],
        }
    );

    let valid = orders_insert(
        &[
            ("id", "2"),
            ("quantity", "20"),
            ("ts", "2026-01-01 00:00:00+00"),
        ],
        2,
    );
    let dispatched = mat.dispatch(&valid).await.expect("dispatch");
    assert_eq!(
        dispatched.computed[0].change,
        AggregateChange::Replace {
            rows: vec![vec![SqliteValue::Integer(2)]],
        }
    );
}

#[test]
fn grouped_seeds_preserve_uuid_and_invalid_utf8_bytes() {
    let uuid =
        sql_values::postgres::PgUuid::parse("00010203-0405-0607-0809-0a0b0c0d0e0f").expect("uuid");
    for (column_type, groups, expected) in [
        (
            "UUID",
            vec![PgValue::Uuid(uuid)],
            vec![(0_u8..16).collect::<Vec<_>>()],
        ),
        (
            "BYTEA",
            vec![PgValue::Bytes(vec![0x80]), PgValue::Bytes(vec![0x81])],
            vec![vec![0x80], vec![0x81]],
        ),
    ] {
        let ddl = format!("CREATE TABLE orders (id INT PRIMARY KEY, category {column_type});");
        let mut materializer = Materializer::builder(connetto_test_harness::catalog(&ddl))
            .build()
            .expect("materializer");
        let Registration::Computed(registration) = materializer
            .register(1, "SELECT category, COUNT(*) FROM orders GROUP BY category")
            .expect("register")
        else {
            panic!("expected computed")
        };
        let rows = groups
            .into_iter()
            .map(|group| vec![group, PgValue::Int(1), PgValue::Int(1)])
            .collect();
        let seeded = materializer
            .install_fold_seed(registration.subscription_id, rows, None)
            .expect("seed");
        assert_eq!(seeded.changes.len(), expected.len());
        let mut keys = Vec::new();
        for (change, bytes) in seeded.changes.iter().zip(expected) {
            let AggregateChange::Upsert { key, row } = &change.change else {
                panic!("expected keyed row");
            };
            assert_eq!(
                row,
                &vec![SqliteValue::Blob(bytes), SqliteValue::Integer(1)]
            );
            assert!(!keys.contains(&key));
            keys.push(key);
        }
        assert_eq!(
            materializer
                .computed_columns(registration.subscription_id)
                .expect("columns")[0],
            connetto_core::messages::ColumnType::Blob
        );
    }
}
