//! Materializer-level coverage for the fold aggregate path.
//!
//! Tests registration classification (fold aggregate versus row) and the
//! in-process fold, calling the public [`Materializer`] API directly without
//! the session, routing, or transport layers, so a regression in the register
//! split or the dispatch fold surfaces here before the full end-to-end loop.

use connetto_core::messages::{AggregateChange, SqliteValue};
use connetto_server::{Materializer, Registration, SeedPlan};
use subql::backend::{ScalarFamily, Value as PgValue};
use subql::{CdcSource, PgSqliteEmuSource, SourceItem};

const PG_DDL: &str = "CREATE TABLE orders (id INT PRIMARY KEY, quantity INT, ts TIMESTAMPTZ);";

#[test]
fn register_classifies_fold_aggregate_and_row() {
    let mut mat = Materializer::builder(PG_DDL)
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
    // The seed's initial value arrives in FoldSeeded.changes, not through
    // dispatch: nothing has changed yet, so there is nothing to dispatch.
    // Later changes flow through dispatch, which
    // dispatch_folds_an_installed_ungrouped_count pins.
    let mut mat = Materializer::builder(PG_DDL)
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

#[tokio::test]
async fn dispatch_without_installed_fold_yields_no_computed() {
    // Registering a fold but never installing its seed must produce no
    // computed output: the engine holds buffered changes until the session
    // calls install_fold_seed.
    let mut mat = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    mat.register(1, "SELECT COUNT(*) FROM orders")
        .expect("register");

    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, quantity) VALUES (1, 10)")
        .expect("execute dml");
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        let dispatched = mat.dispatch(&event).await.expect("dispatch");
        assert!(
            dispatched.computed.is_empty(),
            "no fold seed installed, so no computed change should be produced",
        );
    }
}

/// The U11 acceptance, pinned here so the channel can never silently close
/// again: an installed ungrouped fold updates through dispatch itself.
#[tokio::test]
async fn dispatch_folds_an_installed_ungrouped_count() {
    let mut mat = Materializer::builder(PG_DDL)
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

    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, quantity) VALUES (1, 10)")
        .expect("execute dml");
    let mut folded = Vec::new();
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        folded.extend(mat.dispatch(&event).await.expect("dispatch").computed);
    }
    assert_eq!(folded.len(), 1, "one insert moves the count exactly once");
    assert_eq!(folded[0].subscription_id, cap.subscription_id);
    assert_eq!(
        folded[0].change,
        AggregateChange::Replace {
            rows: vec![vec![SqliteValue::Integer(1)]],
        }
    );
}

/// Grouped folds emit keyed rows and remove empty groups.
#[tokio::test]
async fn dispatch_folds_a_grouped_count_per_group() {
    const GROUPED_DDL: &str =
        "CREATE TABLE orders (id INT PRIMARY KEY, quantity INT, status TEXT);";
    let mut mat = Materializer::builder(GROUPED_DDL)
        .build()
        .expect("build materializer");
    let Registration::Computed(cap) = mat
        .register(1, "SELECT status, COUNT(*) FROM orders GROUP BY status")
        .expect("register grouped")
    else {
        panic!("expected a computed subscription");
    };
    let SeedPlan::Fold { bootstrap } = &cap.seed else {
        panic!("a grouped accumulable registers as a fold");
    };
    assert_eq!(bootstrap.group_columns, 1, "one group column");

    // Two groups as the table stands: one 'a' row (id 1), one 'b' row (id 2).
    let seeded = mat
        .install_fold_seed(
            cap.subscription_id,
            vec![
                vec![
                    PgValue::String("a".to_owned()),
                    PgValue::Int(1),
                    PgValue::Int(1),
                ],
                vec![
                    PgValue::String("b".to_owned()),
                    PgValue::Int(1),
                    PgValue::Int(1),
                ],
            ],
            None,
        )
        .expect("seed grouped fold");
    assert!(
        !seeded.needs_snapshot,
        "two groups sit far under the budget"
    );
    assert_eq!(seeded.changes.len(), 2, "one initial value per group");
    let AggregateChange::Upsert { key: key_a, row } = &seeded.changes[0].change else {
        panic!("expected a keyed seed");
    };
    let key_a = key_a.clone();
    assert_eq!(
        row,
        &vec![SqliteValue::Text("a".to_owned()), SqliteValue::Integer(1)]
    );
    assert!(seeded.changes.iter().all(|change| matches!(
        &change.change, AggregateChange::Upsert { row, .. }
            if row.last() == Some(&SqliteValue::Integer(1))
    )));

    // One source holds the baseline the seed already counts (the 'a' and 'b'
    // rows). Their events are drained without dispatching: the canned seed
    // and the emu share no clock, so the test does by hand what read_at does
    // against a real source, keeping already-counted rows out of the fold.
    let mut source = PgSqliteEmuSource::open_in_memory(GROUPED_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, quantity, status) VALUES (1, 10, 'a'), (2, 20, 'b')")
        .expect("baseline rows");
    while source.next_item().await.expect("poll source").is_some() {}

    source
        .execute_sql("INSERT INTO orders (id, quantity, status) VALUES (3, 30, 'a')")
        .expect("insert into a");
    let mut moved = Vec::new();
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        moved.extend(mat.dispatch(&event).await.expect("dispatch").computed);
    }
    assert_eq!(moved.len(), 1, "only the touched group moves");
    assert_eq!(
        moved[0].change,
        AggregateChange::Upsert {
            key: key_a.clone(),
            row: vec![SqliteValue::Text("a".to_owned()), SqliteValue::Integer(2)],
        }
    );

    source
        .execute_sql("DELETE FROM orders WHERE status = 'b'")
        .expect("delete b");
    let mut removed = Vec::new();
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        removed.extend(mat.dispatch(&event).await.expect("dispatch").computed);
    }
    assert_eq!(removed.len(), 1, "the emptied group produces one removal");
    assert!(matches!(&removed[0].change, AggregateChange::Remove { key } if key != &key_a));
}

/// R82's demotion assertion: a seed whose groups already exceed the budget
/// demotes at install, answering by whole re-read from then on, with the
/// transition logged and counted rather than told to the client.
#[tokio::test]
async fn a_seed_past_the_group_budget_demotes_to_a_whole_read() {
    const GROUPED_DDL: &str =
        "CREATE TABLE orders (id INT PRIMARY KEY, quantity INT, status TEXT);";
    let mut mat = Materializer::builder(GROUPED_DDL)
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
    let mut data = pg_walstream::RowData::with_capacity(columns.len());
    for (name, value) in columns {
        data.push(
            std::sync::Arc::from(*name),
            pg_walstream::ColumnValue::text(value),
        );
    }
    let change =
        pg_walstream::ChangeEvent::insert("public", "orders", 0, data, pg_walstream::Lsn::new(1));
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
    let mut mat = Materializer::builder(PG_DDL)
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
        let mut materializer = Materializer::builder(&ddl).build().expect("materializer");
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
