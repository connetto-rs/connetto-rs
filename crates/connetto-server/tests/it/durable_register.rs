//! A live owner's waking query is admitted at the engine's boundary through a `Register` receipt, and a refused one persists nothing (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use connetto_core::test_support::TestGrantChecker;
use connetto_server::durable::{
    DurableCallError, DurableHost, Folded, PgDurableStore, Settled, StoredInstance,
};
use connetto_server::{
    ManagerBuilder, Materializer, NoConnector, Oplog, OplogConfig, PgOplog, PgSnapshotSource,
    SessionManager, pg_write_target,
};
use connetto_test_harness::{ConnettoDefaults, Fixture, RosterAuth};
use diesel_async::SimpleAsyncConnection;
use sqlparser::dialect::PostgreSqlDialect;
use subql::backend::{Postgres, Value};
use subql::{
    DurableError, ParserDB, PgCommit, PgLsn, PgStreamingCdcSource, PgStreamingConfig, ReplayAnswer,
    ReplayTable, SubscriptionRequest, catalog_helpers,
};

use super::durable_boot::{ITEMS, SYSTEM, compiler, host, live};
use super::durable_ingest::insert;
use super::durable_store::{commit, fresh, owner};

/// The rows of `items` at the boundary, one row `(1, 5)`.
fn items() -> Vec<ReplayTable<Postgres>> {
    let catalog = ParserDB::parse::<PostgreSqlDialect>(ITEMS).expect("catalog");
    vec![ReplayTable {
        table_id: catalog_helpers::table_id::<Postgres, _>(&catalog, "items").expect("items"),
        rows: vec![vec![Value::Int(1), Value::Int(5)]],
    }]
}

fn costs(consumer: u64) -> SubscriptionRequest<subql::DefaultIds, Postgres> {
    SubscriptionRequest::new(consumer, "SELECT id, cost FROM items")
}

/// A first-booted host at `start` on `log`, whose live owners are `live`.
async fn booted(fixture: &Fixture, log: &str, live: &[u8], start: PgCommit) -> DurableHost {
    let (_oplog, _store) = fresh(fixture, log, start).await;
    let mut host = host(
        PgDurableStore::new(fixture.admin().clone(), log),
        Some(live),
    );
    assert_eq!(
        host.settle(SYSTEM, start.position(), || compiler(ITEMS))
            .await
            .expect("settle"),
        Settled::FirstBoot
    );
    host
}

/// The commit every host here first boots at, which is its admissions' boundary.
fn start() -> PgCommit {
    commit(1_000, 700)
}

async fn admit(
    host: &mut DurableHost,
    caller: u8,
    tables: Vec<ReplayTable<Postgres>>,
) -> Result<u64, DurableCallError> {
    let generation = host.generation();
    admit_for(host, caller, tables, generation).await
}

async fn admit_for(
    host: &mut DurableHost,
    caller: u8,
    tables: Vec<ReplayTable<Postgres>>,
    generation: u64,
) -> Result<u64, DurableCallError> {
    host.admit(
        owner(caller),
        costs(u64::from(caller)),
        tables,
        generation,
        || async { compiler(ITEMS) },
    )
    .await
}

/// Each admission takes the next id and stores its owner, and the admitted instance folds the commits that follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admitted_instance_is_stored_with_its_owner_and_folds_later_commits() {
    let fixture = Fixture::acquire().await;
    let start = start();
    let log = "r101_register_admit";
    let mut host = booted(&fixture, log, &[1, 2], start).await;
    let store = PgDurableStore::new(fixture.admin().clone(), log);

    assert_eq!(admit(&mut host, 1, items()).await.expect("admit"), 1);
    assert_eq!(admit(&mut host, 2, items()).await.expect("admit"), 2);
    assert_eq!(
        store.instances().await.expect("instances"),
        vec![live(1), live(2)]
    );

    let change = commit(1_100, 701);
    host.hold(insert(change, 1, 2, 7));
    assert!(matches!(
        host.fold(change, || async { compiler(ITEMS) })
            .await
            .expect("fold"),
        Folded::Receipt
    ));
    assert_eq!(
        store.unread().await.expect("unread"),
        [(1, change.position()), (2, change.position())].into()
    );
}

/// An owner whose session is no longer live is denied, and nothing is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_owner_is_denied_and_nothing_is_stored() {
    let fixture = Fixture::acquire().await;
    let log = "r101_register_dead";
    let mut host = booted(&fixture, log, &[1], start()).await;
    let store = PgDurableStore::new(fixture.admin().clone(), log);
    let revision = store.revision().await.expect("revision");

    assert!(matches!(
        admit(&mut host, 2, items()).await,
        Err(DurableCallError::Expired)
    ));
    assert_eq!(store.revision().await.expect("revision"), revision);
    assert_eq!(store.instances().await.expect("instances"), []);
}

/// An admission over the quota or missing a dependency is refused with the engine's reason, nothing is stored, and the id stays free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_admission_stores_nothing_and_keeps_its_id_free() {
    let fixture = Fixture::acquire().await;
    let log = "r101_register_refused";
    let mut host = booted(&fixture, log, &[1], start()).await;
    let store = PgDurableStore::new(fixture.admin().clone(), log);
    let revision = store.revision().await.expect("revision");

    assert!(matches!(
        admit(&mut host, 1, Vec::new()).await,
        Err(DurableCallError::Refused(DurableError::Replay(_)))
    ));
    let mut tight = host.with_quota(64);
    assert!(matches!(
        admit(&mut tight, 1, items()).await,
        Err(DurableCallError::Refused(DurableError::Capacity {
            quota: 64,
            ..
        }))
    ));
    assert_eq!(store.revision().await.expect("revision"), revision);
    assert_eq!(store.instances().await.expect("instances"), []);
    assert_eq!(store.next_instance().await.expect("next instance"), 1);
}

/// An admission behind an engine another process published stores nothing, and the host restores that engine, refusing an admission prepared for the engine it replaced, so the caller's next admission takes the id after the other process's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admission_behind_another_engine_is_superseded_and_restores_it() {
    let fixture = Fixture::acquire().await;
    let start = start();
    let log = "r101_register_superseded";
    let mut first = booted(&fixture, log, &[1, 2], start).await;
    let mut second = host(
        PgDurableStore::new(fixture.admin().clone(), log),
        Some(&[1, 2]),
    );
    assert!(matches!(
        second
            .settle(SYSTEM, start.position(), || compiler(ITEMS))
            .await
            .expect("settle"),
        Settled::Restored { .. }
    ));
    assert_eq!(admit(&mut second, 2, items()).await.expect("admit"), 1);

    let stale = first.generation();
    assert!(matches!(
        admit(&mut first, 1, items()).await,
        Err(DurableCallError::Superseded)
    ));
    assert!(matches!(
        admit_for(&mut first, 1, items(), stale).await,
        Err(DurableCallError::Superseded)
    ));
    assert_eq!(admit(&mut first, 1, items()).await.expect("admit"), 2);
    let stored = |instance, by| StoredInstance {
        instance,
        owner: owner(by),
        retired: None,
    };
    assert_eq!(
        PgDurableStore::new(fixture.admin().clone(), log)
            .instances()
            .await
            .expect("instances"),
        vec![stored(1, 2), stored(2, 1)]
    );
}

type FeedManager =
    SessionManager<PgSnapshotSource, RosterAuth, ConnettoDefaults, NoConnector, PgOplog>;

/// A manager hosting the durable engine of the change log `log` with `owner(1)` live and registrations given `deadline`, ingesting a live feed of `{log}_items` through its own slot, which held one row `(1, 5)` before the slot existed.
async fn feed(
    fixture: &Fixture,
    log: &str,
    deadline: Duration,
) -> (Arc<FeedManager>, tokio::task::JoinHandle<()>, PgOplog) {
    let table = format!("{log}_items");
    let ddl = format!("CREATE TABLE {table} (id INT PRIMARY KEY, cost INT);");
    fixture
        .setup(&[
            &format!(
                "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots WHERE slot_name = '{log}_slot'"
            ),
            &format!("DROP PUBLICATION IF EXISTS {log}_pub"),
            &format!("DROP TABLE IF EXISTS {table}"),
            &ddl,
            &format!("INSERT INTO {table} VALUES (1, 5)"),
            &format!("CREATE PUBLICATION {log}_pub FOR TABLE {table}"),
            &format!("SELECT pg_create_logical_replication_slot('{log}_slot', 'pgoutput')"),
        ])
        .await;
    let (oplog, store) = fresh(fixture, log, start()).await;
    let manager = ManagerBuilder::new(
        Materializer::builder(&ddl)
            .build()
            .expect("build materializer"),
        PgSnapshotSource::from_ddl(fixture.admin().clone(), &ddl).expect("snapshot source"),
        RosterAuth::granting("alice", crate::served_tables(&ddl)),
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), &ddl)
            .expect("build write target"),
    )
    .with_oplog(PgOplog::new(
        fixture.admin().clone(),
        log,
        OplogConfig::default(),
    ))
    .build();
    assert!(
        manager
            .install_durable(host(store, Some(&[1])).with_capture_deadline(deadline))
            .is_ok()
    );
    manager.settle_durable(SYSTEM).await.expect("settle");
    let catalog = ParserDB::parse::<PostgreSqlDialect>(&ddl).expect("catalog");
    let mut source = PgStreamingCdcSource::connect(
        PgStreamingConfig::new(
            fixture.admin_url(),
            format!("{log}_slot"),
            format!("{log}_pub"),
        ),
        catalog,
    )
    .await
    .expect("connect the feed");
    let ingest = tokio::spawn({
        let manager = Arc::clone(&manager);
        async move {
            let ended = manager.ingest(&mut source, &mut |_| {}).await;
            panic!("the feed ended: {ended:?}");
        }
    });
    (manager, ingest, oplog)
}

/// Wait, at most 30 seconds, until the durable receipt of `log` stands at or past `position`.
async fn folded_through(fixture: &Fixture, log: &str, position: PgLsn) {
    let store = PgDurableStore::new(fixture.admin().clone(), log);
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let stored = store.load().await.expect("load");
            if stored
                .receipt
                .is_some_and(|receipt| receipt.at.commit_lsn() >= position)
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the feed folds the commit within 30 seconds");
}

/// The rows of the answer `instance` holds in the engine a fresh host restores from the receipt of `log`.
async fn restored_answer(
    fixture: &Fixture,
    log: &str,
    oplog: &PgOplog,
    instance: u64,
) -> BTreeSet<(i64, i64)> {
    let mut check = host(
        PgDurableStore::new(fixture.admin().clone(), log),
        Some(&[1]),
    );
    let at = oplog
        .last_commit()
        .await
        .expect("last commit")
        .expect("a commit row")
        .position();
    let ddl = format!("CREATE TABLE {log}_items (id INT PRIMARY KEY, cost INT);");
    check
        .settle(SYSTEM, at, || compiler(&ddl))
        .await
        .expect("restore");
    let Some(ReplayAnswer::Rows(rows)) = check.engine().expect("engine").answer(instance) else {
        panic!("instance {instance} holds no row answer");
    };
    rows.iter()
        .map(|(row, count)| match (row.as_slice(), *count) {
            ([Value::Int(id), Value::Int(cost)], 1) => (*id, *cost),
            other => panic!("unexpected answer row {other:?}"),
        })
        .collect()
}

/// A registration while writes keep landing captures the rows at its consistent point, folds every later commit once, and stores its owner, so the restored answer is the whole table.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_through_the_feed_answers_the_whole_table() {
    let fixture = Fixture::acquire().await;
    let log = "r101_register_feed";
    let (manager, ingest, oplog) = feed(&fixture, log, Duration::from_secs(30)).await;
    let writer = tokio::spawn({
        let pool = fixture.admin().clone();
        async move {
            for id in 2..40 {
                connetto_test_harness::exec(
                    &pool,
                    &format!("INSERT INTO {log}_items VALUES ({id}, {id})"),
                )
                .await;
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
    });

    let instance = manager
        .register_durable(owner(1), costs_of(log))
        .await
        .expect("register");
    writer.await.expect("writer");
    let store = PgDurableStore::new(fixture.admin().clone(), log);
    let before = store.wal_insert_position().await.expect("insert position");
    fixture
        .exec(&format!("INSERT INTO {log}_items VALUES (100, 100)"))
        .await;
    folded_through(&fixture, log, before).await;

    assert_eq!(instance, 1);
    assert_eq!(store.instances().await.expect("instances"), vec![live(1)]);
    let mut expected: BTreeSet<_> = (2..40).map(|id| (id, id)).collect();
    expected.extend([(1, 5), (100, 100)]);
    assert_eq!(
        restored_answer(&fixture, log, &oplog, instance).await,
        expected
    );
    ingest.abort();
}

/// A capture held up past the deadline by an open transaction fails the registration with nothing stored, and the deferred commits fold so the feed keeps going and the next registration is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_past_its_deadline_stores_nothing_and_the_feed_continues() {
    let fixture = Fixture::acquire().await;
    let log = "r101_register_late";
    let (manager, ingest, oplog) = feed(&fixture, log, Duration::from_secs(2)).await;
    let mut blocker = fixture.admin().get().await.expect("blocker connection");
    blocker
        .batch_execute(&format!("BEGIN; INSERT INTO {log}_items VALUES (50, 50)"))
        .await
        .expect("open a transaction");
    fixture
        .exec(&format!("INSERT INTO {log}_items VALUES (2, 2)"))
        .await;

    assert!(matches!(
        manager.register_durable(owner(1), costs_of(log)).await,
        Err(DurableCallError::TimedOut)
    ));
    let store = PgDurableStore::new(fixture.admin().clone(), log);
    assert_eq!(store.instances().await.expect("instances"), []);
    blocker.batch_execute("COMMIT").await.expect("commit");
    drop(blocker);

    let instance = manager
        .register_durable(owner(1), costs_of(log))
        .await
        .expect("register after the blocker ended");
    let before = store.wal_insert_position().await.expect("insert position");
    fixture
        .exec(&format!("INSERT INTO {log}_items VALUES (3, 3)"))
        .await;
    folded_through(&fixture, log, before).await;
    assert_eq!(instance, 1);
    assert_eq!(
        restored_answer(&fixture, log, &oplog, instance).await,
        BTreeSet::from([(1, 5), (2, 2), (3, 3), (50, 50)])
    );
    ingest.abort();
}

fn costs_of(log: &str) -> SubscriptionRequest<subql::DefaultIds, Postgres> {
    SubscriptionRequest::new(1, format!("SELECT id, cost FROM {log}_items"))
}
