//! A live owner's waking query is admitted at the engine's boundary through a `Register` receipt, and a refused one persists nothing (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use connetto_core::test_support::TestGrantChecker;
use connetto_server::durable::{
    DurableCallError, DurableHost, Folded, PgDurableStore, Retirement, Settled, StoredInstance,
};
use connetto_server::session::ReconnectEvent;
use connetto_server::{
    ManagerBuilder, Materializer, NoConnector, Oplog, OplogConfig, PgOplog, PgSnapshotSource,
    SessionManager, pg_write_target,
};
use connetto_test_harness::{ConnettoDefaults, Fixture, RosterAuth};
use diesel_async::SimpleAsyncConnection;
use subql::backend::{Pg18, Postgres, Value};
use subql::{
    CdcSource, DurableError, PgChangeEvent, PgCommit, PgCommitPosition, PgLsn,
    PgStreamingCdcSource, PgStreamingConfig, ReplayAnswer, ReplayTable, SubscriptionRequest,
    catalog_helpers,
};

use super::durable_boot::{ITEMS, SYSTEM, compiler, host, live, retired};
use super::durable_ingest::insert;
use super::durable_store::{commit, declaration, fresh, major_of, owner, registrant};

/// The rows of `items` at the boundary, one row `(1, 5)`.
fn items() -> Vec<ReplayTable<Pg18>> {
    let catalog = connetto_test_harness::catalog(ITEMS);
    vec![ReplayTable {
        table_id: catalog_helpers::table_id::<Postgres>(&catalog, "items").expect("items"),
        rows: vec![vec![Value::Int(1), Value::Int(5)]],
    }]
}

fn costs(consumer: u64) -> SubscriptionRequest<subql::DefaultIds, Pg18> {
    SubscriptionRequest::new(consumer, "SELECT id, cost FROM items")
}

/// A first-booted host at `start` on `log`, whose live owners are `live`.
async fn booted(fixture: &Fixture, log: &str, live: &[u8], start: PgCommit) -> DurableHost {
    let (_oplog, _store) = fresh(fixture, log, start).await;
    let mut host = host(
        PgDurableStore::new(fixture.admin().clone(), major_of(log)),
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
    tables: Vec<ReplayTable<Pg18>>,
) -> Result<u64, DurableCallError> {
    let generation = host.generation();
    admit_for(host, caller, tables, generation).await
}

async fn admit_for(
    host: &mut DurableHost,
    caller: u8,
    tables: Vec<ReplayTable<Pg18>>,
    generation: u64,
) -> Result<u64, DurableCallError> {
    host.admit(
        &registrant(caller),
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
    let store = PgDurableStore::new(fixture.admin().clone(), major_of(log));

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
    let store = PgDurableStore::new(fixture.admin().clone(), major_of(log));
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
    let store = PgDurableStore::new(fixture.admin().clone(), major_of(log));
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
        PgDurableStore::new(fixture.admin().clone(), major_of(log)),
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
        PgDurableStore::new(fixture.admin().clone(), major_of(log))
            .instances()
            .await
            .expect("instances"),
        vec![stored(1, 2), stored(2, 1)]
    );
}

pub(super) type FeedManager =
    SessionManager<PgSnapshotSource, RosterAuth, ConnettoDefaults, NoConnector, PgOplog>;

/// A manager hosting no durable engine over the change log `log` and its empty durable store, with a table `{log}_items` holding one row `(1, 5)` that a slot of its own follows from there, whose roster grants alice.
pub(super) async fn unhosted(
    fixture: &Fixture,
    log: &str,
) -> (Arc<FeedManager>, PgOplog, PgDurableStore) {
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
        Materializer::builder(connetto_test_harness::catalog(&ddl))
            .build()
            .expect("build materializer"),
        PgSnapshotSource::new(
            fixture.admin().clone(),
            connetto_test_harness::catalog(&ddl),
        )
        .expect("snapshot source"),
        RosterAuth::granting("alice", crate::served_tables(&ddl)),
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(
            fixture.admin().clone(),
            connetto_test_harness::catalog(&ddl),
        ),
    )
    .with_oplog(PgOplog::new(
        fixture.admin().clone(),
        major_of(log),
        OplogConfig::default(),
    ))
    .build();
    (manager, oplog, store)
}

/// The manager of [`unhosted`] hosting the settled engine `host` makes of the log's store.
async fn hosting_with(
    fixture: &Fixture,
    log: &str,
    host: impl FnOnce(PgDurableStore) -> DurableHost,
) -> (Arc<FeedManager>, PgOplog) {
    let (manager, oplog, store) = unhosted(fixture, log).await;
    assert!(manager.install_durable(host(store)).is_ok());
    manager.settle_durable(SYSTEM).await.expect("settle");
    (manager, oplog)
}

/// The manager of [`hosting_with`] with `owner(1)` live and registrations given `deadline`.
async fn hosting(fixture: &Fixture, log: &str, deadline: Duration) -> (Arc<FeedManager>, PgOplog) {
    hosting_with(fixture, log, |store| {
        host(store, Some(&[1])).with_capture_deadline(deadline)
    })
    .await
}

/// The manager of [`hosting`] ingesting the live feed of its slot, with the count of read retries the ingest reported.
async fn feed(
    fixture: &Fixture,
    log: &str,
    deadline: Duration,
) -> (
    Arc<FeedManager>,
    tokio::task::JoinHandle<()>,
    PgOplog,
    Arc<AtomicUsize>,
) {
    feed_with(fixture, log, |store| {
        host(store, Some(&[1])).with_capture_deadline(deadline)
    })
    .await
}

/// The manager of [`hosting_with`] ingesting the live feed of its slot, with the count of read retries the ingest reported.
pub(super) async fn feed_with(
    fixture: &Fixture,
    log: &str,
    host: impl FnOnce(PgDurableStore) -> DurableHost,
) -> (
    Arc<FeedManager>,
    tokio::task::JoinHandle<()>,
    PgOplog,
    Arc<AtomicUsize>,
) {
    let (manager, oplog) = hosting_with(fixture, log, host).await;
    let ddl = format!("CREATE TABLE {log}_items (id INT PRIMARY KEY, cost INT);");
    let catalog = connetto_test_harness::catalog(&ddl);
    let mut source = PgStreamingCdcSource::connect(
        PgStreamingConfig::new(
            fixture.admin_url(),
            format!("{log}_slot"),
            format!("{log}_pub"),
        ),
        subql::PgDieselDatabase::clone(&catalog),
    )
    .await
    .expect("connect the feed");
    let retries = Arc::new(AtomicUsize::new(0));
    let ingest = tokio::spawn({
        let manager = Arc::clone(&manager);
        let retries = Arc::clone(&retries);
        async move {
            let ended = manager
                .ingest(&mut source, &mut |event| {
                    if matches!(event, ReconnectEvent::ReadRetrying { .. }) {
                        retries.fetch_add(1, Ordering::Relaxed);
                    }
                })
                .await;
            panic!("the feed ended: {ended:?}");
        }
    });
    (manager, ingest, oplog, retries)
}

/// Wait, at most 30 seconds, until the durable receipt of `log` stands at or past `position`.
async fn folded_through(fixture: &Fixture, log: &str, position: PgLsn) {
    let store = PgDurableStore::new(fixture.admin().clone(), major_of(log));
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
        PgDurableStore::new(fixture.admin().clone(), major_of(log)),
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
    let (manager, ingest, oplog, _) = feed(&fixture, log, Duration::from_secs(30)).await;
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
        .register_durable(owner(1), declaration(), costs_of(log))
        .await
        .expect("register");
    writer.await.expect("writer");
    let store = PgDurableStore::new(fixture.admin().clone(), major_of(log));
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
    let (manager, ingest, oplog, _) = feed(&fixture, log, Duration::from_secs(2)).await;
    let mut blocker = fixture.admin().get().await.expect("blocker connection");
    blocker
        .batch_execute(&format!("BEGIN; INSERT INTO {log}_items VALUES (50, 50)"))
        .await
        .expect("open a transaction");
    fixture
        .exec(&format!("INSERT INTO {log}_items VALUES (2, 2)"))
        .await;

    assert!(matches!(
        manager
            .register_durable(owner(1), declaration(), costs_of(log))
            .await,
        Err(DurableCallError::TimedOut)
    ));
    let store = PgDurableStore::new(fixture.admin().clone(), major_of(log));
    assert_eq!(store.instances().await.expect("instances"), []);
    blocker.batch_execute("COMMIT").await.expect("commit");
    drop(blocker);

    let instance = manager
        .register_durable(owner(1), declaration(), costs_of(log))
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

/// The owner acknowledges and removes its instance through the manager, and another session is denied both.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owner_acknowledges_and_removes_its_instance_through_the_manager() {
    let fixture = Fixture::acquire().await;
    let log = "r101_register_calls";
    let (manager, ingest, oplog, _) = feed(&fixture, log, Duration::from_secs(30)).await;
    let instance = manager
        .register_durable(owner(1), declaration(), costs_of(log))
        .await
        .expect("register");
    let store = PgDurableStore::new(fixture.admin().clone(), major_of(log));
    let before = store.wal_insert_position().await.expect("insert position");
    fixture
        .exec(&format!("INSERT INTO {log}_items VALUES (2, 2)"))
        .await;
    folded_through(&fixture, log, before).await;
    let changed = oplog
        .last_commit()
        .await
        .expect("last commit")
        .expect("a commit row")
        .position();
    assert_eq!(
        store.unread().await.expect("unread"),
        BTreeMap::from([(instance, changed)])
    );

    assert!(matches!(
        manager.acknowledge_durable(owner(2), instance, changed).await,
        Err(DurableCallError::Denied(denied)) if denied == instance
    ));
    assert!(matches!(
        manager.remove_durable(owner(2), instance, Retirement::Released).await,
        Err(DurableCallError::Denied(denied)) if denied == instance
    ));
    manager
        .acknowledge_durable(owner(1), instance, changed)
        .await
        .expect("acknowledge");
    assert_eq!(store.unread().await.expect("unread"), BTreeMap::new());
    manager
        .remove_durable(owner(1), instance, Retirement::Released)
        .await
        .expect("remove");
    assert_eq!(
        store.instances().await.expect("instances"),
        vec![retired(instance, Retirement::Released)]
    );
    ingest.abort();
}

/// A receipt the store refuses for a while holds the feed, reporting each retry, and the commit folds once the store answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_receipt_the_store_refuses_for_a_while_folds_once_it_answers() {
    let fixture = Fixture::acquire().await;
    let log = "r101_register_retry";
    let major = major_of(log);
    let (manager, ingest, oplog, retries) = feed(&fixture, log, Duration::from_secs(30)).await;
    let instance = manager
        .register_durable(owner(1), declaration(), costs_of(log))
        .await
        .expect("register");
    // The next two receipt writes fail as a serialization failure does.
    fixture
        .exec(&format!(
            "DROP SEQUENCE IF EXISTS {log}_writes; CREATE SEQUENCE {log}_writes; \
             GRANT USAGE ON SEQUENCE {log}_writes TO connetto_log_service; \
             CREATE OR REPLACE FUNCTION {log}_fail() RETURNS trigger AS $$ BEGIN \
                 IF nextval('{log}_writes') <= 2 THEN \
                     RAISE EXCEPTION 'serialization' USING ERRCODE = '40001'; \
                 END IF; \
                 RETURN NEW; \
             END $$ LANGUAGE plpgsql; \
             DROP TRIGGER IF EXISTS {log}_fail ON connetto_durable_receipts; \
             CREATE TRIGGER {log}_fail BEFORE UPDATE ON connetto_durable_receipts \
                 FOR EACH ROW WHEN (NEW.major = {major}) EXECUTE FUNCTION {log}_fail()"
        ))
        .await;

    let store = PgDurableStore::new(fixture.admin().clone(), major_of(log));
    let before = store.wal_insert_position().await.expect("insert position");
    fixture
        .exec(&format!("INSERT INTO {log}_items VALUES (2, 2)"))
        .await;
    folded_through(&fixture, log, before).await;
    ingest.abort();

    assert_eq!(retries.load(Ordering::Relaxed), 2);
    assert_eq!(
        restored_answer(&fixture, log, &oplog, instance).await,
        BTreeSet::from([(1, 5), (2, 2)])
    );
    fixture
        .exec(&format!(
            "DROP TRIGGER {log}_fail ON connetto_durable_receipts; DROP FUNCTION {log}_fail(); \
             DROP SEQUENCE {log}_writes"
        ))
        .await;
}

/// A feed that delivers nothing and cannot capture.
struct Idle;

scripted_feed!(Idle);

impl CdcSource for Idle {
    type Commit = PgCommit;
    type Event = PgChangeEvent;
    type Relation = core::convert::Infallible;
    type Error = std::io::Error;

    fn next_item(
        &mut self,
    ) -> impl Future<Output = Result<Option<subql::SourceItemOf<Self>>, Self::Error>> + Send {
        std::future::pending()
    }

    fn ack(
        &mut self,
        _upto: PgCommitPosition,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send {
        std::future::ready(Ok(()))
    }
}

/// A capture the feed cannot take answers the caller with its failure, and nothing is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_capture_is_the_answer_and_stores_nothing() {
    let fixture = Fixture::acquire().await;
    let log = "r101_register_uncaptured";
    let (manager, _oplog) = hosting(&fixture, log, Duration::from_secs(30)).await;
    let ingest = tokio::spawn({
        let manager = Arc::clone(&manager);
        async move {
            let ended = manager.ingest(&mut Idle, &mut |_| {}).await;
            panic!("the feed ended: {ended:?}");
        }
    });

    assert!(matches!(
        manager
            .register_durable(owner(1), declaration(), costs_of(log))
            .await,
        Err(DurableCallError::Capture(_))
    ));
    assert_eq!(
        PgDurableStore::new(fixture.admin().clone(), major_of(log))
            .instances()
            .await
            .expect("instances"),
        []
    );
    ingest.abort();
}

fn costs_of(log: &str) -> SubscriptionRequest<subql::DefaultIds, Pg18> {
    SubscriptionRequest::new(1, format!("SELECT id, cost FROM {log}_items"))
}

/// The id the manager's catalog gives `{log}_items`.
pub(super) fn items_of(log: &str) -> subql::TableId {
    let ddl = format!("CREATE TABLE {log}_items (id INT PRIMARY KEY, cost INT);");
    let catalog = connetto_test_harness::catalog(&ddl);
    catalog_helpers::table_id::<Postgres>(&catalog, &format!("{log}_items")).expect("items")
}

/// A registration over a table drift refused before its admission is refused, and nothing is stored for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_over_a_refused_table_is_refused() {
    let fixture = Fixture::acquire().await;
    let log = "r101_register_refused";
    let (manager, ingest, _oplog, _) = feed(&fixture, log, Duration::from_secs(30)).await;
    manager
        .refuse_table(items_of(log), Vec::new())
        .await
        .expect("refuse");

    let registered = manager
        .register_durable(owner(1), declaration(), costs_of(log))
        .await;
    assert!(
        matches!(&registered, Err(DurableCallError::RefusedTable(table)) if *table == format!("{log}_items")),
        "answered {registered:?}"
    );
    assert_eq!(
        PgDurableStore::new(fixture.admin().clone(), major_of(log))
            .instances()
            .await
            .expect("instances"),
        []
    );
    ingest.abort();
}
