//! Each commit folds the row events its transaction carried into the durable engine, whose receipt persists with the commit row before the slot is acknowledged (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use std::collections::BTreeMap;

use connetto_server::Oplog;
use connetto_server::durable::{DurableHost, DurableHostError, Folded, PgDurableStore, Settled};
use connetto_test_harness::Fixture;
use subql::{
    DurableError, DurableFailure, DurableFailureCause, PgChangeEvent, PgCommit, PgCommitPosition,
    PgLsn, PgXid,
};

use super::durable_boot::{ITEMS, SYSTEM, compiler, earlier_process, host, live};
use super::durable_store::{commit, fresh, major_of};

/// An insert into `items` of `(id, cost)` at `ordinal` of the transaction `commit` closes.
pub(super) fn insert(commit: PgCommit, ordinal: u64, id: i32, cost: i32) -> PgChangeEvent {
    let mut data = pg_walstream::RowData::with_capacity(2);
    data.push(
        std::sync::Arc::from("id"),
        pg_walstream::ColumnValue::text(&id.to_string()),
    );
    data.push(
        std::sync::Arc::from("cost"),
        pg_walstream::ColumnValue::text(&cost.to_string()),
    );
    let change =
        pg_walstream::ChangeEvent::insert("public", "items", 0, data, pg_walstream::Lsn::new(1));
    let at = commit.position();
    PgChangeEvent::new(
        change,
        PgCommitPosition::new(at.commit_lsn(), at.xid(), ordinal),
    )
}

async fn fold(host: &mut DurableHost, commit: PgCommit) -> Folded {
    host.fold(commit, || async { compiler(ITEMS) })
        .await
        .expect("fold")
}

/// Fold `commit`, expecting a transient store failure that keeps the held events.
async fn fold_failing(host: &mut DurableHost, commit: PgCommit) {
    match host.fold(commit, || async { compiler(ITEMS) }).await {
        Err(DurableHostError::Store(error)) if error.is_transient() => {}
        other => panic!("expected a transient store failure, got {other:?}"),
    }
}

/// A host settled on a log whose earlier process admitted instance 1 over the row `(1, 5)`.
async fn restored(
    fixture: &Fixture,
    log: &str,
    start: PgCommit,
) -> (connetto_server::PgOplog, PgDurableStore, DurableHost) {
    let (oplog, store) = fresh(fixture, log, start).await;
    earlier_process(&store, start.position(), &[1]).await;
    let mut host = host(
        PgDurableStore::new(fixture.admin().clone(), major_of(log)),
        Some(&[1]),
    );
    assert_eq!(
        host.settle(SYSTEM, start.position(), || compiler(ITEMS))
            .await
            .expect("settle"),
        Settled::Restored {
            denied: Vec::new(),
            operator: Vec::new()
        }
    );
    (oplog, store, host)
}

/// A commit persists its receipt, the evidence of the answers it changed and the commit row in one transaction, and a redelivered commit writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_persists_its_receipt_with_the_commit_row() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (oplog, store, mut host) = restored(&fixture, "r101_ingest_fold", start).await;

    let first = commit(1_100, 701);
    host.hold(insert(first, 1, 2, 7));
    assert!(matches!(fold(&mut host, first).await, Folded::Receipt));
    let stored = store.load().await.expect("load");
    assert_eq!(stored.receipt.expect("receipt").at, first.position());
    assert_eq!(oplog.last_commit().await.expect("commit row"), Some(first));
    assert_eq!(
        store.unread().await.expect("unread"),
        BTreeMap::from([(1, first.position())])
    );

    assert!(matches!(fold(&mut host, first).await, Folded::Duplicate));
    let revision = store.revision().await.expect("revision");

    let quiet = commit(1_200, 702);
    assert!(matches!(fold(&mut host, quiet).await, Folded::Receipt));
    assert_eq!(
        store.revision().await.expect("revision"),
        revision.map(|r| r + 1)
    );
    assert_eq!(oplog.last_commit().await.expect("commit row"), Some(quiet));
    assert_eq!(
        store.unread().await.expect("unread"),
        BTreeMap::from([(1, first.position())]),
        "a commit that changes no answer leaves the evidence"
    );
}

/// The held events survive a reconnect only when the feed resumes right after the last of them, since the source redelivers nothing before that point.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_events_survive_a_reconnect_resuming_after_them() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (_oplog, store, mut host) = restored(&fixture, "r101_ingest_resume", start).await;

    let dropped = commit(1_100, 701);
    host.hold(insert(dropped, 1, 2, 7));
    host.resume_after(None);
    assert!(matches!(fold(&mut host, dropped).await, Folded::Receipt));
    assert_eq!(store.unread().await.expect("unread"), BTreeMap::new());

    let kept = commit(1_200, 702);
    host.hold(insert(kept, 1, 3, 8));
    host.pass(PgCommitPosition::new(PgLsn(1_200), PgXid(702), 2));
    host.resume_after(Some(PgCommitPosition::new(PgLsn(1_200), PgXid(702), 2)));
    assert!(matches!(fold(&mut host, kept).await, Folded::Receipt));
    assert_eq!(
        store.unread().await.expect("unread"),
        BTreeMap::from([(1, kept.position())])
    );
}

/// An instance whose operator refuses a commit fails alone in the commit's receipt, keeping its last valid boundary.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_fold_fails_only_its_instance() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (oplog, store, mut host) = restored(&fixture, "r101_ingest_refused", start).await;

    // The instance retains the row with id 1, so a second insert of it conflicts.
    let conflicting = commit(1_100, 701);
    host.hold(insert(conflicting, 1, 1, 9));
    assert!(matches!(
        fold(&mut host, conflicting).await,
        Folded::Receipt
    ));
    let failures = store.failures().await.expect("failures");
    assert!(
        matches!(
            failures.as_slice(),
            [DurableFailure { instance: 1, at, last_valid, cause: DurableFailureCause::Replay(_) }]
                if *at == conflicting.position() && *last_valid == start.position()
        ),
        "{failures:?}"
    );
    assert_eq!(store.instances().await.expect("instances"), vec![live(1)]);
    assert_eq!(
        oplog.last_commit().await.expect("commit row"),
        Some(conflicting)
    );
}

/// Events that do not belong to the commit fail the fold without retiring anyone, keeping them for the redelivery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_inconsistent_commit_fails_the_fold_and_retires_nobody() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (oplog, store, mut host) = restored(&fixture, "r101_ingest_inconsistent", start).await;
    let revision = store.revision().await.expect("revision");

    let elsewhere = commit(1_100, 701);
    let closing = commit(1_200, 702);
    host.hold(insert(elsewhere, 1, 2, 7));
    assert!(matches!(
        host.fold(closing, || async { compiler(ITEMS) }).await,
        Err(DurableHostError::Engine(DurableError::EventBoundary))
    ));
    assert_eq!(store.instances().await.expect("instances"), vec![live(1)]);
    assert_eq!(store.revision().await.expect("revision"), revision);
    assert_eq!(oplog.last_commit().await.expect("commit row"), Some(start));
    host.resume_after(Some(PgCommitPosition::new(PgLsn(1_100), PgXid(701), 1)));
    assert!(
        matches!(
            host.fold(closing, || async { compiler(ITEMS) }).await,
            Err(DurableHostError::Engine(DurableError::EventBoundary))
        ),
        "the held events survive the failed fold"
    );
}

/// A receipt that fails transiently fails the fold with its held events kept, and the fold after it, finding the receipt already stored, publishes it without writing again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transient_store_failure_keeps_the_commit_for_the_retry() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let log = "r101_ingest_retry";
    let major = major_of(log);
    let (oplog, store, mut host) = restored(&fixture, log, start).await;
    // The first, second and fourth receipt writes fail as a serialization failure does.
    fixture
        .exec(&format!(
            "DROP SEQUENCE IF EXISTS {log}_writes; CREATE SEQUENCE {log}_writes; \
             GRANT USAGE ON SEQUENCE {log}_writes TO connetto_log_service; \
             CREATE OR REPLACE FUNCTION {log}_fail() RETURNS trigger AS $$ BEGIN \
                 IF nextval('{log}_writes') IN (1, 2, 4) THEN \
                     RAISE EXCEPTION 'serialization' USING ERRCODE = '40001'; \
                 END IF; \
                 RETURN NEW; \
             END $$ LANGUAGE plpgsql; \
             DROP TRIGGER IF EXISTS {log}_fail ON connetto_durable_receipts; \
             CREATE TRIGGER {log}_fail BEFORE UPDATE ON connetto_durable_receipts \
                 FOR EACH ROW WHEN (NEW.major = {major}) EXECUTE FUNCTION {log}_fail()"
        ))
        .await;

    let retried = commit(1_100, 701);
    host.hold(insert(retried, 1, 2, 7));
    fold_failing(&mut host, retried).await;
    fold_failing(&mut host, retried).await;
    assert!(matches!(fold(&mut host, retried).await, Folded::Receipt));
    assert_eq!(
        oplog.last_commit().await.expect("commit row"),
        Some(retried)
    );
    assert_eq!(
        store.unread().await.expect("unread"),
        BTreeMap::from([(1, retried.position())])
    );

    // The next receipt fails and lands meanwhile, as when its transaction committed and the answer was lost.
    let landed = commit(1_200, 702);
    let revision = store.revision().await.expect("revision").expect("stored");
    fold_failing(&mut host, landed).await;
    fixture
        .exec(&format!(
            "UPDATE connetto_durable_receipts SET revision = revision + 1 WHERE major = {major}"
        ))
        .await;
    assert!(matches!(fold(&mut host, landed).await, Folded::Receipt));
    assert_eq!(host.engine().expect("engine").revision(), revision + 1);
    assert_eq!(
        *host.engine().expect("engine").checkpoint_position(),
        landed.position()
    );
    assert_eq!(
        oplog.last_commit().await.expect("commit row"),
        Some(retried),
        "the retry published the stored receipt without writing again"
    );
    fixture
        .exec(&format!(
            "DROP TRIGGER {log}_fail ON connetto_durable_receipts; DROP FUNCTION {log}_fail(); \
             DROP SEQUENCE {log}_writes"
        ))
        .await;
}

/// A receipt another engine replaced restores the stored one, which already holds the commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revision_conflict_restores_the_stored_receipt() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let log = "r101_ingest_conflict";
    let (_oplog, store, mut first) = restored(&fixture, log, start).await;
    let mut second = host(
        PgDurableStore::new(fixture.admin().clone(), major_of(log)),
        Some(&[1]),
    );
    second
        .settle(SYSTEM, start.position(), || compiler(ITEMS))
        .await
        .expect("settle the second");

    let both = commit(1_100, 701);
    first.hold(insert(both, 1, 2, 7));
    assert!(matches!(fold(&mut first, both).await, Folded::Receipt));
    second.hold(insert(both, 1, 2, 7));
    assert!(matches!(fold(&mut second, both).await, Folded::Duplicate));
    assert_eq!(
        second.engine().expect("engine").revision(),
        first.engine().expect("engine").revision()
    );

    let next = commit(1_200, 702);
    assert!(matches!(fold(&mut second, next).await, Folded::Receipt));
    assert_eq!(
        store
            .load()
            .await
            .expect("load")
            .receipt
            .expect("receipt")
            .at,
        next.position()
    );
    assert_eq!(store.instances().await.expect("instances"), vec![live(1)]);
}
