//! The durable engine's receipts persist beside the change log, each replacing only the revision it was prepared from (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use connetto_server::durable::{
    Declaration, DurableReceipt, DurableStoreError, PgDurableStore, ReceiptEffect, Registrant,
    Retirement, StoredDurable, StoredInstance, StoredReceipt,
};
use connetto_server::{Oplog, OplogConfig, PgOplog, SessionId};
use connetto_test_harness::Fixture;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::bb8::Pool;
use subql::{
    DurableChange, DurableContext, DurableFailure, DurableFailureCause, DurableOperation, PgCommit,
    PgCommitPosition, PgLsn, PgXid, ReplayError,
};

fn context() -> DurableContext {
    DurableContext {
        source: b"7301234567890123456/connetto_slot".to_vec(),
        authority: b"postgresql-rls".to_vec(),
    }
}

pub(super) fn commit(lsn: u64, xid: u32) -> PgCommit {
    PgCommit::new(
        PgCommitPosition::at_commit(PgLsn(lsn), PgXid(xid)),
        PgLsn(lsn + 8),
    )
}

pub(super) fn owner(byte: u8) -> SessionId {
    SessionId::from_uuid(uuid::Uuid::from_bytes([byte; 16]))
}

/// The declaration every instance here is admitted as.
pub(super) fn declaration() -> Declaration {
    Declaration {
        name: "costs".to_owned(),
        query: "SELECT id, cost FROM items".to_owned(),
        binds: serde_json::Value::Array(Vec::new()),
        alert: connetto_core::messages::DurableAlert::App,
    }
}

/// The registrant `owner(byte)` admits every instance here as, reading `items`.
pub(super) fn registrant(byte: u8) -> Registrant {
    Registrant {
        owner: owner(byte),
        declaration: declaration(),
        tables: vec!["items".to_owned()],
    }
}

/// The schema major a test's change log `log` keys its rows under, one per name and above every major a fixture schema declares.
pub(super) fn major_of(log: &str) -> u32 {
    let hash = log.bytes().fold(0x811c_9dc5_u32, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    });
    1_000 + hash % 1_000_000_000
}

/// A freshly provisioned major for the change log `log` with one recorded commit at `start`, and its empty durable store.
pub(super) async fn fresh(
    fixture: &Fixture,
    log: &str,
    start: PgCommit,
) -> (PgOplog, PgDurableStore) {
    let major = major_of(log);
    connetto_test_harness::standard_schema::drop_major(fixture.admin(), major).await;
    connetto_test_harness::standard_schema::add_major(fixture.admin(), major).await;
    let pool: Pool<AsyncPgConnection> = fixture.admin().clone();
    let oplog = PgOplog::new(pool.clone(), major, OplogConfig::default());
    oplog.record_commit(start).await.expect("record start");
    (oplog, PgDurableStore::new(pool, major))
}

fn installed(at: PgCommitPosition) -> StoredReceipt {
    StoredReceipt {
        revision: 0,
        at,
        checkpoint: b"empty engine".to_vec(),
        context: context(),
    }
}

fn receipt(
    expected_revision: u64,
    previous: PgCommitPosition,
    at: PgCommitPosition,
    operation: DurableOperation<PgCommitPosition>,
) -> DurableReceipt {
    DurableReceipt {
        expected_revision,
        revision: expected_revision + 1,
        previous,
        at,
        checkpoint: format!("engine at revision {}", expected_revision + 1).into_bytes(),
        changed: Vec::new(),
        failures: Vec::new(),
        refused: Vec::new(),
        operation,
    }
}

async fn register(store: &PgDurableStore, expected: u64, at: PgCommitPosition, instance: u64) {
    store
        .persist(
            &receipt(expected, at, at, DurableOperation::Register { instance }),
            ReceiptEffect::Register(&registrant(u8::try_from(instance).expect("small instance"))),
        )
        .await
        .expect("persist register");
}

/// A lost receipt is told apart from a first boot, since installing an engine marks the commit row and later commits keep the mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_install_marks_the_commit_row_so_a_lost_receipt_is_seen() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (oplog, store) = fresh(&fixture, "r101_store_marker", start).await;
    assert_eq!(
        store.load().await.expect("load"),
        StoredDurable {
            receipt: None,
            first_receipt: false
        }
    );

    store
        .install(&installed(start.position()), Retirement::Context)
        .await
        .expect("install");
    assert_eq!(
        store.load().await.expect("load"),
        StoredDurable {
            receipt: Some(installed(start.position())),
            first_receipt: true
        }
    );

    oplog
        .record_commit(commit(2_000, 701))
        .await
        .expect("record a later commit");
    fixture
        .exec(&format!(
            "DELETE FROM connetto_durable_receipts WHERE major = {}",
            major_of("r101_store_marker")
        ))
        .await;
    assert_eq!(
        store.load().await.expect("load"),
        StoredDurable {
            receipt: None,
            first_receipt: true
        }
    );
}

/// With no commit row there is nothing to mark, so the install fails and stores nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_install_without_a_commit_row_fails_and_stores_nothing() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (_oplog, store) = fresh(&fixture, "r101_store_no_commit", start).await;
    fixture
        .exec(&format!(
            "DELETE FROM connetto_oplog_commits WHERE major = {}",
            major_of("r101_store_no_commit")
        ))
        .await;

    let refused = store
        .install(&installed(start.position()), Retirement::Context)
        .await;
    assert!(
        matches!(refused, Err(DurableStoreError::NoCommit)),
        "{refused:?}"
    );
    assert_eq!(store.load().await.expect("load").receipt, None);
}

/// A source receipt advances the engine, records its commit as the log's last, and stores the answer changes and capacity failures it carries.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_receipt_records_its_commit_evidence_and_failures() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (oplog, store) = fresh(&fixture, "r101_store_source", start).await;
    let at = start.position();
    store
        .install(&installed(at), Retirement::Context)
        .await
        .expect("install");
    register(&store, 0, at, 1).await;
    register(&store, 1, at, 2).await;

    let next = commit(2_000, 701);
    let mut source = receipt(2, at, next.position(), DurableOperation::Source);
    source.changed.push(DurableChange {
        instance: 1,
        consumer: 1,
        at: next.position(),
    });
    let failure = DurableFailure {
        instance: 2,
        at: next.position(),
        last_valid: at,
        cause: DurableFailureCause::Replay(ReplayError::InputConflict("row 1".to_owned())),
    };
    source.failures.push(failure.clone());
    store
        .persist(&source, ReceiptEffect::Source(next))
        .await
        .expect("persist source");

    let stored = store.load().await.expect("load").receipt.expect("receipt");
    assert_eq!(stored.revision, 3);
    assert_eq!(stored.at, next.position());
    assert_eq!(stored.checkpoint, source.checkpoint);
    assert_eq!(oplog.last_commit().await.expect("last commit"), Some(next));
    assert_eq!(
        store.unread().await.expect("unread"),
        [(1, next.position())].into()
    );
    assert_eq!(store.failures().await.expect("failures"), vec![failure]);
}

/// A receipt prepared from another revision writes nothing, neither the receipt nor the commit row, and names the stored revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receipt_from_another_revision_conflicts_and_writes_nothing() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (oplog, store) = fresh(&fixture, "r101_store_conflict", start).await;
    let at = start.position();
    store
        .install(&installed(at), Retirement::Context)
        .await
        .expect("install");

    let next = commit(2_000, 701);
    let stale = receipt(5, at, next.position(), DurableOperation::Source);
    let refused = store.persist(&stale, ReceiptEffect::Source(next)).await;
    assert!(
        matches!(
            refused,
            Err(DurableStoreError::Conflict {
                expected: 5,
                stored: Some(0)
            })
        ),
        "{refused:?}"
    );
    assert_eq!(store.revision().await.expect("revision"), Some(0));
    assert_eq!(oplog.last_commit().await.expect("last commit"), Some(start));
}

/// An acknowledgement covering the newest change clears the evidence, and one behind it keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_acknowledgement_clears_only_covered_evidence() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (_oplog, store) = fresh(&fixture, "r101_store_ack", start).await;
    let at = start.position();
    store
        .install(&installed(at), Retirement::Context)
        .await
        .expect("install");
    register(&store, 0, at, 1).await;
    let next = commit(2_000, 701);
    let mut source = receipt(1, at, next.position(), DurableOperation::Source);
    source.changed.push(DurableChange {
        instance: 1,
        consumer: 1,
        at: next.position(),
    });
    store
        .persist(&source, ReceiptEffect::Source(next))
        .await
        .expect("persist source");

    let behind = DurableOperation::Acknowledge {
        instance: 1,
        unread: Some(next.position()),
    };
    store
        .persist(
            &receipt(2, next.position(), next.position(), behind),
            ReceiptEffect::Acknowledge,
        )
        .await
        .expect("persist acknowledgement behind");
    assert_eq!(
        store.unread().await.expect("unread"),
        [(1, next.position())].into()
    );

    let covering = DurableOperation::Acknowledge {
        instance: 1,
        unread: None,
    };
    store
        .persist(
            &receipt(3, next.position(), next.position(), covering),
            ReceiptEffect::Acknowledge,
        )
        .await
        .expect("persist covering acknowledgement");
    assert!(store.unread().await.expect("unread").is_empty());
}

/// Removal, a restore's refusals and a fresh install each retire with their own cause and drop the retired instances' evidence and failures, leaving retired instances as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retirements_keep_their_cause_and_drop_evidence() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (_oplog, store) = fresh(&fixture, "r101_store_retire", start).await;
    let at = start.position();
    store
        .install(&installed(at), Retirement::Context)
        .await
        .expect("install");
    for (expected, instance) in [(0, 1), (1, 2), (2, 3), (3, 4)] {
        register(&store, expected, at, instance).await;
    }
    let next = commit(2_000, 701);
    let mut source = receipt(4, at, next.position(), DurableOperation::Source);
    source.changed = [1, 2, 3]
        .map(|instance| DurableChange {
            instance,
            consumer: instance,
            at: next.position(),
        })
        .into();
    source.failures.push(DurableFailure {
        instance: 4,
        at: next.position(),
        last_valid: at,
        cause: DurableFailureCause::Capacity { quota: 64 },
    });
    store
        .persist(&source, ReceiptEffect::Source(next))
        .await
        .expect("persist source");

    store
        .persist(
            &receipt(
                5,
                next.position(),
                next.position(),
                DurableOperation::Remove { instance: 1 },
            ),
            ReceiptEffect::Remove(Retirement::Released),
        )
        .await
        .expect("persist removal");
    store
        .retire(&[(2, Retirement::Denied)])
        .await
        .expect("retire refused");
    assert_eq!(
        store.unread().await.expect("unread"),
        [(3, next.position())].into()
    );

    let later = commit(3_000, 702);
    store
        .install(&installed(later.position()), Retirement::FeedGap)
        .await
        .expect("install over a gap");
    let instance = |instance: u64, retired| StoredInstance {
        instance,
        owner: owner(u8::try_from(instance).expect("small instance")),
        retired: Some(retired),
    };
    assert_eq!(
        store.instances().await.expect("instances"),
        vec![
            instance(1, Retirement::Released),
            instance(2, Retirement::Denied),
            instance(3, Retirement::FeedGap),
            instance(4, Retirement::FeedGap),
        ]
    );
    assert!(store.unread().await.expect("unread").is_empty());
    assert_eq!(store.failures().await.expect("failures"), []);
    assert_eq!(
        store.load().await.expect("load").receipt,
        Some(installed(later.position()))
    );
}

/// Instance ids are never reused, so the next one follows every id the log ever stored, retired ones included, and another log's ids do not count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn instance_ids_follow_every_id_the_log_ever_stored() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let at = start.position();
    let (_oplog, store) = fresh(&fixture, "r101_store_ids", start).await;
    let (_other_oplog, other) = fresh(&fixture, "r101_store_ids_other", start).await;
    for log in [&store, &other] {
        log.install(&installed(at), Retirement::Context)
            .await
            .expect("install");
    }
    assert_eq!(store.next_instance().await.expect("next instance"), 1);

    register(&other, 0, at, 9).await;
    assert_eq!(store.next_instance().await.expect("next instance"), 1);

    register(&store, 0, at, 1).await;
    register(&store, 1, at, 2).await;
    store
        .install(&installed(at), Retirement::FeedGap)
        .await
        .expect("retire every instance");
    assert_eq!(store.next_instance().await.expect("next instance"), 3);
}
