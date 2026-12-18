//! Every connect settles the durable engine against the stored receipt and the change log's commit row before the stream opens (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use std::collections::BTreeSet;
use std::sync::Arc;

use connetto_server::Oplog;
use connetto_server::SessionId;
use connetto_server::authn::provider::BoxFuture;
use connetto_server::authn::{AuthError, AuthStoreError};
use connetto_server::durable::{
    AUTHORITY, DurableCompiler, DurableHost, DurableHostError, DurableOwners, PgDurableStore,
    ReceiptEffect, Retirement, Settled, StoredInstance, StoredReceipt,
};
use connetto_test_harness::Fixture;
use sqlparser::dialect::PostgreSqlDialect;
use subql::backend::{Postgres, Value};
use subql::{
    DefaultIds, DurableContext, DurableEngine, ParserDB, PgChangeEvent, PgCommit, PgCommitPosition,
    PgLsn, ReplayTable, SubscriptionEngine, SubscriptionRequest, catalog_helpers,
};

use super::durable_store::{commit, fresh, major_of, owner};

pub(super) const SYSTEM: u64 = 7_301_234_567_890_123_456;
pub(super) const SLOT: &str = "r101_boot_slot";
pub(super) const ITEMS: &str = "CREATE TABLE items (id INT PRIMARY KEY, cost INT);";

pub(super) fn compiler(ddl: &str) -> DurableCompiler {
    SubscriptionEngine::new(
        ParserDB::parse(&PostgreSqlDialect {}, ddl).expect("catalog"),
        PostgreSqlDialect {},
    )
}

pub(super) fn context() -> DurableContext {
    DurableContext {
        source: format!("{SYSTEM}/{SLOT}").into_bytes(),
        authority: AUTHORITY.to_vec(),
    }
}

/// Owners answered from a fixed set, or an authorization service that cannot answer.
struct Owners(Option<BTreeSet<SessionId>>);

impl DurableOwners for Owners {
    fn live(&self, owner: SessionId) -> BoxFuture<'_, Result<bool, AuthError>> {
        let answer = self.0.as_ref().map_or_else(
            || {
                Err(AuthError::Store(AuthStoreError::Backend(
                    "the auth store is down".to_owned(),
                )))
            },
            |live| Ok(live.contains(&owner)),
        );
        Box::pin(async move { answer })
    }
}

pub(super) fn host(store: PgDurableStore, live: Option<&[u8]>) -> DurableHost {
    let owners = live.map(|bytes| bytes.iter().copied().map(owner).collect());
    DurableHost::new(store, SLOT, Arc::new(Owners(owners)))
}

/// What an earlier process stored: an engine at `at` holding one durable `SELECT id, cost FROM items` per instance, each registered by `owner(instance)`.
pub(super) async fn earlier_process(
    store: &PgDurableStore,
    at: PgCommitPosition,
    instances: &[u64],
) {
    let catalog = ParserDB::parse(&PostgreSqlDialect {}, ITEMS).expect("catalog");
    let items = catalog_helpers::table_id::<Postgres, _>(&catalog, "items").expect("items");
    let mut engine: DurableEngine<PgChangeEvent, DefaultIds, ParserDB> =
        DurableEngine::new(compiler(ITEMS), context(), at).expect("engine");
    store
        .install(
            &StoredReceipt {
                revision: engine.revision(),
                at,
                checkpoint: engine.checkpoint().expect("checkpoint"),
                context: context(),
            },
            Retirement::Context,
        )
        .await
        .expect("install");
    for &instance in instances {
        let prepared = engine
            .prepare_register(
                instance,
                SubscriptionRequest::new(instance, "SELECT id, cost FROM items"),
                at,
                vec![ReplayTable {
                    table_id: items,
                    rows: vec![vec![Value::Int(1), Value::Int(5)]],
                }],
                1 << 20,
                |_| Ok(()),
            )
            .expect("admission");
        store
            .persist(
                prepared.commit(),
                ReceiptEffect::Register(&super::durable_store::registrant(
                    u8::try_from(instance).expect("small instance"),
                )),
            )
            .await
            .expect("persist admission");
        prepared
            .persist(|_| Ok::<_, ()>(()))
            .expect("publish admission");
    }
}

pub(super) fn live(instance: u64) -> StoredInstance {
    StoredInstance {
        instance,
        owner: owner(u8::try_from(instance).expect("small instance")),
        retired: None,
    }
}

pub(super) fn retired(instance: u64, cause: Retirement) -> StoredInstance {
    StoredInstance {
        retired: Some(cause),
        ..live(instance)
    }
}

/// No receipt and no marker is a first boot, which installs an empty engine at the commit row and marks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_boot_installs_an_empty_engine_at_the_commit_row() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (_oplog, store) = fresh(&fixture, "r101_boot_first", start).await;
    let mut host = host(
        PgDurableStore::new(fixture.admin().clone(), major_of("r101_boot_first")),
        Some(&[]),
    );

    let settled = host
        .settle(SYSTEM, start.position(), || compiler(ITEMS))
        .await
        .expect("settle");
    assert_eq!(settled, Settled::FirstBoot);
    let stored = store.load().await.expect("load");
    assert!(stored.first_receipt);
    let receipt = stored.receipt.expect("receipt");
    assert_eq!((receipt.revision, receipt.at), (0, start.position()));
    assert_eq!(receipt.context, context());
    assert_eq!(
        host.settle(SYSTEM, start.position(), || compiler(ITEMS))
            .await
            .expect("settle again"),
        Settled::Kept
    );
}

/// A commit row recorded at a resume boundary, as an empty log's first commit is, settles again to the engine that first booted at it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_boot_at_a_resume_boundary_is_kept_by_the_next_settle() {
    let fixture = Fixture::acquire().await;
    let boundary = PgCommit::new(PgCommitPosition::before_commit(PgLsn(1_000)), PgLsn(1_000));
    let (oplog, store) = fresh(&fixture, "r101_boot_boundary", boundary).await;
    let at = oplog
        .last_commit()
        .await
        .expect("last commit")
        .expect("commit row")
        .position();
    let mut host = host(store, Some(&[]));

    assert_eq!(
        host.settle(SYSTEM, at, || compiler(ITEMS))
            .await
            .expect("settle"),
        Settled::FirstBoot
    );
    assert_eq!(
        host.settle(SYSTEM, at, || compiler(ITEMS))
            .await
            .expect("settle again"),
        Settled::Kept
    );
}

/// A marked commit row without a receipt is a lost receipt, which fails instead of seeding an empty engine.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_receipt_fails_the_settle() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (_oplog, store) = fresh(&fixture, "r101_boot_lost", start).await;
    earlier_process(&store, start.position(), &[]).await;
    fixture
        .exec(&format!(
            "DELETE FROM connetto_durable_receipts WHERE major = {}",
            major_of("r101_boot_lost")
        ))
        .await;

    let refused = host(store, Some(&[]))
        .settle(SYSTEM, start.position(), || compiler(ITEMS))
        .await;
    assert!(
        matches!(refused, Err(DurableHostError::LostReceipt)),
        "{refused:?}"
    );
}

/// A receipt from another cluster or slot retires every instance and installs an empty engine at the commit row.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receipt_from_another_cluster_retires_every_instance() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (_oplog, store) = fresh(&fixture, "r101_boot_context", start).await;
    earlier_process(&store, start.position(), &[1]).await;
    let mut host = host(
        PgDurableStore::new(fixture.admin().clone(), major_of("r101_boot_context")),
        Some(&[1]),
    );

    let settled = host
        .settle(SYSTEM + 1, start.position(), || compiler(ITEMS))
        .await
        .expect("settle");
    assert_eq!(settled, Settled::Replaced(Retirement::Context));
    assert_eq!(
        store.instances().await.expect("instances"),
        vec![retired(1, Retirement::Context)]
    );
    let receipt = store.load().await.expect("load").receipt.expect("receipt");
    assert_eq!(receipt.revision, 0);
    assert_eq!(
        receipt.context.source,
        format!("{}/{SLOT}", SYSTEM + 1).into_bytes()
    );
}

/// A commit row past the receipt means the feed resumed past commits the engine never folded, which retires every instance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_commit_row_past_the_receipt_retires_every_instance() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (oplog, store) = fresh(&fixture, "r101_boot_gap", start).await;
    earlier_process(&store, start.position(), &[1]).await;
    let resumed = commit(5_000, 900);
    oplog.record_commit(resumed).await.expect("record the gap");

    let settled = host(
        PgDurableStore::new(fixture.admin().clone(), major_of("r101_boot_gap")),
        Some(&[1]),
    )
    .settle(SYSTEM, resumed.position(), || compiler(ITEMS))
    .await
    .expect("settle");
    assert_eq!(settled, Settled::Replaced(Retirement::FeedGap));
    assert_eq!(
        store.instances().await.expect("instances"),
        vec![retired(1, Retirement::FeedGap)]
    );
    let receipt = store.load().await.expect("load").receipt.expect("receipt");
    assert_eq!(receipt.at, resumed.position());
}

/// A receipt past the commit row cannot come from this log, so the settle fails and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_receipt_past_the_commit_row_fails_the_settle() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (_oplog, store) = fresh(&fixture, "r101_boot_ahead", start).await;
    let ahead = commit(2_000, 701).position();
    earlier_process(&store, ahead, &[1]).await;

    let refused = host(
        PgDurableStore::new(fixture.admin().clone(), major_of("r101_boot_ahead")),
        Some(&[1]),
    )
    .settle(SYSTEM, start.position(), || compiler(ITEMS))
    .await;
    assert!(
        matches!(refused, Err(DurableHostError::ReceiptAhead { receipt, commit })
            if receipt == ahead && commit == start.position()),
        "{refused:?}"
    );
    assert_eq!(store.instances().await.expect("instances"), vec![live(1)]);
}

/// A restore keeps instances whose owners are live, and retires those whose owners are not and those whose operator no longer verifies, queuing the latter for their live owners.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_retires_dead_owners_and_unverified_operators() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (_oplog, store) = fresh(&fixture, "r101_boot_restore", start).await;
    earlier_process(&store, start.position(), &[1, 2]).await;
    let mut host = host(
        PgDurableStore::new(fixture.admin().clone(), major_of("r101_boot_restore")),
        Some(&[1]),
    );

    let settled = host
        .settle(SYSTEM, start.position(), || compiler(ITEMS))
        .await
        .expect("settle");
    assert_eq!(
        settled,
        Settled::Restored {
            denied: vec![2],
            operator: Vec::new()
        }
    );
    assert!(host.engine().expect("engine").answer(1).is_some());
    assert!(host.engine().expect("engine").answer(2).is_none());
    assert_eq!(
        store.instances().await.expect("instances"),
        vec![live(1), retired(2, Retirement::Denied)]
    );

    // A later process whose catalog no longer has the selected column.
    let narrow = || compiler("CREATE TABLE items (id INT PRIMARY KEY);");
    let mut later = self::host(
        PgDurableStore::new(fixture.admin().clone(), major_of("r101_boot_restore")),
        Some(&[1]),
    );
    let settled = later
        .settle(SYSTEM, start.position(), narrow)
        .await
        .expect("settle under the changed catalog");
    assert_eq!(
        settled,
        Settled::Restored {
            denied: Vec::new(),
            operator: vec![1]
        }
    );
    assert!(later.engine().expect("engine").answer(1).is_none());
    assert_eq!(
        later.take_retired(),
        vec![(1, owner(1), Retirement::Operator)]
    );
    let retired_both = vec![
        retired(1, Retirement::Operator),
        retired(2, Retirement::Denied),
    ];
    assert_eq!(store.instances().await.expect("instances"), retired_both);

    // The process after it finds both retired in the store, so it retires nothing again.
    let mut next = self::host(
        PgDurableStore::new(fixture.admin().clone(), major_of("r101_boot_restore")),
        Some(&[1]),
    );
    let settled = next
        .settle(SYSTEM, start.position(), narrow)
        .await
        .expect("settle again");
    assert_eq!(
        settled,
        Settled::Restored {
            denied: Vec::new(),
            operator: Vec::new()
        }
    );
    assert_eq!(next.take_retired(), Vec::new());
    assert_eq!(store.instances().await.expect("instances"), retired_both);
}

/// An authorization service that cannot answer fails the settle and retires nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unanswerable_owner_check_fails_the_settle() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let (_oplog, store) = fresh(&fixture, "r101_boot_owners", start).await;
    earlier_process(&store, start.position(), &[1]).await;

    let refused = host(
        PgDurableStore::new(fixture.admin().clone(), major_of("r101_boot_owners")),
        None,
    )
    .settle(SYSTEM, start.position(), || compiler(ITEMS))
    .await;
    assert!(
        matches!(refused, Err(DurableHostError::Owners(_))),
        "{refused:?}"
    );
    assert_eq!(store.instances().await.expect("instances"), vec![live(1)]);
}
