//! An instance's owner acknowledges its unread evidence or removes it through a receipt, and anyone else is refused with nothing persisted (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use parking_lot::Mutex;

use connetto_server::SessionId;
use connetto_server::authn::provider::BoxFuture;
use connetto_server::authn::{AuthError, AuthStoreError};
use connetto_server::durable::{
    DurableCallError, DurableHost, DurableOwners, Folded, PgDurableStore, Retirement, Settled,
};
use connetto_test_harness::Fixture;
use subql::{PgCommit, PgCommitPosition};

use super::durable_boot::{ITEMS, SLOT, SYSTEM, compiler, earlier_process, live, retired};
use super::durable_ingest::insert;
use super::durable_store::{commit, fresh, major_of, owner};

/// Owners whose live set a test changes, or an authorization service that cannot answer while it is `None`.
#[derive(Clone)]
struct Owners(Arc<Mutex<Option<BTreeSet<SessionId>>>>);

impl Owners {
    fn set(&self, live: Option<&[u8]>) {
        *self.0.lock() = live.map(|bytes| bytes.iter().copied().map(owner).collect());
    }
}

impl DurableOwners for Owners {
    fn live(&self, owner: SessionId) -> BoxFuture<'_, Result<bool, AuthError>> {
        let answer = self.0.lock().as_ref().map_or_else(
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

/// A host on a log whose earlier process admitted instances 1 and 2, whose answer to instance 1 changed at the returned commit.
async fn changed(fixture: &Fixture, log: &str) -> (PgDurableStore, DurableHost, Owners, PgCommit) {
    let start = commit(1_000, 700);
    let (_oplog, store) = fresh(fixture, log, start).await;
    earlier_process(&store, start.position(), &[1, 2]).await;
    let owners = Owners(Arc::new(Mutex::new(None)));
    owners.set(Some(&[1, 2]));
    let mut host = DurableHost::new(
        PgDurableStore::new(fixture.admin().clone(), major_of(log)),
        SLOT,
        Arc::new(owners.clone()),
    );
    assert!(matches!(
        host.settle(SYSTEM, start.position(), || compiler(ITEMS))
            .await
            .expect("settle"),
        Settled::Restored { .. }
    ));
    let change = commit(1_100, 701);
    host.hold(insert(change, 1, 2, 7));
    assert!(matches!(
        host.fold(change, || async { compiler(ITEMS) })
            .await
            .expect("fold"),
        Folded::Receipt
    ));
    (store, host, owners, change)
}

async fn acknowledge(
    host: &mut DurableHost,
    caller: u8,
    instance: u64,
    through: PgCommitPosition,
) -> Result<(), DurableCallError> {
    host.acknowledge(owner(caller), instance, through, || async {
        compiler(ITEMS)
    })
    .await
}

async fn remove(host: &mut DurableHost, caller: u8, instance: u64) -> Result<(), DurableCallError> {
    host.remove(owner(caller), instance, Retirement::Released, || async {
        compiler(ITEMS)
    })
    .await
}

/// The owner's acknowledgement clears evidence it covers and keeps newer evidence and other instances' evidence.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_acknowledgement_clears_only_the_evidence_it_covers() {
    let fixture = Fixture::acquire().await;
    let (store, mut host, _owners, change) = changed(&fixture, "r101_calls_ack").await;

    acknowledge(&mut host, 1, 1, commit(1_000, 700).position())
        .await
        .expect("acknowledge behind the change");
    let both = BTreeMap::from([(1, change.position()), (2, change.position())]);
    assert_eq!(store.unread().await.expect("unread"), both);

    acknowledge(&mut host, 1, 1, change.position())
        .await
        .expect("acknowledge the change");
    assert_eq!(
        store.unread().await.expect("unread"),
        BTreeMap::from([(2, change.position())])
    );
    assert!(host.engine().expect("engine").unread(1).is_none());

    let revision = store.revision().await.expect("revision");
    assert!(matches!(
        acknowledge(&mut host, 1, 1, commit(1_200, 702).position()).await,
        Err(DurableCallError::Future)
    ));
    assert_eq!(store.revision().await.expect("revision"), revision);
}

/// A notified mark settles the change it reflects, never moves back, goes with its change, and is not written once the change is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_notified_mark_settles_only_the_change_it_reflects() {
    let fixture = Fixture::acquire().await;
    let (store, mut host, _owners, change) = changed(&fixture, "r101_calls_notified").await;
    let owed = |owner_byte: u8| {
        let store = store.clone();
        async move {
            store
                .owed(owner(owner_byte))
                .await
                .expect("owed")
                .into_iter()
                .map(|owed| (owed.instance, owed.at))
                .collect::<Vec<_>>()
        }
    };
    assert_eq!(owed(1).await, [(1, change.position())]);

    let earlier = commit(1_050, 700).position();
    store.mark_notified([(1, earlier)]).await.expect("mark");
    assert_eq!(
        owed(1).await,
        [(1, change.position())],
        "a mark behind the change leaves it owed"
    );
    store
        .mark_notified([(1, change.position())])
        .await
        .expect("mark");
    store.mark_notified([(1, earlier)]).await.expect("mark");
    assert_eq!(owed(1).await, [], "an older mark does not replace a newer");
    assert_eq!(store.owed_owners().await.expect("owners"), [owner(2)]);

    acknowledge(&mut host, 1, 1, change.position())
        .await
        .expect("acknowledge");
    store
        .mark_notified([(1, change.position())])
        .await
        .expect("a mark without its change writes nothing");

    let next = commit(1_200, 702);
    host.hold(insert(next, 1, 3, 9));
    host.fold(next, || async { compiler(ITEMS) })
        .await
        .expect("fold");
    assert_eq!(owed(1).await, [(1, next.position())]);
}

/// An acknowledgement or removal by anyone but the instance's live owner is refused, persisting nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_live_owner_acknowledges_or_removes() {
    let fixture = Fixture::acquire().await;
    let (store, mut host, owners, change) = changed(&fixture, "r101_calls_denied").await;
    let revision = store.revision().await.expect("revision");

    assert!(matches!(
        acknowledge(&mut host, 2, 1, change.position()).await,
        Err(DurableCallError::Denied(1))
    ));
    assert!(matches!(
        remove(&mut host, 2, 1).await,
        Err(DurableCallError::Denied(1))
    ));
    assert!(matches!(
        acknowledge(&mut host, 1, 9, change.position()).await,
        Err(DurableCallError::Unknown(9))
    ));
    owners.set(Some(&[2]));
    assert!(matches!(
        acknowledge(&mut host, 1, 1, change.position()).await,
        Err(DurableCallError::Denied(1))
    ));
    owners.set(None);
    assert!(matches!(
        remove(&mut host, 1, 1).await,
        Err(DurableCallError::Owners(_))
    ));

    assert_eq!(store.revision().await.expect("revision"), revision);
    assert_eq!(
        store.unread().await.expect("unread"),
        BTreeMap::from([(1, change.position()), (2, change.position())])
    );
    assert_eq!(
        store.instances().await.expect("instances"),
        vec![live(1), live(2)]
    );
}

/// A removal retires the instance with its evidence, after which it is unknown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_retires_the_instance_and_its_evidence() {
    let fixture = Fixture::acquire().await;
    let (store, mut host, _owners, change) = changed(&fixture, "r101_calls_remove").await;

    remove(&mut host, 1, 1).await.expect("remove");
    assert_eq!(
        store.instances().await.expect("instances"),
        vec![retired(1, Retirement::Released), live(2)]
    );
    assert_eq!(
        store.unread().await.expect("unread"),
        BTreeMap::from([(2, change.position())])
    );
    assert!(host.engine().expect("engine").answer(1).is_none());
    assert!(host.engine().expect("engine").answer(2).is_some());
    assert!(matches!(
        remove(&mut host, 1, 1).await,
        Err(DurableCallError::Unknown(1))
    ));
}

/// A call whose receipt another engine replaced restores the stored receipt and applies to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_after_a_revision_conflict_applies_to_the_stored_receipt() {
    let fixture = Fixture::acquire().await;
    let start = commit(1_000, 700);
    let log = "r101_calls_conflict";
    let (_oplog, store) = fresh(&fixture, log, start).await;
    earlier_process(&store, start.position(), &[1]).await;
    let owners = Owners(Arc::new(Mutex::new(None)));
    owners.set(Some(&[1]));
    let mut hosts = [(); 2].map(|()| {
        DurableHost::new(
            PgDurableStore::new(fixture.admin().clone(), major_of(log)),
            SLOT,
            Arc::new(owners.clone()),
        )
    });
    for host in &mut hosts {
        host.settle(SYSTEM, start.position(), || compiler(ITEMS))
            .await
            .expect("settle");
    }
    let [first, second] = &mut hosts;

    let change = commit(1_100, 701);
    first.hold(insert(change, 1, 2, 7));
    first
        .fold(change, || async { compiler(ITEMS) })
        .await
        .expect("fold");
    remove(second, 1, 1)
        .await
        .expect("remove on the stored receipt");
    assert_eq!(
        store.instances().await.expect("instances"),
        vec![retired(1, Retirement::Released)]
    );
    assert_eq!(
        *second.engine().expect("engine").checkpoint_position(),
        change.position()
    );
    assert_eq!(
        store
            .load()
            .await
            .expect("load")
            .receipt
            .expect("receipt")
            .at,
        change.position()
    );
}
