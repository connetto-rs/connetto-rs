//! R121 slice 5: a durable standalone replica over a file, one test per boot
//! situation.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use connetto_client::{
    ClientBuilder, ClientError, ClientEvent, ConnettoConnection, DataDir, MemoryRefreshStore,
    ReplicaKey, Snapshot, StandaloneRefusal, SyncSchema, SyncStatus,
};
use connetto_core::custody::Custody;
use connetto_core::traits::ReplicaKeyStore;
use diesel::prelude::*;
use sqlite_diff_rs::{ChangeSet, DiffOps, SimpleTable};

use super::{
    ALICE, DOCUMENT, SEEDED, Script, insert_order, logged, order_inserts, order_rows, orders,
    owned, ownerless_seed, schema, seed, translated, unsplit,
};
use crate::support::{self, NeverDial, SharedKeys};

fn snapshot_of(schema: &SyncSchema, rows: &[(i64, &str, i64)]) -> Snapshot {
    Snapshot::new(
        &connetto_test_harness::ids::user(ALICE),
        schema.version(),
        seed(rows),
    )
    .expect("the identity serializes")
}

async fn boot_from<KS>(
    schema: SyncSchema,
    seed: Vec<u8>,
    dir: &Path,
    key_store: KS,
) -> Result<ConnettoConnection<Script>, ClientError>
where
    KS: ReplicaKeyStore<Error = ClientError> + Send + 'static,
{
    let snapshot = Snapshot::new(
        &connetto_test_harness::ids::user(ALICE),
        schema.version(),
        seed,
    )
    .expect("the identity serializes");
    ClientBuilder::new(schema, NeverDial::<Script>::default())
        .standalone(snapshot)
        .durable(DataDir::new(dir), key_store)
        .open_driven()
        .await
}

async fn boot(
    schema: SyncSchema,
    rows: &[(i64, &str, i64)],
    dir: &Path,
    keys: &SharedKeys,
) -> Result<ConnettoConnection<Script>, ClientError> {
    boot_from(schema, seed(rows), dir, keys.clone()).await
}

async fn booted(dir: &Path, keys: &SharedKeys) -> ConnettoConnection<Script> {
    boot(schema(), &SEEDED, dir, keys)
        .await
        .expect("the durable standalone replica boots")
}

/// A key store whose platform lost every key, as Android does when the
/// screen lock is removed. It says so once, then holds what the boot stores.
struct LostKeys {
    keys: SharedKeys,
    lost: AtomicBool,
}

impl LostKeys {
    fn over(keys: &SharedKeys) -> Self {
        Self {
            keys: keys.clone(),
            lost: AtomicBool::new(true),
        }
    }
}

impl ReplicaKeyStore for LostKeys {
    type Error = ClientError;

    async fn load(&self, name: &str) -> Result<Option<ReplicaKey>, ClientError> {
        if self.lost.swap(false, Ordering::Relaxed) {
            self.keys.clear(name).await?;
            return Err(ClientError::ReplicaKeyLost);
        }
        self.keys.load(name).await
    }

    async fn store(&self, name: &str, key: &ReplicaKey) -> Result<(), ClientError> {
        self.keys.store(name, key).await
    }

    async fn clear(&self, name: &str) -> Result<(), ClientError> {
        self.keys.clear(name).await
    }

    fn protection(&self) -> Custody {
        self.keys.protection()
    }
}

fn delete_order(connection: &mut SqliteConnection, id: i64) {
    diesel::delete(orders::table.find(id))
        .execute(connection)
        .expect("alice deletes her own order");
}

#[tokio::test]
async fn with_no_replica_the_seed_lands_in_a_fresh_file() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let mut connection = booted(dir.path(), &keys).await;
    assert_eq!(
        connection.pump_one().await.expect("the opening state"),
        ClientEvent::SyncStatus(SyncStatus::Standalone)
    );
    assert_eq!(order_rows(connection.conn()), owned(&SEEDED));
    assert_eq!(logged(connection.conn()), Vec::<i64>::new());
    let name = snapshot_of(&schema(), &SEEDED).replica_name().to_owned();
    assert!(dir.path().join(&name).exists(), "the replica is a file");
    assert!(
        keys.load(&name).await.expect("the store answers").is_some(),
        "the boot minted the replica key"
    );
}

#[tokio::test]
async fn a_replica_seeded_from_this_snapshot_opens_as_it_is() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let mut first = booted(dir.path(), &keys).await;
    delete_order(first.conn(), 1);
    insert_order(first.conn(), 3, ALICE).expect("alice adds an order");
    drop(first);
    let mut again = booted(dir.path(), &keys).await;
    assert_eq!(
        order_rows(again.conn()),
        owned(&[SEEDED[1], (3, ALICE, 1)]),
        "the visitor's writes stay and the seed is not landed again"
    );
    assert_eq!(logged(again.conn()), vec![3]);
}

#[tokio::test]
async fn another_seed_of_this_bundle_lands_as_a_delivery() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let mut first = booted(dir.path(), &keys).await;
    insert_order(first.conn(), 3, ALICE).expect("alice adds an order");
    drop(first);
    let changed = [(2, "bob", 9), (4, ALICE, 4)];
    let mut merged = boot(schema(), &changed, dir.path(), &keys)
        .await
        .expect("the changed seed boots");
    assert_eq!(
        order_rows(merged.conn()),
        owned(&[(2, "bob", 9), (3, ALICE, 1), (4, ALICE, 4)]),
        "the dropped row goes, the changed one follows the seed, the visitor's stays"
    );
    assert_eq!(
        logged(merged.conn()),
        vec![3],
        "a merged seed row fires no trigger"
    );
    delete_order(merged.conn(), 4);
    drop(merged);
    let mut recorded = boot(schema(), &changed, dir.path(), &keys)
        .await
        .expect("the recorded seed boots");
    assert_eq!(
        order_rows(recorded.conn()),
        owned(&[(2, "bob", 9), (3, ALICE, 1)]),
        "the merged seed was recorded, so it is not landed again"
    );
}

#[tokio::test]
async fn a_replica_of_another_bundle_or_major_is_wiped() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let mut first = booted(dir.path(), &keys).await;
    insert_order(first.conn(), 3, ALICE).expect("alice adds an order");
    drop(first);
    let widened = translated(&format!(
        "{DOCUMENT}\nCREATE TABLE notes (id BIGINT PRIMARY KEY);"
    ));
    let mut rebuilt = boot(widened, &[(5, ALICE, 2)], dir.path(), &keys)
        .await
        .expect("a snapshot of another bundle boots");
    assert_eq!(order_rows(rebuilt.conn()), owned(&[(5, ALICE, 2)]));
    insert_order(rebuilt.conn(), 6, ALICE).expect("alice adds an order");
    drop(rebuilt);
    let next_major = translated(&DOCUMENT.replacen("major 1", "major 2", 1));
    let mut rebuilt = boot(next_major, &SEEDED, dir.path(), &keys)
        .await
        .expect("a snapshot of the next major boots");
    assert_eq!(order_rows(rebuilt.conn()), owned(&SEEDED));
    assert_eq!(logged(rebuilt.conn()), Vec::<i64>::new());
}

#[tokio::test]
async fn a_replica_with_a_server_is_refused_and_kept() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let signed_in = || {
        ClientBuilder::new(schema(), NeverDial::<Script>::default())
            .signed_in(support::held(ALICE))
            .durable(
                DataDir::new(dir.path()),
                keys.clone(),
                MemoryRefreshStore::default(),
            )
            .open_driven()
    };
    let mut replica = signed_in().await.expect("the signed-in replica opens");
    insert_order(replica.conn(), 3, ALICE).expect("alice writes offline");
    drop(replica);
    let Err(refused) = boot(schema(), &SEEDED, dir.path(), &keys).await else {
        panic!("a standalone boot over a replica with a server must be refused");
    };
    assert!(
        matches!(
            refused,
            ClientError::Standalone(StandaloneRefusal::NotStandalone)
        ),
        "expected the refusal, got {refused}"
    );
    let mut replica = signed_in()
        .await
        .expect("the signed-in replica opens again");
    assert_eq!(
        order_rows(replica.conn()),
        owned(&[(3, ALICE, 1)]),
        "the offline write survived the refused boot"
    );
}

#[tokio::test]
async fn a_replica_whose_key_is_gone_is_wiped() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let mut first = booted(dir.path(), &keys).await;
    insert_order(first.conn(), 3, ALICE).expect("alice adds an order");
    drop(first);
    let name = snapshot_of(&schema(), &SEEDED).replica_name().to_owned();
    keys.clear(&name).await.expect("the key goes");
    let mut fresh = booted(dir.path(), &keys).await;
    assert_eq!(order_rows(fresh.conn()), owned(&SEEDED));
    assert_eq!(logged(fresh.conn()), Vec::<i64>::new());
    insert_order(fresh.conn(), 3, ALICE).expect("alice adds an order");
    drop(fresh);
    let mut fresh = boot_from(schema(), seed(&SEEDED), dir.path(), LostKeys::over(&keys))
        .await
        .expect("a boot on a platform that lost the key starts again");
    assert_eq!(order_rows(fresh.conn()), owned(&SEEDED));
}

#[tokio::test]
async fn a_file_its_first_boot_left_empty_is_built_again() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    drop(booted(dir.path(), &keys).await);
    let path = dir
        .path()
        .join(snapshot_of(&schema(), &SEEDED).replica_name());
    std::fs::write(&path, b"").expect("the file is emptied");
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.clone().into_os_string();
        sidecar.push(suffix);
        let _absent = std::fs::remove_file(sidecar);
    }
    let mut again = booted(dir.path(), &keys).await;
    assert_eq!(order_rows(again.conn()), owned(&SEEDED));
}

#[tokio::test]
async fn a_changed_seed_with_a_row_the_replica_refuses_changes_nothing() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let mut first = booted(dir.path(), &keys).await;
    insert_order(first.conn(), 3, ALICE).expect("alice adds an order");
    drop(first);
    let Err(refused) = boot_from(schema(), ownerless_seed(), dir.path(), keys.clone()).await else {
        panic!("a changed seed whose row the replica refuses must refuse the boot");
    };
    let ClientError::Standalone(StandaloneRefusal::SeedRefused { table }) = refused else {
        panic!("expected the seed refusal, got {refused}");
    };
    assert_eq!(table, "orders");
    let mut kept = booted(dir.path(), &keys).await;
    assert_eq!(
        order_rows(kept.conn()),
        owned(&[SEEDED[0], SEEDED[1], (3, ALICE, 1)])
    );
}

#[tokio::test]
async fn a_changed_seed_that_does_not_parse_changes_nothing() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let mut first = boot(unsplit(), &SEEDED, dir.path(), &keys)
        .await
        .expect("the unsplit replica boots");
    insert_order(first.conn(), 3, ALICE).expect("alice adds an order");
    drop(first);
    let garbage = zstd::encode_all(&b"not a diffset"[..], 3).expect("compress the seed");
    let refused = boot_from(unsplit(), garbage, dir.path(), keys.clone()).await;
    assert!(
        matches!(refused, Err(ClientError::Apply(_))),
        "a seed that does not parse is refused"
    );
    let mut kept = boot(unsplit(), &SEEDED, dir.path(), &keys)
        .await
        .expect("the recorded seed boots");
    assert_eq!(
        order_rows(kept.conn()),
        owned(&[SEEDED[0], SEEDED[1], (3, ALICE, 1)])
    );
}

#[tokio::test]
async fn a_seed_merges_from_and_to_no_row() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let mut empty = boot(schema(), &[], dir.path(), &keys)
        .await
        .expect("an empty seed boots");
    insert_order(empty.conn(), 3, ALICE).expect("alice adds an order");
    drop(empty);
    let mut seeded = booted(dir.path(), &keys).await;
    assert_eq!(
        order_rows(seeded.conn()),
        owned(&[SEEDED[0], SEEDED[1], (3, ALICE, 1)])
    );
    drop(seeded);
    let mut emptied = boot(schema(), &[], dir.path(), &keys)
        .await
        .expect("the emptied seed boots");
    assert_eq!(
        order_rows(emptied.conn()),
        owned(&[(3, ALICE, 1)]),
        "every seeded row goes and the visitor's stays"
    );
}

#[tokio::test]
async fn a_changeset_seed_merges_as_a_patchset_does() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let changeset = order_inserts(&SEEDED).into_iter().fold(
        ChangeSet::<SimpleTable, String, Vec<u8>>::new(),
        DiffOps::insert,
    );
    let compressed = zstd::encode_all(changeset.build().as_slice(), 3).expect("compress the seed");
    let mut first = boot_from(schema(), compressed, dir.path(), keys.clone())
        .await
        .expect("a changeset seed boots");
    assert_eq!(order_rows(first.conn()), owned(&SEEDED));
    drop(first);
    let mut merged = boot(schema(), &[SEEDED[1]], dir.path(), &keys)
        .await
        .expect("the changed seed boots");
    assert_eq!(order_rows(merged.conn()), owned(&[SEEDED[1]]));
}

#[tokio::test]
async fn a_running_client_keeps_its_writes_across_a_reload() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let running = || {
        ClientBuilder::new(schema(), NeverDial::<Script>::default())
            .standalone(snapshot_of(&schema(), &SEEDED))
            .durable(DataDir::new(dir.path()), keys.clone())
            .open_with_pump()
    };
    let (client, pump) = running().await.expect("the durable client boots");
    let pump = tokio::spawn(pump);
    assert_eq!(client.custody(), keys.protection());
    client
        .client()
        .write(|connection| insert_order(connection, 3, ALICE))
        .await
        .expect("alice writes");
    pump.abort();
    let _aborted = pump.await;
    drop(client);
    let (client, pump) = running().await.expect("the durable client boots again");
    let pump = tokio::spawn(pump);
    let rows = client
        .client()
        .with_conn(|connection| order_rows(connection.conn()))
        .await
        .expect("read the orders");
    assert_eq!(rows, owned(&[SEEDED[0], SEEDED[1], (3, ALICE, 1)]));
    pump.abort();
}

#[tokio::test]
async fn a_boot_that_stopped_before_its_seed_landed_boots_again() {
    let dir = tempfile::tempdir().expect("a data directory");
    let keys = SharedKeys::default();
    let broken = Snapshot::new(
        &connetto_test_harness::ids::user(ALICE),
        schema().version(),
        b"not zstd".to_vec(),
    )
    .expect("the identity serializes");
    let refused = ClientBuilder::new(schema(), NeverDial::<Script>::default())
        .standalone(broken)
        .durable(DataDir::new(dir.path()), keys.clone())
        .open_driven()
        .await;
    assert!(
        matches!(refused, Err(ClientError::Compression(_))),
        "the seed fails once the replica file exists"
    );
    let mut connection = booted(dir.path(), &keys).await;
    assert_eq!(order_rows(connection.conn()), owned(&SEEDED));
}
