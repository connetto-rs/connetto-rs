//! Browser acceptance for phase E4: the account switch, against real OPFS.
//!
//! This is the claim the plan carried longest without ever running. Phases
//! `41e2888` and `bcc20a0` both deferred it, and E2 and E3 proved the pieces it
//! rests on (a distinct replica per identity, a distinct key per identity) without
//! ever putting two identities on one OPFS pool and switching between them.
//!
//! Runs in a dedicated worker, because the OPFS sahpool VFS needs synchronous
//! access handles and only a worker has them, and drives a real
//! [`ConnettoConnection`] over a fake transport rather than a bare
//! `SqliteConnection`, so the replica opens through exactly the path
//! `boot_db_worker` uses: the codec URL, the key, and the WAL pragma.
//!
//! The keys are two fixed values rather than minted ones, because the link from an
//! identity to its own key is what the `key_store` and `teardown` suites prove.
//! What this suite owes is that two identities' replicas are mutually opaque and
//! that a switch destroys nothing.
//!
//! R17 added the same claim for the device-private database beside each replica,
//! which used to carry one name for the whole device while its key was per
//! identity, so the second identity to sign in opened the first one's file and
//! could not unlock it.

#![cfg(all(target_family = "wasm", target_os = "unknown"))]

use connetto_client::cipher::{UnlockError, unlock};
use connetto_client::{
    ClientBuilder, ClientError, ConnettoConnection, ContentPlace, Custody, FirstThen, Gate,
    HeldCredential, Located, ReplicaKey, ReplicaPlace, SyncSchema, UnsyncedWrite, replica_db_name,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::test_support::FakeTransport;
use connetto_core::traits::{ReplicaKeyStore, Transport};
use connetto_web::auth::{BuilderKeyStore, IdbKeyStore};
use connetto_web::storage::{ReplicaStorage, tier_db_name};
use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use diesel::{Connection, SqliteConnection};
use std::rc::Rc;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// The major line the test schema source declares.
const SOURCE: &str = "-- connetto:major 1";

const SQLITE_DDL: &str = "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)";
const TIER_DDL: &str = "CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT)";

/// The replica-name prefix, distinct from the other suites' so one OPFS pool
/// holds them all without collision.
const PREFIX: &str = "e4-switch";

diesel::table! {
    /// Test table for replica contents
    items (id) {
        /// Item identifier, the primary key
        id -> Integer,
        /// Optional item label
        label -> Nullable<Text>,
    }
}

diesel::table! {
    /// Test table for device-private contents
    drafts (id) {
        /// Draft identifier, the primary key
        id -> Integer,
        /// Optional draft body
        body -> Nullable<Text>,
    }
}

/// The client schema over [`SQLITE_DDL`].
fn schema() -> SyncSchema {
    SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                SQLITE_DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            None::<&str>,
        )
        .expect("the source declares major 1"),
    )
}

/// The replica at exactly `url`, fresh or already there as the test says.
struct At {
    url: String,
    exists: bool,
}

impl ReplicaPlace for At {
    fn locate(&self, name: &str) -> Result<Located, ClientError> {
        Ok(Located::new(
            name,
            self.url.clone(),
            self.exists,
            ContentPlace::InMemory,
        ))
    }
}

/// A key store holding one key for every record.
struct Holding(ReplicaKey);

impl ReplicaKeyStore for Holding {
    type Error = ClientError;

    fn load(&self, _name: &str) -> impl Future<Output = Result<Option<ReplicaKey>, ClientError>> {
        core::future::ready(Ok(Some(self.0.clone())))
    }

    fn store(
        &self,
        _name: &str,
        _key: &ReplicaKey,
    ) -> impl Future<Output = Result<(), ClientError>> {
        core::future::ready(Ok(()))
    }

    fn clear(&self, _name: &str) -> impl Future<Output = Result<(), ClientError>> {
        core::future::ready(Ok(()))
    }

    fn protection(&self) -> Custody {
        Custody::Ephemeral
    }
}

/// A dialer handing out `transport` once and nothing after.
fn once<T: Transport + 'static>(
    transport: T,
) -> FirstThen<impl FnMut() -> core::future::Ready<Result<T, &'static str>>> {
    FirstThen::new(transport, || core::future::ready(Err("spent")))
}

/// The share keys' store a durable build passes beside the fixture replica
/// keys, over the real `IndexedDB` key store the worker uses.
async fn share_store() -> BuilderKeyStore {
    BuilderKeyStore::new(Rc::new(
        IdbKeyStore::open().await.expect("open the key store"),
    ))
}

/// The replica at `url` under `key`, created when `fresh`, over a fake server
/// that acknowledges the handshake and nothing else.
async fn open_at(
    url: &str,
    key: ReplicaKey,
    fresh: bool,
) -> Result<ConnettoConnection<FakeTransport>, ClientError> {
    ClientBuilder::new(schema(), once(FakeTransport::accepting()))
        .signed_in(
            HeldCredential::new(
                connetto_client::Grant::new(format!("user:{}", user("tester"))),
                &user("tester"),
            )
            .expect("a string identity serializes"),
        )
        .durable(
            At {
                url: url.to_owned(),
                exists: !fresh,
            },
            Holding(key),
            share_store().await,
        )
        .with_gate(Gate::off())
        .connect_driven()
        .await
}

fn key_from_byte(byte: u8) -> ReplicaKey {
    ReplicaKey::from_bytes([byte; ReplicaKey::LEN])
}

/// Open a device-private database the way the DB worker does: its own connection
/// over its own file, with the replica's key applied explicitly.
fn open_tier(
    storage: &ReplicaStorage,
    name: &str,
    key: &ReplicaKey,
) -> Result<SqliteConnection, UnlockError> {
    let mut conn = SqliteConnection::establish(&storage.db_url(name)).expect("open the tier file");
    unlock(&mut conn, key)?;
    Ok(conn)
}

/// First-boot the encrypted replica at `url` under `key`, write a row, and leave
/// the captured mutation queued, since the fake server acknowledges the handshake
/// and nothing else. Returns the pending writes, captured before the connection
/// drops, which it must: one connection per database.
async fn first_boot_with_a_queued_row(url: &str, key: ReplicaKey) -> Vec<UnsyncedWrite> {
    let mut conn = open_at(url, key, true).await.expect("first connect");
    assert!(
        conn.unsynced().is_empty(),
        "no unsynced work on a fresh replica"
    );
    diesel::insert_into(items::table)
        .values((items::id.eq(1), items::label.eq("alice-row")))
        .execute(conn.conn())
        .expect("insert the row");
    conn.push().await.expect("upload the captured mutation");
    let unsynced = conn.unsynced();
    assert!(
        !unsynced.is_empty(),
        "the unacknowledged mutation stays pending"
    );
    unsynced
}

/// Phase E4 acceptance, the browser half of the account switch: a distinct
/// replica per identity, each undecryptable with the other's key, neither
/// deleted, all against a real OPFS pool.
#[wasm_bindgen_test]
async fn an_account_switch_opens_a_distinct_opaque_replica_and_deletes_nothing() {
    let storage = ReplicaStorage::install().await.expect("install storage");

    // The pool is shared with the other suites in this origin, so start from a
    // known state rather than from whatever an earlier run left.
    let alice = replica_db_name(PREFIX, &user("alice")).expect("derive alice");
    let bob = replica_db_name(PREFIX, &user("bob")).expect("derive bob");
    storage.delete_db(&alice).expect("clear alice");
    storage.delete_db(&bob).expect("clear bob");

    assert_ne!(alice, bob, "distinct identities select distinct replicas");
    assert_eq!(
        alice,
        replica_db_name(PREFIX, &user("alice")).expect("derive alice again"),
        "one identity always returns to the same replica",
    );

    let alice_key = key_from_byte(0x11);
    let bob_key = key_from_byte(0x22);
    let alice_url = storage.db_url(&alice);
    let bob_url = storage.db_url(&bob);

    // Alice's boot: a fresh replica, a synced row, and a mutation left queued
    // because the fake server acknowledges the handshake and nothing else.
    let alice_unsynced = first_boot_with_a_queued_row(&alice_url, alice_key.clone()).await;

    // The switch. Bob's boot derives a different name, so it first-boots an empty
    // replica rather than resuming onto Alice's rows or her pending mutations.
    {
        let mut conn = open_at(&bob_url, bob_key, true).await.expect("connect bob");
        let seen: Vec<Option<String>> = items::table
            .select(items::label)
            .load(conn.conn())
            .expect("read bob");
        assert!(seen.is_empty(), "bob's replica holds none of alice's rows");
        assert!(
            conn.unsynced().is_empty(),
            "and none of her pending mutations either"
        );
    }

    // Nothing was deleted by the switch, read off the pool's own listing. This is
    // what makes a return fast and what makes a wipe have to be explicit.
    let listed = storage.list().expect("list the pool");
    assert!(
        listed.iter().any(|entry| entry == &alice) && listed.iter().any(|entry| entry == &bob),
        "a switch deletes neither replica"
    );

    // The two files are mutually opaque. Naming the other identity's replica
    // while holding this identity's key does not read it, so a switch cannot
    // degrade into a cross-identity resume even if the file selection were wrong.
    let crossed = open_at(&bob_url, alice_key.clone(), false).await;
    match crossed {
        Err(ClientError::ReplicaUndecryptable(_)) => {}
        Err(other) => panic!("expected ReplicaUndecryptable, got {other:?}"),
        Ok(_) => panic!("one identity's key must not open another's replica"),
    }

    // Switching back resumes the replica that was left alone, with its rows and
    // its queued mutation, so no snapshot leg is needed.
    let mut conn = open_at(&alice_url, alice_key, false)
        .await
        .expect("switch back to alice");
    let seen: Vec<Option<String>> = items::table
        .select(items::label)
        .load(conn.conn())
        .expect("read alice");
    assert_eq!(seen, vec![Some("alice-row".to_owned())]);
    assert_eq!(
        conn.unsynced(),
        alice_unsynced,
        "her unuploaded mutation survived the switch and replays"
    );
}

/// R17: the device-private database beside each replica belongs to that identity
/// too, so two accounts on one device each keep usable device-private data.
///
/// Opened the way `open_replica` opens it in the worker, as its own
/// connection over its own file with the replica's key applied explicitly,
/// because the browser tier is not attached and carries its own salt.
#[wasm_bindgen_test]
async fn a_second_identity_gets_its_own_openable_local_tier() {
    let storage = ReplicaStorage::install().await.expect("install storage");

    // Named from the replica, which is itself named from the identity, so the
    // convention under test is the worker's own rather than a copy of it.
    let alice_tier = tier_db_name(&replica_db_name(PREFIX, &user("alice")).expect("derive alice"));
    let bob_tier = tier_db_name(&replica_db_name(PREFIX, &user("bob")).expect("derive bob"));
    storage.delete_db(&alice_tier).expect("clear alice");
    storage.delete_db(&bob_tier).expect("clear bob");
    assert_ne!(
        alice_tier, bob_tier,
        "distinct identities select distinct device-private files"
    );

    let alice_key = key_from_byte(0x11);
    let bob_key = key_from_byte(0x22);

    // Each account first-boots its own tier and writes a draft into it.
    for (name, key, draft) in [
        (&alice_tier, &alice_key, "alice-draft"),
        (&bob_tier, &bob_key, "bob-draft"),
    ] {
        let mut tier = open_tier(&storage, name, key).expect("first-boot the tier");
        tier.batch_execute(TIER_DDL).expect("apply the tier schema");
        diesel::insert_into(drafts::table)
            .values((drafts::id.eq(1), drafts::body.eq(draft)))
            .execute(&mut tier)
            .expect("write the draft");
    }

    // Neither key opens the other's file. This is the failure the phase closed:
    // before it, both accounts named one file and the second one to arrive met
    // exactly this error with nowhere else to go.
    match open_tier(&storage, &bob_tier, &alice_key) {
        Err(UnlockError::WrongKey(_)) => {}
        Err(other) => panic!("expected WrongKey, got {other:?}"),
        Ok(_) => panic!("one identity's key must not open another's device-private database"),
    }

    // And each account still reads its own draft back.
    for (name, key, draft) in [
        (&alice_tier, &alice_key, "alice-draft"),
        (&bob_tier, &bob_key, "bob-draft"),
    ] {
        let mut tier = open_tier(&storage, name, key).expect("reopen the tier");
        let seen: Vec<Option<String>> = drafts::table
            .select(drafts::body)
            .load(&mut tier)
            .expect("read the tier");
        assert_eq!(seen, vec![Some(draft.to_owned())]);
    }
}

fn user(name: &str) -> rosetta_uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes()).into()
}
