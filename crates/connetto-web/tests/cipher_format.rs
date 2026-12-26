//! The one format every encrypted database in the browser is written in.
//!
//! Runs in a dedicated worker for the sahpool VFS.

#![cfg(all(target_family = "wasm", target_os = "unknown"))]

use connetto_client::cipher::{ReplicaKey, unlock};
use connetto_client::{
    ClientBuilder, ClientError, ConnettoConnection, ContentPlace, Custody, FirstThen, Gate, Grant,
    HeldCredential, Located, MemoryRefreshStore, ReplicaPlace, SyncSchema,
};
use connetto_core::schema::{SchemaBundle, SharedLayout};
use connetto_core::test_support::FakeTransport;
use connetto_core::traits::ReplicaKeyStore;
use connetto_web::RelayHub;
use connetto_web::storage::ReplicaStorage;
use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use sqlite_wasm_rs::vfs::transfer::DbTransfer as _;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const ITEMS: &str = "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT);";
const WORDS: &str =
    "CREATE TABLE connetto_shared.words_store (id INTEGER PRIMARY KEY, label TEXT NOT NULL);";
const READER: &str = "CREATE TEMP VIEW words AS SELECT * FROM connetto_shared.words_store;";
const TIER: &str = "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);";

/// Distinct from the other suites' names so one OPFS pool holds them all.
const PREFIX: &str = "cipher-format-";

diesel::table! {
    /// The table of the device-local tier.
    notes (id) {
        /// Note identifier.
        id -> Integer,
        /// Note text.
        body -> Nullable<Text>,
    }
}

diesel::table! {
    /// The table of the interchange files.
    interchange (id) {
        /// Row identifier.
        id -> Integer,
        /// Which target wrote the file.
        writer -> Text,
    }
}

fn key() -> ReplicaKey {
    ReplicaKey::from_bytes([0x5a; ReplicaKey::LEN])
}

/// Every name the client asks for, in the pool under this suite's prefix.
struct Pool<'a>(&'a ReplicaStorage);

impl ReplicaPlace for Pool<'_> {
    fn locate(&self, name: &str) -> Result<Located, ClientError> {
        let entry = format!("{PREFIX}{name}");
        let url = self.0.db_url(&entry);
        let exists = self.0.exists(&entry);
        Ok(Located::new(entry, url, exists, ContentPlace::InMemory))
    }
}

/// A key store holding [`key`] for every record.
struct OneKey;

impl ReplicaKeyStore for OneKey {
    type Error = ClientError;

    fn load(&self, _name: &str) -> impl Future<Output = Result<Option<ReplicaKey>, ClientError>> {
        core::future::ready(Ok(Some(key())))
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

async fn storage() -> ReplicaStorage {
    let storage = ReplicaStorage::install().await.expect("install storage");
    assert_eq!(
        storage.vfs_name(),
        "opfs-sahpool",
        "the suite needs the real OPFS pool, not the in-memory fallback"
    );
    storage
}

/// The replica, its tier and the shared store, opened as the worker opens them.
async fn open(storage: &ReplicaStorage) -> ConnettoConnection<FakeTransport> {
    let user: rosetta_uuid::Uuid =
        uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, b"cipher-format").into();
    let bundle = SchemaBundle::new(
        "-- connetto:major 1",
        "",
        connetto_core::ReplicaCopy::new(
            format!(
                "{ITEMS} CREATE TABLE words_store (id INTEGER PRIMARY KEY, label TEXT NOT NULL); CREATE VIEW words AS SELECT * FROM words_store;"
            ),
            [("words", "words_store")],
            ["words"],
        )
        .with_shared_tables(["words"])
        .with_shared_layout(SharedLayout::new(
            format!("{ITEMS} {WORDS} {READER}"),
            format!("{ITEMS} {READER}"),
            format!("{WORDS} {READER}"),
            READER,
        )),
        Some(TIER),
    )
    .expect("the fixture declares its major");
    ClientBuilder::new(
        SyncSchema::new(bundle),
        FirstThen::new(FakeTransport::accepting(), || {
            core::future::ready(Err("spent"))
        }),
    )
    .signed_in(
        HeldCredential::new(Grant::new(format!("user:{user}")), &user)
            .expect("the identity serializes"),
    )
    .durable(Pool(storage), OneKey, MemoryRefreshStore::default())
    .with_gate(Gate::off())
    .connect_driven()
    .await
    .expect("open the replica, its tier and the shared store")
}

/// Set `SQLCipher`'s process-wide defaults to version 3, as an application that
/// opens older databases of its own in the same worker may.
fn change_the_process_defaults() {
    SqliteConnection::establish(":memory:")
        .expect("open a scratch connection")
        .batch_execute("PRAGMA cipher_default_compatibility = 3")
        .expect("change the process-wide defaults");
}

/// The value of the integer pragma `name` on `schema`.
fn pragma(conn: &mut SqliteConnection, schema: &str, name: &str) -> i64 {
    diesel::select(diesel::dsl::sql::<diesel::sql_types::BigInt>(&format!(
        "{name} FROM pragma_{name}('{schema}')"
    )))
    .get_result(conn)
    .expect("read the pragma")
}

/// The pool entries this suite owns.
fn entries(storage: &ReplicaStorage) -> Vec<String> {
    storage
        .list()
        .expect("list the pool")
        .into_iter()
        .filter(|name| name.starts_with(PREFIX))
        .collect()
}

/// Every database the worker opens or attaches takes the declared format,
/// whatever the application made of the process-wide defaults, and each file
/// opens alone.
#[wasm_bindgen_test]
async fn every_database_keeps_the_declared_format_when_the_process_defaults_change() {
    let storage = storage().await;
    for name in entries(&storage) {
        storage.delete_db(&name).expect("clear an earlier file");
    }
    // The replica, the tier, the shared store and the hub state, each with a
    // rollback journal.
    storage.reserve(8).await.expect("room in the pool");
    let hub_meta = format!("{PREFIX}hub");

    for run in ["create", "reopen"] {
        change_the_process_defaults();
        let mut worker = open(&storage).await;
        for database in ["main", "connetto_local", "connetto_shared"] {
            assert_eq!(
                pragma(worker.conn(), database, "page_size"),
                4096,
                "{database} on {run}"
            );
            assert_eq!(
                pragma(worker.conn(), database, "cache_size"),
                -32_768,
                "{database} on {run}"
            );
        }
        if run == "create" {
            diesel::insert_into(notes::table)
                .values((notes::id.eq(1), notes::body.eq("kept")))
                .execute(worker.conn())
                .expect("write into the tier");
        } else {
            let rows: Vec<Option<String>> = notes::table
                .select(notes::body)
                .load(worker.conn())
                .expect("read the tier back");
            assert_eq!(rows, [Some("kept".to_owned())]);
        }
        change_the_process_defaults();
        let (_hub, _pump, _notices) =
            RelayHub::new(worker, &hub_meta).expect("the hub attaches its state");
    }

    let files = entries(&storage);
    assert_eq!(files.len(), 4, "{files:?}");
    for file in files {
        change_the_process_defaults();
        let mut alone = SqliteConnection::establish(&storage.db_url(&file)).expect("open the file");
        unlock(&mut alone, &key()).unwrap_or_else(|err| panic!("{file} opens alone: {err}"));
        assert_eq!(pragma(&mut alone, "main", "page_size"), 4096, "{file}");
    }
}

/// A file written on one target opens on the other. The native suite opens the
/// same two files.
#[wasm_bindgen_test]
async fn an_encrypted_file_opens_whichever_target_wrote_it() {
    let storage = storage().await;
    let ReplicaStorage::Opfs(pool) = &storage else {
        unreachable!("`storage` refuses the in-memory fallback");
    };
    storage.reserve(2).await.expect("room in the pool");
    for (writer, bytes) in [
        (
            "native",
            &include_bytes!("../../connetto-client/tests/fixtures/native.sqlcipher")[..],
        ),
        (
            "browser",
            &include_bytes!("../../connetto-client/tests/fixtures/browser.sqlcipher")[..],
        ),
    ] {
        let name = format!("{PREFIX}interchange-{writer}");
        storage.delete_db(&name).expect("clear an earlier file");
        pool.import_db_unchecked(&name, bytes)
            .expect("put the file in the pool");
        {
            let url = storage.db_url(&name);
            let mut opened = SqliteConnection::establish(&url).expect("open the file");
            unlock(&mut opened, &key()).expect("the key decrypts the file");
            let mut attached = SqliteConnection::establish(":memory:").expect("open a connection");
            connetto_client::harden::attach_keyed_in_window(
                &mut attached,
                &url,
                "connetto_local",
                connetto_client::harden::AttachPermits::CreateAndWrite,
                &key(),
            )
            .expect("attach the file");
            for conn in [&mut opened, &mut attached] {
                let rows: Vec<String> = interchange::table
                    .select(interchange::writer)
                    .load(conn)
                    .expect("read the row");
                assert_eq!(rows, [writer]);
            }
        }
        storage.delete_db(&name).expect("remove the file");
    }
}
