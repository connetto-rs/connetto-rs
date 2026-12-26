//! Native acceptance for phase E2: the replica actually stops being plaintext.
//!
//! Every assertion here is about a real file on disk written by a real
//! `ConnettoConnection`, not about a pragma having been issued. The four
//! properties E2 owes are proven in order: the replica is ciphertext at rest, a
//! fresh process holding the cached key resumes with its unsynced work intact, a
//! process without the key cannot read a byte, and the device-local tier is
//! covered rather than quietly left in the clear.
//!
//! The codec is `SQLCipher`, vendored by `libsqlite3-sys` under
//! `bundled-sqlcipher` and linked in place of the vanilla amalgamation. That
//! substitution is itself under test: [`cipher::unlock`] refuses to
//! pretend when no codec is linked, because in a codec-less SQLite `PRAGMA key`
//! is an unrecognised pragma that succeeds and encrypts nothing.

use connetto_client::{
    ClientBuilder, ClientError, DataDir, MemoryRefreshStore, ReplicaKey, SyncSchema, cipher,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::test_support::FakeTransport;
use diesel::connection::SimpleConnection;
use diesel::prelude::*;

/// A string written into the replica that must never appear in the file bytes.
const MARKER: &str = "connetto-plaintext-canary-a7f31c0e";

/// A string written into the local tier, kept distinct so a tier assertion
/// cannot pass on the replica's canary by accident.
const TIER_MARKER: &str = "connetto-tier-canary-4b90d215";

/// The file magic a plaintext SQLite database starts with. An encrypted file
/// opens with the 16-byte per-database salt instead.
const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";

const SQLITE_DDL: &str = "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)";
const TIER_DDL: &str = "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)";
/// The major line the schema source declares.
const SOURCE: &str = "-- connetto:major 1";

diesel::table! {
    /// Test table for items in the replica.
    items (id) {
        /// Item identifier, the primary key.
        id -> Integer,
        /// Item label text.
        label -> Nullable<Text>,
    }
}

// Unqualified, like the tier suite: SQLite resolves the name across the attached
// schemas, so one declaration serves the tier wherever it is attached.
diesel::table! {
    /// Test table for notes in the local tier.
    notes (id) {
        /// Note identifier, the primary key.
        id -> Integer,
        /// Note content text.
        body -> Nullable<Text>,
    }
}

diesel::allow_tables_to_appear_in_same_query!(items, notes);

fn key() -> ReplicaKey {
    let mut bytes = [0u8; ReplicaKey::LEN];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::try_from(index).expect("the key is shorter than 256 bytes");
    }
    ReplicaKey::from_bytes(bytes)
}

fn other_key() -> ReplicaKey {
    ReplicaKey::from_bytes([0xa5; ReplicaKey::LEN])
}

/// Whether `haystack` contains `needle` as a contiguous byte run.
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.len() <= haystack.len()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Create a standalone database at `path` under `cipher` and apply `ddl`, which
/// is the first boot of any database that owns its own connection: there is no
/// plaintext-to-encrypted transform that works on both page codecs, so an
/// encrypted database is born encrypted and takes its schema from DDL.
fn first_boot_standalone(path: &str, key: Option<&ReplicaKey>, ddl: &str) {
    let mut conn = SqliteConnection::establish(path).expect("create the database");
    if let Some(key) = key {
        cipher::unlock(&mut conn, key).expect("apply the key");
    }
    conn.batch_execute(ddl).expect("apply the schema");
}

#[tokio::test]
async fn an_encrypted_replica_is_ciphertext_at_rest_and_a_plaintext_one_is_not() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let credential = super::support::held("token");
    let encrypted = dir.path().join(credential.replica_name());
    let plaintext = dir.path().join("plaintext.sqlite");

    let plaintext_url = url(&plaintext);
    let store = super::support::key_store_with(&credential, key()).await;
    let mut conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(FakeTransport::accepting()),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .connect_driven()
    .await
    .expect("connect");
    diesel::insert_into(items::table)
        .values((items::id.eq(1), items::label.eq(MARKER)))
        .execute(conn.conn())
        .expect("write the canary");
    drop(conn);

    // The control is a bare SQLite connection rather than a second replica,
    // because a durable replica is always encrypted now. What it has to prove is
    // unchanged: the same bytes written with no codec stay readable, so the
    // assertions above measure the codec rather than the absence of the string.
    first_boot_standalone(&plaintext_url, None, SQLITE_DDL);
    {
        let mut plain =
            SqliteConnection::establish(&plaintext_url).expect("open the plaintext control");
        diesel::insert_into(items::table)
            .values((items::id.eq(1), items::label.eq(MARKER)))
            .execute(&mut plain)
            .expect("write the canary in the clear");
    }

    let cipher_bytes = std::fs::read(&encrypted).expect("read the encrypted replica");
    assert!(
        !cipher_bytes.starts_with(SQLITE_MAGIC),
        "an encrypted database opens with the key salt, not the SQLite magic"
    );
    assert!(
        !contains(&cipher_bytes, MARKER.as_bytes()),
        "the row value must not survive as plaintext anywhere in the file"
    );
    assert!(
        !contains(&cipher_bytes, b"CREATE TABLE items"),
        "the schema text must not survive as plaintext either"
    );

    // The control proves the assertions above are testing the codec rather than
    // the absence of the string: the same write with no codec leaves both
    // readable on disk.
    let plain_bytes = std::fs::read(&plaintext).expect("read the plaintext replica");
    assert!(plain_bytes.starts_with(SQLITE_MAGIC));
    assert!(contains(&plain_bytes, MARKER.as_bytes()));
    assert!(contains(&plain_bytes, b"CREATE TABLE items"));
}

#[tokio::test]
async fn a_fresh_process_with_the_cached_key_resumes_with_its_unsynced_work() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let credential = super::support::held("token");

    let unsynced = {
        let store = super::support::key_store_with(&credential, key()).await;
        let mut conn = ClientBuilder::new(
            super::support::bundle(SQLITE_DDL),
            super::support::Once::new(FakeTransport::accepting()),
        )
        .signed_in(credential.clone())
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .connect_driven()
        .await
        .expect("first connect");
        diesel::insert_into(items::table)
            .values((items::id.eq(7), items::label.eq(MARKER)))
            .execute(conn.conn())
            .expect("write a row");
        conn.push().await.expect("upload the captured mutation");
        let unsynced = conn.unsynced();
        assert!(
            !unsynced.is_empty(),
            "the fake server never acknowledges, so the mutation stays pending"
        );
        unsynced
    };

    // A different connection, the same file and the
    // same cached key: this is the cold start an offline reboot performs.
    let store = super::support::key_store_with(&credential, key()).await;
    let mut conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(FakeTransport::accepting()),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .connect_driven()
    .await
    .expect("reopen with the cached key");
    let rows: Vec<Option<String>> = items::table
        .select(items::label)
        .load(conn.conn())
        .expect("read the rows back");
    assert_eq!(rows, vec![Some(MARKER.to_owned())]);
    assert_eq!(
        conn.unsynced(),
        unsynced,
        "the pending mutation survives the encrypted round trip and replays"
    );
}

#[tokio::test]
async fn a_process_without_the_key_cannot_read_the_replica() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let credential = super::support::held("token");
    let path = dir.path().join(credential.replica_name());
    let db = url(&path);

    {
        let store = super::support::key_store_with(&credential, key()).await;
        let mut conn = ClientBuilder::new(
            super::support::bundle(SQLITE_DDL),
            super::support::Once::new(FakeTransport::accepting()),
        )
        .signed_in(credential.clone())
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .connect_driven()
        .await
        .expect("first connect");
        diesel::insert_into(items::table)
            .values((items::id.eq(1), items::label.eq(MARKER)))
            .execute(conn.conn())
            .expect("write the canary");
    }

    // A device whose key store was cleared while its replica survived gets fresh
    // material at the next login, which is the benign path into this error. It is
    // reported as its own variant rather than as corruption, because the recovery
    // is discard and re-sync.
    let store = super::support::key_store_with(&credential, other_key()).await;
    let wrong = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(FakeTransport::accepting()),
    )
    .signed_in(credential.clone())
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .connect_driven()
    .await;
    match wrong {
        Err(ClientError::ReplicaUndecryptable(_)) => {}
        Err(other) => panic!("expected ReplicaUndecryptable, got {other:?}"),
        Ok(_) => panic!("a wrong key must not open the replica"),
    }

    // An open with no key at all fails too, and specifically not by silently
    // reading garbage: the codec never gets a key, so the first header read
    // fails. This is a bare connection because `Replica` can no longer express
    // an unkeyed durable file, which is the point of the phase that removed it.
    let mut unkeyed = SqliteConnection::establish(&db).expect("establish without a key");
    assert!(
        unkeyed.batch_execute("SELECT count(*) FROM items").is_err(),
        "no key at all must not read the replica either"
    );
    drop(unkeyed);

    // And the discard the error documents actually clears the file, so the next
    // connect rebuilds. `force` is set because the pending mutations live inside
    // the file this key will not open, so there is nothing left to guard.
    connetto_client::teardown::purge_replica(&path, &[], true).expect("discard the replica");
    let store = super::support::key_store_with(&credential, other_key()).await;
    let mut fresh = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(FakeTransport::accepting()),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .connect_driven()
    .await
    .expect("a discarded replica re-boots under the new key");
    let rows: Vec<Option<String>> = items::table
        .select(items::label)
        .load(fresh.conn())
        .expect("read the empty replica");
    assert!(
        rows.is_empty(),
        "the rebuilt replica is empty and re-syncs from the server"
    );
}

#[tokio::test]
async fn the_durable_local_tier_is_encrypted_under_the_replica_key_and_resumes() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let credential = super::support::held("token");
    let tier_path = dir
        .path()
        .join(format!("{}-tier", credential.replica_name()));
    let bundle = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                SQLITE_DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some(TIER_DDL),
        )
        .expect("the source declares major 1"),
    );

    // First boot. The tier is created through the replica connection, which is
    // what makes its key salt agree with the replica's, and nothing else does.
    {
        let store = super::support::key_store_with(&credential, key()).await;
        let mut conn = ClientBuilder::new(
            bundle.clone(),
            super::support::Once::new(FakeTransport::accepting()),
        )
        .signed_in(credential.clone())
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .connect_driven()
        .await
        .expect("connect the encrypted replica");
        assert!(conn.local_tables().contains("notes"));
        diesel::insert_into(notes::table)
            .values((notes::id.eq(1), notes::body.eq(TIER_MARKER)))
            .execute(conn.conn())
            .expect("write into the tier");
    }

    let bytes = std::fs::read(&tier_path).expect("read the tier file");
    assert!(
        !bytes.starts_with(SQLITE_MAGIC),
        "the tier file is ciphertext too, which matters most of all: it has no server copy to re-sync from"
    );
    assert!(!contains(&bytes, TIER_MARKER.as_bytes()));
    assert!(!contains(&bytes, b"CREATE TABLE notes"));

    // Second run: the existing tier file re-attaches with no DDL and no key
    // clause, and its rows come back. This is the resume path, and it works
    // because the first boot made the two salts agree.
    let store = super::support::key_store_with(&credential, key()).await;
    let mut conn = ClientBuilder::new(
        bundle,
        super::support::Once::new(FakeTransport::accepting()),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .connect_driven()
    .await
    .expect("reopen the encrypted replica");
    let rows: Vec<Option<String>> = notes::table
        .select(notes::body)
        .load(conn.conn())
        .expect("read the tier rows back");
    assert_eq!(rows, vec![Some(TIER_MARKER.to_owned())]);
}

#[tokio::test]
async fn a_tier_file_from_another_connection_cannot_attach_to_an_encrypted_replica() {
    let bundle = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                SQLITE_DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some(TIER_DDL),
        )
        .expect("the source declares major 1"),
    );

    // Two ways an app reaches this: a plaintext baked template, which is what a
    // build-time artifact always is, and an encrypted file some other connection
    // created, which carries its own key salt. Neither can attach, and the point
    // is that neither silently leaves the tier in the clear.
    for (name, tier_key) in [("plaintext.sqlite", None), ("foreign.sqlite", Some(key()))] {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let credential = super::support::held("token");
        let replica_url = url(&dir.path().join(credential.replica_name()));
        let tier = format!("{replica_url}-tier");
        first_boot_standalone(&tier, tier_key.as_ref(), TIER_DDL);
        let store = super::support::key_store_with(&credential, key()).await;
        let result = ClientBuilder::new(
            bundle.clone(),
            super::support::Once::new(FakeTransport::accepting()),
        )
        .signed_in(credential)
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .connect_driven()
        .await;
        assert!(
            result.is_err(),
            "attaching {name} must fail rather than leaving the tier readable"
        );
    }
}

/// Set `SQLCipher`'s process-wide defaults to version 3, as an application that
/// opens older databases of its own in the same process may.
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

/// Every database a client opens or attaches takes the declared format and
/// cache, whatever the application made of the process-wide defaults, so files
/// written under one set of defaults open under another.
#[tokio::test]
async fn every_database_keeps_the_declared_format_when_the_process_defaults_change() {
    const SHARED_DDL: &str =
        "CREATE TABLE connetto_shared.words_store (id INTEGER PRIMARY KEY, label TEXT NOT NULL);";
    const READER: &str = "CREATE TEMP VIEW words AS SELECT * FROM connetto_shared.words_store;";
    let schema = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                format!(
                    "{SQLITE_DDL}; CREATE TABLE words_store (id INTEGER PRIMARY KEY, label TEXT NOT NULL); CREATE VIEW words AS SELECT * FROM words_store;"
                ),
                [("words", "words_store")],
                ["words"],
            )
            .with_shared_tables(["words"])
            .with_shared_layout(connetto_core::schema::SharedLayout::new(
                format!("{SQLITE_DDL}; {SHARED_DDL} {READER}"),
                format!("{SQLITE_DDL}; {READER}"),
                format!("{SHARED_DDL} {READER}"),
                READER,
            )),
            Some(TIER_DDL),
        )
        .expect("the source declares major 1"),
    );
    let dir = tempfile::tempdir().expect("a temporary directory");
    let keys = super::support::SharedKeys::default();
    let credential = super::support::held("token");

    for run in ["create", "reopen"] {
        change_the_process_defaults();
        let mut conn = ClientBuilder::new(
            schema.clone(),
            super::support::NeverDial::<FakeTransport>::default(),
        )
        .signed_in(credential.clone())
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            keys.clone(),
            MemoryRefreshStore::default(),
        )
        .open_driven()
        .await
        .expect("open the replica, its tier and the shared store");
        for database in ["main", "connetto_local", "connetto_shared"] {
            assert_eq!(
                pragma(conn.conn(), database, "page_size"),
                4096,
                "{database} on {run}"
            );
            assert_eq!(
                pragma(conn.conn(), database, "cache_size"),
                -16_384,
                "{database} on {run}"
            );
        }
        if run == "create" {
            diesel::insert_into(notes::table)
                .values((notes::id.eq(1), notes::body.eq(TIER_MARKER)))
                .execute(conn.conn())
                .expect("write into the tier");
        } else {
            let rows: Vec<Option<String>> = notes::table
                .select(notes::body)
                .load(conn.conn())
                .expect("read the tier rows back");
            assert_eq!(rows, vec![Some(TIER_MARKER.to_owned())]);
        }
    }

    // Each file alone under its own key, as the tier migration and the logout
    // open them.
    change_the_process_defaults();
    let replica = credential.replica_name();
    let shared = connetto_client::shared_store_name(connetto_client::REPLICA_PREFIX);
    for (file, key_name) in [
        (replica.to_owned(), replica),
        (format!("{replica}-tier"), replica),
        (shared.clone(), &shared),
    ] {
        let key = connetto_core::traits::ReplicaKeyStore::load(&keys, key_name)
            .await
            .expect("read the key store")
            .expect("the open provisioned a key");
        let mut alone =
            SqliteConnection::establish(&url(&dir.path().join(&file))).expect("open the file");
        cipher::unlock(&mut alone, &key)
            .unwrap_or_else(|err| panic!("{file} opens alone under its key: {err}"));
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

/// A file written on one target opens on the other. The browser suite opens
/// the same two files.
#[test]
fn an_encrypted_file_opens_whichever_target_wrote_it() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    for writer in ["native", "browser"] {
        let file = format!("{writer}.sqlcipher");
        let copy = dir.path().join(&file);
        std::fs::copy(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures")
                .join(&file),
            &copy,
        )
        .expect("copy the file");
        let key = ReplicaKey::from_bytes([0x5a; ReplicaKey::LEN]);
        let mut opened = SqliteConnection::establish(&url(&copy)).expect("open the file");
        cipher::unlock(&mut opened, &key).expect("the key decrypts the file");
        let mut attached = SqliteConnection::establish(":memory:").expect("open a connection");
        connetto_client::harden::attach_keyed_in_window(
            &mut attached,
            &url(&copy),
            "connetto_local",
            connetto_client::harden::AttachPermits::CreateAndWrite,
            &key,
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
}

/// The utf-8 form of a temporary path, with the same expectation spelled once.
fn url(path: &std::path::Path) -> String {
    path.to_str().expect("a utf-8 temporary path").to_owned()
}
