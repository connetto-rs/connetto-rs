//! What a replica connection refuses when the process, or code holding the raw
//! handle, asks SQLite for more than connetto does.
//!
//! The shared cache is a process-wide switch and stays on once a test turns it
//! on. Every other test here holds with it on or off.

use core::ffi::{CStr, c_char};
use std::path::Path;

use connetto_client::{
    ClientBuilder, ClientError, ConnettoConnection, DataDir, Grant, HeldCredential, MemoryKeyStore,
    MemoryRefreshStore, SyncSchema, TransportFactory, cipher,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::test_support::{FakeTransport, replica_key};
use connetto_core::traits::{MaybeSend, ReplicaKeyStore};
use diesel::connection::SimpleConnection;
use diesel::prelude::*;

diesel::table! {
    /// The replica's table.
    items (id) {
        /// Row key.
        id -> BigInt,
    }
}

diesel::table! {
    /// The device-private tier's table.
    drafts (id) {
        /// Row key.
        id -> BigInt,
    }
}

/// The dialer of a run that never goes online.
struct Offline;

impl TransportFactory for Offline {
    type Transport = FakeTransport;
    type Error = std::io::Error;

    fn connect(
        &mut self,
    ) -> impl Future<Output = Result<FakeTransport, std::io::Error>> + MaybeSend {
        std::future::ready(Err(std::io::ErrorKind::NotConnected.into()))
    }
}

/// A replica with a tier in `dir`, and the name of its file.
async fn open(dir: &Path) -> Result<(ConnettoConnection<FakeTransport>, String), ClientError> {
    let user = connetto_test_harness::ids::user("tester");
    let credential = HeldCredential::new(Grant::new(format!("user:{user}")), &user)?;
    let name = credential.replica_name().to_owned();
    let keys = MemoryKeyStore::default();
    keys.store(&name, &replica_key()).await?;
    let schema = SyncSchema::new(
        SchemaBundle::new(
            "-- connetto:major 1",
            "",
            connetto_core::ReplicaCopy::new(
                "CREATE TABLE items (id INTEGER PRIMARY KEY)",
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some("CREATE TABLE drafts (id INTEGER PRIMARY KEY NOT NULL) STRICT;"),
        )
        .expect("the source declares major 1"),
    );
    let connection = ClientBuilder::new(schema, Offline)
        .signed_in(credential)
        .durable(
            DataDir::new(dir.to_path_buf()),
            keys,
            MemoryRefreshStore::default(),
        )
        .open_driven()
        .await?;
    Ok((connection, name))
}

/// Ask the C API to load an extension that does not exist, and return SQLite's
/// refusal.
fn load_through_the_c_api(connection: &mut SqliteConnection) -> String {
    let mut message: *mut c_char = core::ptr::null_mut();
    let load = |handle| {
        #[expect(unsafe_code, reason = "Diesel has no form of this call")]
        // SAFETY: `handle` is open for the whole call, the name is a C string
        // and `message` is a valid place for SQLite to write a pointer to.
        unsafe {
            libsqlite3_sys::sqlite3_load_extension(
                handle,
                c"absent-extension".as_ptr(),
                core::ptr::null(),
                &raw mut message,
            )
        }
    };
    #[expect(unsafe_code, reason = "the C API takes the raw handle")]
    // SAFETY: the closure neither closes nor keeps the handle.
    let code = unsafe { connection.with_raw_connection(load) };
    assert_ne!(code, libsqlite3_sys::SQLITE_OK, "nothing was there to load");
    assert!(!message.is_null(), "SQLite explains the refusal");
    #[expect(unsafe_code, reason = "the message is a C string")]
    // SAFETY: SQLite wrote a terminated string there, freed only below.
    let text = unsafe { CStr::from_ptr(message) }
        .to_string_lossy()
        .into_owned();
    #[expect(unsafe_code, reason = "SQLite allocated the message")]
    // SAFETY: the pointer came from SQLite and is not used again.
    unsafe {
        libsqlite3_sys::sqlite3_free(message.cast());
    }
    text
}

#[tokio::test]
async fn a_replica_loads_no_extension() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let (mut connection, _) = open(dir.path()).await.expect("open the replica");

    assert_eq!(
        load_through_the_c_api(connection.conn()),
        "not authorized",
        "through the C API"
    );
    let refused = diesel::sql_query("SELECT load_extension('absent-extension')")
        .execute(connection.conn())
        .expect_err("through the SQL function");
    assert_eq!(refused.to_string(), "not authorized");
}

/// Let `connection` read rows another connection of the same cache has not
/// committed, and count the rows of `table`.
macro_rules! uncommitted_rows {
    ($connection:expr, $table:ident) => {{
        $connection
            .batch_execute("PRAGMA read_uncommitted = 1")
            .expect("read uncommitted rows");
        $table::table
            .count()
            .get_result::<i64>(&mut $connection)
            .expect("count the rows")
    }};
}

/// A second connection to the replica's own file.
fn second(path: &Path) -> SqliteConnection {
    let mut connection = SqliteConnection::establish(path.to_str().expect("a UTF-8 path"))
        .expect("open the file again");
    cipher::unlock(&mut connection, &replica_key()).expect("unlock the file again");
    connection
}

#[tokio::test]
async fn a_replica_and_its_tier_keep_private_caches_in_a_sharing_process() {
    #[expect(unsafe_code, reason = "only the C API turns the shared cache on")]
    // SAFETY: the call sets one process-wide flag and takes no pointer.
    let code = unsafe { libsqlite3_sys::sqlite3_enable_shared_cache(1) };
    assert_eq!(code, libsqlite3_sys::SQLITE_OK);
    let dir = tempfile::tempdir().expect("a temporary directory");

    // Two connections connetto does not own, to show what sharing looks like.
    let plain = dir.path().join("plain.sqlite");
    let plain = plain.to_str().expect("a UTF-8 path");
    let mut writer = SqliteConnection::establish(plain).expect("open the writer");
    writer
        .batch_execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY); BEGIN; INSERT INTO items VALUES (1);",
        )
        .expect("leave a row uncommitted");
    let mut reader = SqliteConnection::establish(plain).expect("open the reader");
    assert_eq!(uncommitted_rows!(reader, items), 1, "the cache is shared");

    let (mut connection, name) = open(dir.path()).await.expect("open the replica");
    connection
        .conn()
        .batch_execute("BEGIN; INSERT INTO items VALUES (1); INSERT INTO drafts VALUES (1);")
        .expect("leave a row uncommitted in each database");
    let mut replica = second(&dir.path().join(&name));
    assert_eq!(uncommitted_rows!(replica, items), 0, "the replica");
    let mut tier = second(&dir.path().join(format!("{name}-tier")));
    assert_eq!(uncommitted_rows!(tier, drafts), 0, "the tier");
}
