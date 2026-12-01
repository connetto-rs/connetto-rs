//! R62: connetto records nothing for a table whose only key is the implicit
//! `rowid`, so it refuses one unless the application accepted the loss.
//!
//! The first test here is the finding rather than the fix: it writes a row to
//! an unkeyed table the application accepted and shows the outbox records
//! nothing, which is why the refusals below exist. Before the fix
//! the same test ran without the acceptance and passed, because
//! `CREATE TABLE prefs (name TEXT, value TEXT)` is a keyed table by SQLite's
//! rules, so nothing warned the developer and the write was never uploaded.

use connetto_client::{
    ClientBuilder, ClientError, DataDir, MemoryRefreshStore, ReplicaKey, SyncSchema,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::test_support::FakeTransport;
use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use tempfile::tempdir;

/// A synced schema whose second table declares no key.
const MIXED_DDL: &str = "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT); \
     CREATE TABLE prefs (name TEXT, value TEXT)";

/// One keyed table, so a test can create its own tables afterwards.
const KEYED_DDL: &str = "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)";
/// The major line the schema source declares.
const SOURCE: &str = "-- connetto:major 1";

fn key() -> ReplicaKey {
    ReplicaKey::from_bytes([0x62; ReplicaKey::LEN])
}

/// One `count(*)` from the replica's own catalogue.
#[derive(diesel::QueryableByName)]
struct Counted {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    rows_found: i64,
}

/// The refused names, or a panic naming what came back instead. Takes the
/// whole result, since a connection is not `Debug` and `expect_err` needs it.
fn refused<T>(result: Result<T, ClientError>) -> Vec<String> {
    match result {
        Err(ClientError::WritesNotRecorded { tables }) => tables,
        Err(other) => panic!("expected a key-requirement refusal, got {other}"),
        Ok(_) => panic!("expected a refusal, got success"),
    }
}

#[test]
fn translated_full_text_helpers_need_no_application_key_acceptance() {
    let bundle = connetto_translate::translate_shared::<String, connetto_core::bots::TextIds>(
        connetto_translate::Documents::new(
            "-- connetto:major 1
             CREATE TABLE documents (id INT PRIMARY KEY, body TEXT NOT NULL);
             CREATE INDEX documents_search ON documents USING GIN (to_tsvector('english', body));",
            "",
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ),
        &[],
    )
    .expect("translate full text index");
    let mut connection = ClientBuilder::new(
        SyncSchema::new(bundle),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .signed_in(super::support::held("search"))
    .open_driven()
    .expect("open full text replica");
    connection
        .batch_execute("INSERT INTO documents VALUES (1, 'searchable')")
        .expect("write indexed document");
    assert_eq!(connection.take_changed(), ["documents"]);
}

#[tokio::test]
async fn local_shadow_tables_are_not_application_tables() {
    let directory = tempdir().expect("temporary directory");
    let credential = super::support::held("search");
    let store = super::support::key_store(&credential).await;
    let schema = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                KEYED_DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some("CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT);"),
        )
        .expect("build schema"),
    )
    .with_unrecorded_tables(["search"]);
    let mut connection = ClientBuilder::new(
        schema.clone(),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .signed_in(credential.clone())
    .durable(
        DataDir::new(directory.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("open local full text tier");
    connection
        .batch_execute("CREATE VIRTUAL TABLE connetto_local.search USING fts5(body)")
        .expect("create local full text storage");
    drop(connection);
    let store = super::support::key_store(&credential).await;
    let connection = ClientBuilder::new(
        schema,
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(directory.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("reopen local full text tier");
    let mut tables = connection
        .local_tables()
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    tables.sort_unstable();
    assert_eq!(tables, ["drafts", "search"]);
}

/// The finding: a write to an unkeyed table is captured by nothing, so the
/// upload carries no trace of it, while the keyed table beside it travels.
///
/// This is the consented behaviour once the table is accepted, and it was the
/// silent one before this phase.
#[tokio::test]
async fn a_write_to_an_accepted_table_is_captured_by_nothing() {
    let mut conn = ClientBuilder::new(
        super::support::bundle(MIXED_DDL).with_unrecorded_tables(["prefs"]),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the replica");

    conn.batch_execute("INSERT INTO prefs (name, value) VALUES ('theme', 'dark')")
        .expect("the write itself succeeds");
    assert_eq!(
        conn.push().await.expect("push"),
        None,
        "the outbox recorded nothing, so there is no mutation to send"
    );

    conn.batch_execute("INSERT INTO items (id, label) VALUES (1, 'kept')")
        .expect("write a keyed row");
    assert_eq!(
        conn.push().await.expect("push"),
        Some(1),
        "the keyed table records and uploads"
    );
}

/// The same schema without the acceptance never opens, and the refusal says
/// which table and what to write.
#[test]
fn a_rowid_only_table_is_refused_at_open() {
    let tables = refused(
        ClientBuilder::new(
            super::support::bundle(MIXED_DDL),
            super::support::NeverDial::<FakeTransport>::default(),
        )
        .open_driven(),
    );
    assert_eq!(tables.len(), 1, "only the unkeyed table: {tables:?}");
    let refusal = &tables[0];
    assert!(refusal.contains("prefs"), "names the table: {refusal}");
    assert!(refusal.contains("PRIMARY KEY"), "names the fix: {refusal}");
}

/// `UNIQUE(a, b)` satisfies a reader and not the recorder, so it is refused
/// too. This is the case a developer is most likely to think is covered.
#[test]
fn a_unique_constraint_without_a_primary_key_is_refused() {
    let tables = refused(
        ClientBuilder::new(
            super::support::bundle("CREATE TABLE pairs (a TEXT, b TEXT, UNIQUE(a, b))"),
            super::support::NeverDial::<FakeTransport>::default(),
        )
        .open_driven(),
    );
    assert!(
        tables.iter().any(|refusal| refusal.contains("pairs")),
        "names the table: {tables:?}"
    );
}

/// A synced table the application creates mid-run goes through
/// `change_schema`, which refuses an unkeyed one as it is created rather than
/// at the next write or the next restart, where the loss would otherwise be
/// unbounded.
#[tokio::test]
async fn a_table_created_after_open_is_refused_as_it_is_created() {
    let mut conn = ClientBuilder::new(
        super::support::bundle(KEYED_DDL),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the replica");

    let tables = refused(conn.change_schema("CREATE TABLE later (body TEXT)"));
    assert!(
        tables.iter().any(|refusal| refusal.contains("later")),
        "names the table created mid-run: {tables:?}"
    );
}

/// A table whose key has `columns` columns, `c0` to `c{columns - 1}`.
fn keyed_by(table: &str, columns: usize) -> String {
    let names: Vec<String> = (0..columns).map(|index| format!("c{index}")).collect();
    format!(
        "CREATE TABLE {table} ({}, PRIMARY KEY ({}))",
        names
            .iter()
            .map(|name| format!("{name} INTEGER NOT NULL"))
            .collect::<Vec<_>>()
            .join(", "),
        names.join(", ")
    )
}

/// A change record numbers each key column in one byte, so a key of 255
/// columns records and uploads, and one of 256 is refused as it is created,
/// naming the limit, rather than failing at every push after its first write.
#[tokio::test]
async fn a_key_wider_than_a_change_record_numbers_is_refused() {
    let mut conn = ClientBuilder::new(
        super::support::bundle(KEYED_DDL),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the replica");

    let tables = refused(conn.change_schema(&keyed_by("too_wide", 256)));
    assert!(
        tables
            .iter()
            .any(|refusal| refusal.contains("too_wide") && refusal.contains("255")),
        "names the table and the limit: {tables:?}"
    );

    conn.change_schema(&keyed_by("widest", 255))
        .expect("a key of 255 columns is recorded");
    let values: Vec<String> = (0..255).map(|value| value.to_string()).collect();
    conn.batch_execute(&format!(
        "INSERT INTO widest VALUES ({})",
        values.join(", ")
    ))
    .expect("write a row");
    assert_eq!(conn.push().await.expect("the widest key uploads"), Some(1));
}

/// `ANALYZE` creates `sqlite_stat1`, which declares no primary key and moves
/// the schema cookie, so the write path meets it. It is SQLite's own table
/// rather than the application's, and skipping it is what keeps a replica
/// that was ever analysed writable.
#[tokio::test]
async fn sqlites_own_statistics_table_is_not_the_applications() {
    let mut conn = ClientBuilder::new(
        super::support::bundle(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT); \
             CREATE INDEX items_label ON items (label)",
        ),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the replica");
    conn.batch_execute("INSERT INTO items (id, label) VALUES (1, 'kept'); ANALYZE")
        .expect("analyse the replica");
    let counted: Vec<Counted> = diesel::sql_query(
        "SELECT count(*) AS rows_found FROM sqlite_master WHERE name = 'sqlite_stat1'",
    )
    .load(conn.conn())
    .expect("read the catalogue");
    assert_eq!(
        counted.first().map(|row| row.rows_found),
        Some(1),
        "ANALYZE really created the table"
    );

    assert_eq!(
        conn.push().await.expect("the statistics table is skipped"),
        Some(1),
        "the write travels"
    );
}

/// A write refused over a device-private table says so, because nothing in
/// that tier ever uploads and the message would otherwise read as an upload
/// failure (decision 4).
#[tokio::test]
async fn a_tier_table_created_after_open_is_caught_at_the_next_write() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("test");
    let store = super::support::key_store_with(&credential, key()).await;
    let schema = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                KEYED_DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some("CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT)"),
        )
        .expect("the source declares major 1"),
    );
    let mut conn = ClientBuilder::new(
        schema,
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("open the replica");
    conn.batch_execute("CREATE TABLE connetto_local.scratch (body TEXT)")
        .expect("the application creates a device-private table");

    let tables = refused(conn.push().await);
    assert_eq!(tables.len(), 1, "one refusal: {tables:?}");
    let refusal = &tables[0];
    assert!(refusal.contains("scratch"), "names the table: {refusal}");
    assert!(
        refusal.contains("device-private"),
        "says which database it is in: {refusal}"
    );
}

/// The tier is checked when connetto creates it, because a tab reads a tier
/// table through a session diff and an unkeyed one delivers nothing.
#[test]
fn an_unkeyed_tier_table_is_refused_on_the_create_path() {
    let schema = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                KEYED_DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some("CREATE TABLE scratch (body TEXT)"),
        )
        .expect("the source declares major 1"),
    );
    let tables = refused(
        ClientBuilder::new(
            schema,
            super::support::NeverDial::<FakeTransport>::default(),
        )
        .open_driven(),
    );
    assert!(
        tables.iter().any(|refusal| refusal.contains("scratch")),
        "names the tier table: {tables:?}"
    );
}

/// And when it attaches one a previous run created, which is every run after
/// the first.
#[tokio::test]
async fn an_unkeyed_tier_table_is_refused_on_the_existing_path() {
    let dir = tempdir().expect("temp dir");
    let schema = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                KEYED_DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some("CREATE TABLE scratch (body TEXT)"),
        )
        .expect("the source declares major 1"),
    );
    let accepted = schema.clone().with_unrecorded_tables(["scratch"]);
    // The tier is created with the table accepted, which is the only way one
    // gets written at all, and then reopened without the acceptance.
    let first = super::support::held("test");
    let store = super::support::key_store_with(&first, key()).await;
    drop(
        ClientBuilder::new(
            accepted,
            super::support::NeverDial::<FakeTransport>::default(),
        )
        .signed_in(first)
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .open_driven()
        .await
        .expect("the accepted tier opens"),
    );

    let second = super::support::held("test");
    let store = super::support::key_store_with(&second, key()).await;
    let tables = refused(
        ClientBuilder::new(
            schema,
            super::support::NeverDial::<FakeTransport>::default(),
        )
        .signed_in(second)
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .open_driven()
        .await,
    );
    assert!(
        tables.iter().any(|refusal| refusal.contains("scratch")),
        "names the tier table: {tables:?}"
    );
}

/// The acceptance means "this table is not recorded", so accepting one that
/// declares a key is a contradiction rather than a harmless extra name: the
/// table would sync while the application believed it did not.
#[test]
fn an_accepted_table_that_declares_a_key_is_refused() {
    let tables = refused(
        ClientBuilder::new(
            super::support::bundle(KEYED_DDL).with_unrecorded_tables(["items"]),
            super::support::NeverDial::<FakeTransport>::default(),
        )
        .open_driven(),
    );
    assert_eq!(tables.len(), 1, "one refusal: {tables:?}");
    let refusal = &tables[0];
    assert!(refusal.contains("items"), "names the table: {refusal}");
    assert!(
        refusal.contains("declares a primary key"),
        "names the contradiction: {refusal}"
    );
}

/// A name that matches nothing is harmless, because the real table it was
/// meant to name is still refused, which is loud.
#[test]
fn an_acceptance_that_matches_nothing_is_harmless() {
    ClientBuilder::new(
        super::support::bundle(KEYED_DDL).with_unrecorded_tables(["prefrences"]),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("a typo changes nothing about a keyed schema");
}

/// The export skips an accepted table rather than refusing it, since its rows
/// cannot travel and the application said so. The export's own refusal for an
/// unaccepted table is `local_export.rs`.
#[test]
fn the_export_skips_an_accepted_table() {
    let mut conn = ClientBuilder::new(
        super::support::bundle(MIXED_DDL).with_unrecorded_tables(["prefs"]),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the replica");
    conn.batch_execute("INSERT INTO prefs (name, value) VALUES ('theme', 'dark')")
        .expect("write an accepted row");
    conn.export_local_data(connetto_client::ExportScope::Everything, Vec::new())
        .expect("the accepted table is skipped rather than refused");
}
