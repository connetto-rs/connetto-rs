//! Local data export contract tests.

use connetto_client::{
    ClientBuilder, DataDir, ExportScope, MemoryRefreshStore, ReplicaKey, SyncSchema, cipher,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::test_support::FakeTransport;
use diesel::prelude::*;
use sqlite_diff_rs::{ParsedDiffSet, PatchsetOp, Value};
use std::io::{Cursor, Read};
use zip::ZipArchive;

const SQLITE_MAGIC: &[u8] = b"SQLite format 3\0";
const SYNCED_DDL: &str = "
CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL, payload BLOB NOT NULL) STRICT;
CREATE INDEX items_label_idx ON items(label);
";
const TIER_DDL: &str = "CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT;";
/// The major line the schema source declares.
const SOURCE: &str = "-- connetto:major 1";

diesel::table! {
    /// Synced test table for items.
    items (id) {
        /// Item identifier, the primary key.
        id -> Integer,
        /// Label text, may contain NUL bytes.
        label -> Text,
        /// Binary payload.
        payload -> Binary,
    }
}

diesel::table! {
    /// Device-private test table for drafts.
    drafts (id) {
        /// Draft identifier, the primary key.
        id -> Integer,
        /// Draft body text, may contain NUL bytes.
        body -> Text,
    }
}

diesel::table! {
    /// Physical backing table for the policy-split orders table.
    orders_rls (id) {
        /// Order identifier, the primary key.
        id -> Integer,
        /// Owner identity column, used by the row-level-security view.
        owner_id -> Text,
        /// Binary order payload.
        payload -> Binary,
    }
}

#[test]
fn translated_helper_rows_stay_out_of_export() {
    use diesel::connection::SimpleConnection as _;
    let bundle = super::support::helper_bundle();
    let helper = bundle
        .copy(connetto_core::auth::CallerKind::Anon)
        .helper_tables()
        .iter()
        .find(|(schema, name)| schema == "main" && name == "effects_pg2sqlite_reentries")
        .expect("persistent helper")
        .1
        .clone();
    let mut connection = ClientBuilder::new(
        SyncSchema::new(bundle),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .signed_in(super::support::held("helpers"))
    .open_driven()
    .expect("open translated replica");
    connection
        .batch_execute("INSERT INTO effects VALUES (1, 'plain')")
        .expect("write effect");
    // The translator supplies this helper's identifier.
    connection
        .conn()
        .batch_execute(&format!(
            "INSERT INTO \"{}\" (row_id, event) VALUES (77, 'INSERT')",
            helper.replace('"', "\"\"")
        ))
        .expect("retain helper row");
    let bytes = connection
        .export_local_data(ExportScope::Everything, Vec::new())
        .expect("export application rows");
    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("open archive");
    let compressed = zip_entry(&mut archive, "synced.patchset");
    let bytes = zstd::decode_all(compressed.as_slice()).expect("decompress rows");
    let rows = ParsedDiffSet::parse(&bytes).expect("parse rows");
    assert_eq!(
        rows.table_schemas()
            .into_iter()
            .map(sqlite_diff_rs::TableSchema::name)
            .collect::<Vec<_>>(),
        ["effects_rls"]
    );
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "the test walks its scenario in order and a split would hide the sequence"
)]
async fn archive_carries_manifest_and_compressed_patchset_entries() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let credential = super::support::held("test");
    let name = credential.replica_name().to_owned();
    let replica_path = dir.path().join(&name);
    let tier_path = dir.path().join(format!("{name}-tier"));
    let store = super::support::key_store(&credential).await;
    let schema = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                SYNCED_DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some(TIER_DDL),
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
    .expect("open replica");

    diesel::insert_into(items::table)
        .values(&[
            (
                items::id.eq(1),
                items::label.eq("alpha"),
                items::payload.eq(vec![0u8, 1, 255]),
            ),
            (
                items::id.eq(2),
                items::label.eq("nul\0text"),
                items::payload.eq(vec![2u8, 3]),
            ),
        ])
        .execute(conn.conn())
        .expect("seed items");
    diesel::insert_into(drafts::table)
        .values(&[
            (drafts::id.eq(7), drafts::body.eq("draft")),
            (drafts::id.eq(8), drafts::body.eq("draft\0body")),
        ])
        .execute(conn.conn())
        .expect("seed drafts");

    let bytes = conn
        .export_local_data(ExportScope::Everything, Vec::new())
        .expect("export local data");

    // Encrypted replica files are not readable as plain SQLite.
    assert!(
        !std::fs::read(&replica_path)
            .expect("read replica file")
            .starts_with(SQLITE_MAGIC)
    );
    assert!(
        !std::fs::read(&tier_path)
            .expect("read tier file")
            .starts_with(SQLITE_MAGIC)
    );

    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("open zip");

    // Manifest carries format, version, scope, schema fingerprint, major and
    // account.
    let manifest: serde_json::Value =
        serde_json::from_slice(&zip_entry(&mut archive, "manifest.json")).expect("manifest json");
    assert_eq!(manifest["format"], "connetto-local-data");
    assert_eq!(manifest["version"], 9);
    assert_eq!(manifest["scope"], "everything");
    assert_eq!(manifest["major"], 1, "the major the source declares");
    assert!(
        manifest["schema_fingerprint"].is_string(),
        "schema_fingerprint must be a string"
    );
    assert!(
        manifest.get("account").is_some(),
        "account must be present in the manifest"
    );

    // Entries are not SQLite databases: the magic must be absent.
    let synced_raw = zip_entry(&mut archive, "synced.patchset");
    let device_raw = zip_entry(&mut archive, "device-private.patchset");
    assert!(
        !synced_raw.starts_with(SQLITE_MAGIC),
        "synced.patchset must not be a SQLite database"
    );
    assert!(
        !device_raw.starts_with(SQLITE_MAGIC),
        "device-private.patchset must not be a SQLite database"
    );

    // Entries are zstd-compressed and parse as patchsets.
    let synced_bytes = zstd::decode_all(synced_raw.as_slice()).expect("decompress synced");
    let device_bytes = zstd::decode_all(device_raw.as_slice()).expect("decompress device-private");
    let synced = ParsedDiffSet::parse(&synced_bytes).expect("parse synced patchset");
    let device = ParsedDiffSet::parse(&device_bytes).expect("parse device-private patchset");
    assert!(synced.is_patchset(), "synced must be a patchset");
    assert!(device.is_patchset(), "device-private must be a patchset");

    // No connetto-internal or sqlite-internal tables appear in the patchsets.
    for schema in synced.table_schemas() {
        let name = schema.name();
        assert!(
            !name.starts_with("_connetto"),
            "internal table {name} must not appear in synced patchset"
        );
        assert!(
            !name.to_ascii_lowercase().starts_with("sqlite"),
            "sqlite table {name} must not appear in synced patchset"
        );
    }
    for schema in device.table_schemas() {
        let name = schema.name();
        assert!(
            !name.starts_with("_connetto"),
            "internal table {name} must not appear in device-private patchset"
        );
        assert!(
            !name.to_ascii_lowercase().starts_with("sqlite"),
            "sqlite table {name} must not appear in device-private patchset"
        );
    }

    // Binary values and text holding NUL survive in the patchset records.
    let item_rows: Vec<_> = patchset_inserts(&synced)
        .into_iter()
        .filter(|(t, _)| t == "items")
        .map(|(_, v)| v)
        .collect();
    assert!(
        item_rows
            .iter()
            .any(|row| row.contains(&Value::Blob(vec![0u8, 1, 255]))),
        "binary blob must survive in the synced patchset"
    );
    assert!(
        item_rows
            .iter()
            .any(|row| row.contains(&Value::Text("nul\0text".to_owned()))),
        "text with NUL must survive in the synced patchset"
    );

    let draft_rows: Vec<_> = patchset_inserts(&device)
        .into_iter()
        .filter(|(t, _)| t == "drafts")
        .map(|(_, v)| v)
        .collect();
    assert!(
        draft_rows
            .iter()
            .any(|row| row.contains(&Value::Text("draft\0body".to_owned()))),
        "text with NUL must survive in the device-private patchset"
    );
}

#[test]
fn everything_scope_carries_both_tiers_unsynced_omits_synced_replica() {
    let schema = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                SYNCED_DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some(TIER_DDL),
        )
        .expect("the source declares major 1"),
    );
    let mut conn = ClientBuilder::new(
        schema,
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open replica");

    diesel::insert_into(items::table)
        .values((
            items::id.eq(1),
            items::label.eq("row"),
            items::payload.eq(vec![1u8]),
        ))
        .execute(conn.conn())
        .expect("seed synced row");
    diesel::insert_into(drafts::table)
        .values((drafts::id.eq(1), drafts::body.eq("draft")))
        .execute(conn.conn())
        .expect("seed private row");

    // ExportScope::Everything carries both tiers.
    let bytes_all = conn
        .export_local_data(ExportScope::Everything, Vec::new())
        .expect("export everything");
    let mut arch_all = ZipArchive::new(Cursor::new(bytes_all)).expect("open zip");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&zip_entry(&mut arch_all, "manifest.json"))
            .expect("manifest")["scope"],
        "everything"
    );
    assert!(
        arch_all.by_name("synced.patchset").is_ok(),
        "synced.patchset must be present under everything"
    );
    assert!(
        arch_all.by_name("device-private.patchset").is_ok(),
        "device-private.patchset must be present under everything"
    );

    // ExportScope::Unsynced omits the synced replica but keeps the private tier.
    let bytes_unsynced = conn
        .export_local_data(ExportScope::Unsynced, Vec::new())
        .expect("export unsynced");
    let mut arch_unsynced = ZipArchive::new(Cursor::new(bytes_unsynced)).expect("open zip");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&zip_entry(
            &mut arch_unsynced,
            "manifest.json"
        ))
        .expect("manifest")["scope"],
        "unsynced"
    );
    assert!(
        arch_unsynced.by_name("synced.patchset").is_err(),
        "synced.patchset must be absent under unsynced"
    );
    assert!(
        arch_unsynced.by_name("device-private.patchset").is_ok(),
        "device-private.patchset must be present under unsynced"
    );
}

/// The export's own refusal, which R62 left in place as the backstop.
///
/// A schema carrying an unkeyed table never opens, and the connection refuses
/// table DDL outside `change_schema`, which refuses one too. What remains is
/// another connection to the same replica file creating one.
#[tokio::test]
async fn table_without_primary_key_is_refused_by_name() {
    let dir = tempfile::tempdir().expect("temp dir");
    let credential = super::support::held("test");
    let key = ReplicaKey::from_bytes([0x45; ReplicaKey::LEN]);
    let path = dir.path().join(credential.replica_name());
    let store = super::support::key_store_with(&credential, key.clone()).await;
    let mut conn = ClientBuilder::new(
        super::support::bundle("CREATE TABLE keyed (id INTEGER PRIMARY KEY);"),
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
    .expect("open replica");
    {
        let mut other = SqliteConnection::establish(path.to_str().expect("utf-8 path"))
            .expect("a second connection to the replica");
        cipher::unlock(&mut other, &key).expect("key it");
        diesel::connection::SimpleConnection::batch_execute(
            &mut other,
            "CREATE TABLE nokey (name TEXT NOT NULL)",
        )
        .expect("create it from outside");
    }
    let err = conn
        .export_local_data(ExportScope::Everything, Vec::new())
        .expect_err("must refuse a table without a primary key");
    let msg = format!("{err}");
    assert!(
        msg.contains("nokey"),
        "error must name the refused table: {msg}"
    );
}

#[test]
fn policy_split_table_rows_travel_in_the_synced_patchset() {
    let ddl = "
CREATE TABLE orders_rls (id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL, payload BLOB NOT NULL) STRICT;
CREATE VIEW orders AS SELECT id, owner_id, payload FROM orders_rls WHERE owner_id = current_app_user();
CREATE INDEX orders_rls_owner_idx ON orders_rls(owner_id);
";
    let credential = super::support::held("alice");
    let schema = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(ddl, vec![("orders", "orders_rls")], vec!["orders"]),
            None::<&str>,
        )
        .expect("the source declares major 1"),
    );
    let mut conn = ClientBuilder::new(
        schema,
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .signed_in(credential)
    .open_driven()
    .expect("open split replica");

    diesel::insert_into(orders_rls::table)
        .values((
            orders_rls::id.eq(1),
            orders_rls::owner_id.eq("alice"),
            orders_rls::payload.eq(vec![0xaau8, 0xbb]),
        ))
        .execute(conn.conn())
        .expect("seed order row");

    let bytes = conn
        .export_local_data(ExportScope::Everything, Vec::new())
        .expect("export local data");
    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("open zip");
    let raw = zip_entry(&mut archive, "synced.patchset");
    let decompressed = zstd::decode_all(raw.as_slice()).expect("decompress synced");
    let patchset = ParsedDiffSet::parse(&decompressed).expect("parse patchset");

    // Rows travel under the physical backing name, not the view name.
    let names = patchset_table_names(&patchset);
    assert!(
        names.contains(&"orders_rls".to_owned()),
        "physical backing table orders_rls must appear in the synced patchset"
    );
    assert!(
        !names.contains(&"orders".to_owned()),
        "view orders must not appear as a table in the synced patchset"
    );

    let rows: Vec<_> = patchset_inserts(&patchset)
        .into_iter()
        .filter(|(t, _)| t == "orders_rls")
        .map(|(_, v)| v)
        .collect();
    assert!(
        !rows.is_empty(),
        "orders_rls must have rows in the patchset"
    );
    assert!(
        rows.iter()
            .any(|row| row.contains(&Value::Text("alice".to_owned()))),
        "owner_id must survive in the patchset row"
    );
    assert!(
        rows.iter()
            .any(|row| row.contains(&Value::Blob(vec![0xaau8, 0xbb]))),
        "payload must survive in the patchset row"
    );
}

/// A file sink carries the same archive a buffer sink does, entry for entry,
/// and the reader accepts the data descriptors a stream writer emits.
///
/// The writer never seeks, so nothing proves the two agree except reading one
/// of them back beside the other.
#[test]
fn a_file_sink_and_a_buffer_sink_write_the_same_archive() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let schema = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                SYNCED_DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some(TIER_DDL),
        )
        .expect("the source declares major 1"),
    );
    let mut conn = ClientBuilder::new(
        schema,
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open replica");
    diesel::insert_into(items::table)
        .values((
            items::id.eq(1),
            items::label.eq("row"),
            items::payload.eq(vec![9u8, 8, 7]),
        ))
        .execute(conn.conn())
        .expect("seed synced row");
    diesel::insert_into(drafts::table)
        .values((drafts::id.eq(4), drafts::body.eq("draft")))
        .execute(conn.conn())
        .expect("seed private row");

    let attachment = connetto_client::ArchiveAttachment::new("content/chunks/one", 5)
        .expect("attachment declaration");
    let path = dir.path().join("device.zip");
    let mut to_file = conn
        .export_local_data_with_attachments(
            ExportScope::Everything,
            std::slice::from_ref(&attachment),
            std::fs::File::create(&path).expect("create the archive file"),
        )
        .expect("start the file export");
    to_file
        .write_attachment("content/chunks/one", b"bytes")
        .expect("attachment body");
    to_file.finish().expect("finish the file export");

    let mut to_buffer = conn
        .export_local_data_with_attachments(
            ExportScope::Everything,
            std::slice::from_ref(&attachment),
            Vec::new(),
        )
        .expect("start the buffer export");
    to_buffer
        .write_attachment("content/chunks/one", b"bytes")
        .expect("attachment body");
    let buffered = to_buffer.finish().expect("finish the buffer export");

    let on_disk = std::fs::read(&path).expect("read the archive file");
    assert_eq!(
        entry_shapes(&on_disk),
        entry_shapes(&buffered),
        "a file sink and a buffer sink must produce the same entries"
    );

    // The reader takes the file itself, which is the path the decision names.
    let mut plan = conn
        .import_local_data(std::fs::File::open(&path).expect("open the archive file"))
        .expect("plan from the file");
    assert_eq!(plan.attachments().len(), 1);
    let mut body = Vec::new();
    plan.read_attachment("content/chunks/one", &mut body)
        .expect("attachment reads out of the file");
    assert_eq!(body, b"bytes");
}

/// Every entry of one archive as its name, its length and its checksum, which
/// is content identity without holding two archives side by side.
fn entry_shapes(bytes: &[u8]) -> Vec<(String, u64, u32)> {
    let mut archive = ZipArchive::new(Cursor::new(bytes)).expect("open zip");
    (0..archive.len())
        .map(|at| {
            let entry = archive.by_index(at).expect("zip entry");
            let name = entry.name().expect("entry name").into_owned();
            (name, entry.size(), entry.crc32())
        })
        .collect()
}

fn zip_entry(archive: &mut ZipArchive<Cursor<Vec<u8>>>, name: &str) -> Vec<u8> {
    let mut entry = archive.by_name(name).expect("zip entry");
    let mut bytes = Vec::new();
    entry.read_to_end(&mut bytes).expect("read zip entry");
    bytes
}

fn patchset_table_names(patchset: &ParsedDiffSet) -> Vec<String> {
    patchset
        .table_schemas()
        .into_iter()
        .map(|s| s.name().clone())
        .collect()
}

/// One insert a record carries: the table it names and its row values.
type Insert = (String, Vec<Value<String, Vec<u8>>>);

fn patchset_inserts(patchset: &ParsedDiffSet) -> Vec<Insert> {
    let mut ops = Vec::new();
    if let ParsedDiffSet::Patchset(ds) = patchset {
        for op in ds.iter() {
            if let PatchsetOp::Insert { table, values, .. } = op {
                ops.push((table.name().clone(), values.to_vec()));
            }
        }
    }
    ops
}
