//! Local data import contract tests (R56).
//!
//! The phase's promise in one line: a person whose device died restores the
//! archive onto its replacement and finds both the data that never syncs and
//! the work they did offline. What the server already has is not restored, so
//! an offline write's rows arrive as the write itself, back in the queue the
//! next connection drains.
//!
//! Every refusal is proven by name, because a refusal a person cannot act on
//! is worse than none: a different schema, a different account, a queue longer
//! than the replica holds, and a table this build does not have.

use connetto_client::{
    ArchiveAttachment, ClientBuilder, ClientError, ConnettoConnection, DataDir, ExportScope,
    ImportChoices, Keep, MemoryRefreshStore, SyncSchema,
};
use connetto_core::Major;
use connetto_core::schema::SchemaBundle;
use connetto_core::test_support::FakeTransport;
use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use sqlite_diff_rs::{ChangesetOp, ParsedDiffSet};

const SYNCED_DDL: &str =
    "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL, payload BLOB) STRICT;";
/// A second column, so an archive from this schema is refused by a build
/// running `SYNCED_DDL`.
const WIDER_SYNCED_DDL: &str = "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL, payload BLOB, note TEXT) STRICT;";
const TIER_DDL: &str = "CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT;";
/// A tier whose rows have children that a delete would cascade to, which is
/// the one thing restoring a row must not do. The tier accepts `CREATE TABLE`
/// only, so a trigger cannot live here, and the cascade is the reachable half.
const KEPT_TIER_DDL: &str = "\
CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT; \
CREATE TABLE notes (id INTEGER PRIMARY KEY, draft INTEGER NOT NULL REFERENCES drafts(id) ON DELETE CASCADE, body TEXT NOT NULL) STRICT;";
/// A tier carrying a table the plain build does not have.
const WIDER_TIER_DDL: &str = "CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT NOT NULL) STRICT; \
                              CREATE TABLE scratch (id INTEGER PRIMARY KEY, note TEXT) STRICT;";
/// The major line the schema source declares.
const SOURCE: &str = "-- connetto:major 1";

#[derive(diesel::QueryableByName, Debug, PartialEq, Eq)]
struct DraftRow {
    #[diesel(sql_type = diesel::sql_types::Integer)]
    id: i32,
    #[diesel(sql_type = diesel::sql_types::Text)]
    body: String,
}

#[derive(diesel::QueryableByName, Debug, PartialEq, Eq)]
struct ItemRow {
    #[diesel(sql_type = diesel::sql_types::Integer)]
    id: i32,
    #[diesel(sql_type = diesel::sql_types::Text)]
    label: String,
}

#[derive(diesel::QueryableByName)]
struct PendingRow {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    seq: i64,
    #[diesel(sql_type = diesel::sql_types::Binary)]
    changeset: Vec<u8>,
}

/// One device: an encrypted replica with a device-private tier beside it, and
/// no transport, so a push persists its record and then fails to send, which is
/// exactly what an offline write is.
struct Device {
    conn: ConnettoConnection<FakeTransport>,
    _dir: tempfile::TempDir,
}

async fn device(synced_ddl: &str, tier_ddl: &str, account: &str) -> Device {
    device_at(SOURCE, synced_ddl, tier_ddl, account).await
}

/// One device whose schema source declares the major in `source`.
async fn device_at(source: &str, synced_ddl: &str, tier_ddl: &str, account: &str) -> Device {
    let dir = tempfile::tempdir().expect("temporary directory");
    let credential = super::support::held(account);
    let store = super::support::key_store(&credential).await;
    let bundle = SchemaBundle::new(
        source,
        "",
        connetto_core::ReplicaCopy::new(
            synced_ddl,
            Vec::<(String, String)>::new(),
            Vec::<String>::new(),
        ),
        Some(tier_ddl),
    )
    .expect("the source declares a major");
    let conn = ClientBuilder::new(
        SyncSchema::new(bundle),
        super::support::Once::new(FakeTransport::accepting()),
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
    Device { conn, _dir: dir }
}

/// Make one write and queue it without a server to send it to. That pair, the
/// row applied locally and the changeset in the queue, is an offline write.
async fn write_offline(device: &mut Device, sql: &str) {
    device.conn.conn().batch_execute(sql).expect("local write");
    device.conn.push().await.expect("queue the write");
}

fn drafts(conn: &mut ConnettoConnection<FakeTransport>) -> Vec<DraftRow> {
    diesel::sql_query("SELECT id, body FROM drafts ORDER BY id")
        .load(conn.conn())
        .expect("read drafts")
}

fn items(conn: &mut ConnettoConnection<FakeTransport>) -> Vec<ItemRow> {
    diesel::sql_query("SELECT id, label FROM items ORDER BY id")
        .load(conn.conn())
        .expect("read items")
}

fn queued(conn: &mut ConnettoConnection<FakeTransport>) -> Vec<PendingRow> {
    diesel::sql_query("SELECT seq, changeset FROM _connetto_pending ORDER BY seq")
        .load(conn.conn())
        .expect("read the queue")
}

/// The phase's whole contract: a replica exported, destroyed, and restored onto
/// a fresh one of the same account and build ends in the state it would have
/// been in.
#[tokio::test]
async fn a_restored_replica_holds_the_device_only_rows_and_the_unsent_writes() {
    let mut source = device(SYNCED_DDL, TIER_DDL, "alice").await;
    // The device-only tier is outside the outbox, so seeding it
    // queues nothing: those rows travel as rows.
    source
        .conn
        .conn()
        .batch_execute("INSERT INTO drafts (id, body) VALUES (1, 'first'), (2, 'second')")
        .expect("seed the tier");
    // Four writes the server never saw, one of each shape that matters plus
    // the one that survives them.
    write_offline(
        &mut source,
        "INSERT INTO items (id, label) VALUES (10, 'made offline')",
    )
    .await;
    write_offline(
        &mut source,
        "INSERT INTO items (id, label) VALUES (11, 'also offline')",
    )
    .await;
    write_offline(
        &mut source,
        "UPDATE items SET label = 'edited offline' WHERE id = 10",
    )
    .await;
    write_offline(&mut source, "DELETE FROM items WHERE id = 10").await;
    let archive = source
        .conn
        .export_local_data(ExportScope::Everything, Vec::new())
        .expect("export");

    // The replacement device: same build, same account, nothing on it.
    let mut fresh = device(SYNCED_DDL, TIER_DDL, "alice").await;
    let plan = fresh
        .conn
        .import_local_data(std::io::Cursor::new(&archive))
        .expect("plan");
    assert_eq!(plan.device_only_rows(), 2);
    assert_eq!(
        plan.queued_writes(),
        4,
        "four writes never reached a server"
    );
    assert!(plan.collisions().is_empty(), "nothing to overwrite yet");
    let outcome = fresh
        .conn
        .apply_import(&plan, &ImportChoices::keeping_the_file())
        .expect("apply");
    assert_eq!(outcome.rows_restored, 2);
    assert_eq!(outcome.writes_restored, 4);

    assert_eq!(
        drafts(&mut fresh.conn),
        vec![
            DraftRow {
                id: 1,
                body: "first".to_owned()
            },
            DraftRow {
                id: 2,
                body: "second".to_owned()
            },
        ],
        "the data that never syncs came back",
    );
    assert_eq!(
        items(&mut fresh.conn),
        vec![ItemRow {
            id: 11,
            label: "also offline".to_owned()
        }],
        "the offline writes replay locally in order, so the deleted row is gone and the other stands",
    );

    // The queue is back, in order, numbered above this replica's own, and the
    // offline delete is in it: that is the case a row-values format could not
    // express at all.
    let queue = queued(&mut fresh.conn);
    assert_eq!(queue.len(), 4);
    assert!(
        queue.windows(2).all(|pair| pair[0].seq < pair[1].seq),
        "the restored writes keep their order",
    );
    let deletes = queue
        .iter()
        .filter(|record| {
            let Ok(ParsedDiffSet::Changeset(set)) = ParsedDiffSet::parse(&record.changeset) else {
                return false;
            };
            set.iter()
                .any(|op| matches!(op, ChangesetOp::Delete { .. }))
        })
        .count();
    assert_eq!(deletes, 1, "the offline delete travelled as a delete");
}

/// A file on disk restores the replica the same way a buffer does, which is
/// the native shape the decision names for both ends.
#[tokio::test]
async fn an_archive_on_disk_restores_the_same_replica_a_buffer_does() {
    let dir = tempfile::tempdir().expect("temporary directory");
    let path = dir.path().join("device.zip");
    let mut source = device(SYNCED_DDL, TIER_DDL, "alice").await;
    source
        .conn
        .conn()
        .batch_execute("INSERT INTO drafts (id, body) VALUES (1, 'first'), (2, 'second')")
        .expect("seed the tier");
    write_offline(
        &mut source,
        "INSERT INTO items (id, label) VALUES (10, 'made offline')",
    )
    .await;
    source
        .conn
        .export_local_data(
            ExportScope::Everything,
            std::fs::File::create(&path).expect("create the archive file"),
        )
        .expect("export to the file");

    let mut fresh = device(SYNCED_DDL, TIER_DDL, "alice").await;
    let plan = fresh
        .conn
        .import_local_data(std::fs::File::open(&path).expect("open the archive file"))
        .expect("plan from the file");
    assert_eq!(plan.device_only_rows(), 2);
    assert_eq!(plan.queued_writes(), 1);
    let outcome = fresh
        .conn
        .apply_import(&plan, &ImportChoices::keeping_the_file())
        .expect("apply");
    assert_eq!(outcome.rows_restored, 2);
    assert_eq!(outcome.writes_restored, 1);
    assert_eq!(
        drafts(&mut fresh.conn),
        vec![
            DraftRow {
                id: 1,
                body: "first".to_owned()
            },
            DraftRow {
                id: 2,
                body: "second".to_owned()
            },
        ],
        "the data that never syncs came back out of the file",
    );
    assert_eq!(
        items(&mut fresh.conn),
        vec![ItemRow {
            id: 10,
            label: "made offline".to_owned()
        }],
        "the offline write replayed locally",
    );
}

/// The file wins, but never silently: the clash is in the plan before anything
/// is written, and the answer given is the one honoured.
#[tokio::test]
async fn a_clashing_row_is_reported_with_both_versions_and_the_answer_is_honoured() {
    let mut source = device(SYNCED_DDL, TIER_DDL, "alice").await;
    source
        .conn
        .conn()
        .batch_execute("INSERT INTO drafts (id, body) VALUES (7, 'the file version')")
        .expect("seed");
    let archive = source
        .conn
        .export_local_data(ExportScope::Unsynced, Vec::new())
        .expect("export");

    let mut mine = device(SYNCED_DDL, TIER_DDL, "alice").await;
    mine.conn
        .conn()
        .batch_execute("INSERT INTO drafts (id, body) VALUES (7, 'my version')")
        .expect("seed");

    let plan = mine
        .conn
        .import_local_data(std::io::Cursor::new(&archive))
        .expect("plan");
    let [clash] = plan.collisions() else {
        panic!(
            "expected exactly one clash, got {}",
            plan.collisions().len()
        );
    };
    assert_eq!(clash.table, "drafts");
    let differences = clash.differences();
    let [difference] = differences.as_slice() else {
        panic!("expected one differing column");
    };
    assert_eq!(difference.column, "body");
    assert_eq!(
        difference.mine,
        sqlite_diff_rs::Value::Text("my version".to_owned())
    );
    assert_eq!(
        difference.theirs,
        sqlite_diff_rs::Value::Text("the file version".to_owned())
    );

    // Keeping mine leaves the row alone.
    let outcome = mine
        .conn
        .apply_import(&plan, &ImportChoices::keeping_mine())
        .expect("apply");
    assert_eq!(outcome.rows_kept, 1);
    assert_eq!(outcome.rows_restored, 0);
    assert_eq!(drafts(&mut mine.conn)[0].body, "my version");

    // Answering the same clash the other way takes the file's.
    let plan = mine
        .conn
        .import_local_data(std::io::Cursor::new(&archive))
        .expect("plan again");
    let outcome = mine
        .conn
        .apply_import(&plan, &ImportChoices::keeping_mine().keep(0, Keep::TheFile))
        .expect("apply");
    assert_eq!(outcome.rows_restored, 1);
    assert_eq!(drafts(&mut mine.conn)[0].body, "the file version");
}

/// An archive made under another schema is refused, and the message says so.
#[tokio::test]
async fn a_mismatched_schema_is_refused_by_name() {
    let mut source = device(WIDER_SYNCED_DDL, TIER_DDL, "alice").await;
    let archive = source
        .conn
        .export_local_data(ExportScope::Everything, Vec::new())
        .expect("export");
    let mut target = device(SYNCED_DDL, TIER_DDL, "alice").await;
    match target
        .conn
        .import_local_data(std::io::Cursor::new(&archive))
    {
        Err(ClientError::Import(message)) => assert!(
            message.contains("different schema"),
            "the refusal names the schema: {message}"
        ),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// An archive made at another application schema major is refused by naming
/// both majors, ahead of the schema check, because the two builds' schemas
/// would differ too and only the majors tell the person which side to update.
#[tokio::test]
async fn an_archive_from_another_major_is_refused_by_name() {
    let mut source = device_at("-- connetto:major 1", SYNCED_DDL, TIER_DDL, "alice").await;
    let archive = source
        .conn
        .export_local_data(ExportScope::Everything, Vec::new())
        .expect("export");
    let mut target = device_at("-- connetto:major 2", WIDER_SYNCED_DDL, TIER_DDL, "alice").await;
    match target
        .conn
        .import_local_data(std::io::Cursor::new(&archive))
    {
        Err(ClientError::ArchiveMajor { archive, build }) => {
            assert_eq!(archive.map(Major::get), Some(1));
            assert_eq!(build.map(Major::get), Some(2));
        }
        other => panic!("expected the major refusal, got {other:?}"),
    }
}

/// An archive belonging to another account is refused: an offline write carries
/// its writer's own owner value, so it could never be saved here anyway.
#[tokio::test]
async fn another_accounts_archive_is_refused_by_name() {
    let mut source = device(SYNCED_DDL, TIER_DDL, "alice").await;
    let archive = source
        .conn
        .export_local_data(ExportScope::Everything, Vec::new())
        .expect("export");
    let mut target = device(SYNCED_DDL, TIER_DDL, "bob").await;
    match target
        .conn
        .import_local_data(std::io::Cursor::new(&archive))
    {
        Err(ClientError::Import(message)) => assert!(
            message.contains("another account"),
            "the refusal names the account: {message}"
        ),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// A tier carrying a table this build does not have is refused, and the schema
/// check is what catches it: a differing table set is a differing schema. The
/// table check behind it is proven in the crate's own tests, since no honest
/// export of this build can reach it.
#[tokio::test]
async fn a_tier_with_an_extra_table_is_refused() {
    let mut source = device(SYNCED_DDL, WIDER_TIER_DDL, "alice").await;
    source
        .conn
        .conn()
        .batch_execute("INSERT INTO scratch (id, note) VALUES (1, 'only here')")
        .expect("seed");
    let archive = source
        .conn
        .export_local_data(ExportScope::Unsynced, Vec::new())
        .expect("export");
    let mut target = device(SYNCED_DDL, TIER_DDL, "alice").await;
    match target
        .conn
        .import_local_data(std::io::Cursor::new(&archive))
    {
        Err(ClientError::Import(message)) => assert!(
            message.contains("different schema"),
            "the refusal names the schema: {message}"
        ),
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// The queue travels whole, and the cap is what bounds it at both ends: a
/// source device evicts its oldest record past the cap, so an honest archive
/// can never carry more than a replica holds. The refusal for one that does is
/// proven in the crate's own tests.
#[tokio::test]
async fn a_full_queue_travels_whole() {
    let mut source = device(SYNCED_DDL, TIER_DDL, "alice").await;
    for id in 0..8 {
        write_offline(
            &mut source,
            &format!("INSERT INTO items (id, label) VALUES ({id}, 'offline')"),
        )
        .await;
    }
    let archive = source
        .conn
        .export_local_data(ExportScope::Unsynced, Vec::new())
        .expect("export");
    let mut target = device(SYNCED_DDL, TIER_DDL, "alice").await;
    let plan = target
        .conn
        .import_local_data(std::io::Cursor::new(&archive))
        .expect("plan");
    assert_eq!(plan.queued_writes(), 8);
    let outcome = target
        .conn
        .apply_import(&plan, &ImportChoices::keeping_the_file())
        .expect("apply");
    assert_eq!(outcome.writes_restored, 8);
    assert_eq!(queued(&mut target.conn).len(), 8);
}

/// Restoring a clashing row updates it rather than replacing it.
///
/// `INSERT OR REPLACE` would delete the row first, which with foreign keys
/// enforced takes its children with it. A restore that destroys rows nobody
/// asked about is the shape this phase exists to avoid, so the write is an
/// upsert.
#[tokio::test]
async fn restoring_a_clashing_row_updates_it_rather_than_replacing_it() {
    let mut source = device(SYNCED_DDL, KEPT_TIER_DDL, "alice").await;
    source
        .conn
        .conn()
        .batch_execute("INSERT INTO drafts (id, body) VALUES (7, 'the file version')")
        .expect("seed the source");
    let archive = source
        .conn
        .export_local_data(ExportScope::Unsynced, Vec::new())
        .expect("export");

    let mut target = device(SYNCED_DDL, KEPT_TIER_DDL, "alice").await;
    target
        .conn
        .conn()
        .batch_execute(
            "INSERT INTO drafts (id, body) VALUES (7, 'my version');
             INSERT INTO notes (id, draft, body) VALUES (1, 7, 'a child of the draft');",
        )
        .expect("seed the target");

    let plan = target
        .conn
        .import_local_data(std::io::Cursor::new(&archive))
        .expect("plan");
    assert_eq!(plan.collisions().len(), 1);
    target
        .conn
        .apply_import(&plan, &ImportChoices::keeping_the_file())
        .expect("apply");

    assert_eq!(
        drafts(&mut target.conn)[0].body,
        "the file version",
        "the file's version won"
    );
    let children: Vec<Count> = diesel::sql_query("SELECT count(*) AS rows FROM notes")
        .load(target.conn.conn())
        .expect("count children");
    assert_eq!(children[0].rows, 1, "the child row survived the restore");
}

#[tokio::test]
async fn attachments_round_trip_and_bookkeeping_failure_rolls_back_the_import() {
    let mut source = device(SYNCED_DDL, TIER_DDL, "alice").await;
    write_offline(
        &mut source,
        "INSERT INTO items (id, label) VALUES (17, 'with attachment')",
    )
    .await;
    let body = b"plain chunk";
    let body_len = u64::try_from(body.len()).expect("the body length fits u64");
    let attachment =
        ArchiveAttachment::new("content/chunks/abc", body_len).expect("attachment declaration");
    let mut export = source
        .conn
        .export_local_data_with_attachments(ExportScope::Unsynced, &[attachment], Vec::new())
        .expect("export");
    export
        .write_attachment("content/chunks/abc", body)
        .expect("attachment body");
    let archive = export.finish().expect("finish");

    let mut target = device(SYNCED_DDL, TIER_DDL, "alice").await;
    let mut plan = target
        .conn
        .import_local_data(std::io::Cursor::new(&archive))
        .expect("plan");
    assert_eq!(plan.attachments().len(), 1);
    assert_eq!(plan.attachments()[0].path(), "content/chunks/abc");
    assert_eq!(plan.attachments()[0].byte_len(), body_len);
    let mut read_back = Vec::new();
    plan.read_attachment("content/chunks/abc", &mut read_back)
        .expect("attachment reads back");
    assert_eq!(read_back, body);

    let plain_error = target
        .conn
        .apply_import(&plan, &ImportChoices::keeping_the_file())
        .expect_err("plain importer must not discard attachments");
    assert!(
        plain_error
            .to_string()
            .contains("attachment-aware importer")
    );
    assert_eq!(items(&mut target.conn), Vec::<ItemRow>::new());

    let error = target
        .conn
        .apply_import_with_bookkeeping(&plan, &ImportChoices::keeping_the_file(), |_| {
            Err(ClientError::Import("bookkeeping refused".to_owned()))
        })
        .expect_err("bookkeeping failure refuses the whole import");
    assert!(error.to_string().contains("bookkeeping refused"));
    assert_eq!(items(&mut target.conn), Vec::<ItemRow>::new());
    assert!(queued(&mut target.conn).is_empty());
}

#[derive(diesel::QueryableByName)]
struct Count {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    rows: i64,
}

pub(super) fn rewrite_archive_entry(
    archive: &[u8],
    path: &str,
    mut rewrite: impl FnMut(Vec<u8>) -> Vec<u8>,
) -> Vec<u8> {
    use std::io::{Cursor, Read as _, Write as _};

    let mut source = zip::ZipArchive::new(Cursor::new(archive)).expect("archive");
    let mut target = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let mut replaced = false;
    for index in 0..source.len() {
        let mut entry = source.by_index(index).expect("entry");
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes).expect("read entry");
        let name = entry.name().expect("entry name").into_owned();
        if name == path {
            bytes = rewrite(bytes);
            replaced = true;
        }
        target
            .start_file(name, zip::write::SimpleFileOptions::default())
            .expect("start entry");
        target.write_all(&bytes).expect("write entry");
    }
    assert!(replaced);
    target.finish().expect("finish archive").into_inner()
}

#[tokio::test]
async fn malformed_archived_derived_bytes_roll_back_primary_and_device_only_rows() {
    let schema = format!(
        "{SYNCED_DDL}
         CREATE TABLE effects (id INTEGER PRIMARY KEY);
         CREATE TRIGGER derive AFTER INSERT ON items
         WHEN NOT connetto_write_exempt() BEGIN
             SELECT connetto_derived_write(1);
             INSERT INTO effects VALUES (NEW.id);
             SELECT connetto_derived_write(-1);
         END;"
    );
    let mut source = device(&schema, TIER_DDL, "alice").await;
    write_offline(
        &mut source,
        "INSERT INTO drafts VALUES (1, 'draft'); INSERT INTO items VALUES (1, 'item', NULL)",
    )
    .await;
    let derived: Vec<u8> = diesel::select(diesel::dsl::sql::<diesel::sql_types::Binary>(
        "(SELECT changeset FROM _connetto_derived LIMIT 1)",
    ))
    .get_result(source.conn.conn())
    .expect("captured derived bytes");
    let archive = source
        .conn
        .export_local_data(ExportScope::Unsynced, Vec::new())
        .expect("export");
    let malformed = rewrite_archive_entry(&archive, "pending.changesets", |bytes| {
        let mut pending = zstd::decode_all(bytes.as_slice()).expect("pending bytes");
        let offset = pending
            .windows(derived.len())
            .position(|window| window == derived)
            .expect("derived field");
        pending[offset] = 0;
        zstd::encode_all(pending.as_slice(), 3).expect("compress pending")
    });
    let mut target = device(&schema, TIER_DDL, "alice").await;
    let plan = target
        .conn
        .import_local_data(std::io::Cursor::new(malformed))
        .expect("plan accepts the declared queue");
    assert!(matches!(
        target
            .conn
            .apply_import(&plan, &ImportChoices::keeping_the_file()),
        Err(ClientError::Import(_))
    ));
    assert_eq!(drafts(&mut target.conn), [] as [DraftRow; 0]);
    assert_eq!(items(&mut target.conn), [] as [ItemRow; 0]);
    assert!(queued(&mut target.conn).is_empty());
}

#[tokio::test]
async fn an_archived_settlement_beyond_storage_range_restores_nothing() {
    let mut source = device(SYNCED_DDL, TIER_DDL, "alice").await;
    write_offline(&mut source, "INSERT INTO items VALUES (1, 'item', NULL)").await;
    let archive = source
        .conn
        .export_local_data(ExportScope::Unsynced, Vec::new())
        .expect("export");
    let malformed = rewrite_archive_entry(&archive, "manifest.json", |bytes| {
        let mut manifest: serde_json::Value = serde_json::from_slice(&bytes).expect("manifest");
        manifest["derived_marks"] = serde_json::to_value(vec![(
            connetto_core::messages::WriterRef::Number(1),
            u64::MAX,
        )])
        .expect("marks");
        serde_json::to_vec(&manifest).expect("encode manifest")
    });
    let mut target = device(SYNCED_DDL, TIER_DDL, "alice").await;
    let plan = target
        .conn
        .import_local_data(std::io::Cursor::new(malformed))
        .expect("plan");
    assert!(matches!(
        target.conn.apply_import(&plan, &ImportChoices::keeping_the_file()),
        Err(ClientError::Session(message)) if message == "sequence overflows storage"
    ));
    assert_eq!(items(&mut target.conn), [] as [ItemRow; 0]);
    assert!(queued(&mut target.conn).is_empty());
}

async fn reject_imported_patchset(derived: bool) {
    use connetto_core::messages::{ControlMessage, MutationReject, MutationRejectReason};
    use connetto_core::traits::IncomingFrame;
    use sqlite_diff_rs::{DiffOps, Insert, PatchSet, SimpleTable, Value};

    let mut source = device(SYNCED_DDL, TIER_DDL, "alice").await;
    write_offline(
        &mut source,
        "INSERT INTO items VALUES (1, 'uploaded', NULL)",
    )
    .await;
    let archive = source
        .conn
        .export_local_data(ExportScope::Unsynced, Vec::new())
        .expect("export");
    let table = SimpleTable::new("items", &[("id", ""), ("label", ""), ("payload", "")], &[0]);
    let patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new()
        .insert(
            Insert::from(table)
                .set(0, Value::Integer(1))
                .unwrap()
                .set(1, Value::Text("local".to_owned()))
                .unwrap()
                .set(2, Value::Null)
                .unwrap(),
        )
        .build();
    let altered = rewrite_archive_entry(&archive, "pending.changesets", |bytes| {
        let mut pending = zstd::decode_all(bytes.as_slice()).expect("pending");
        if derived {
            let empty_fields = pending.len() - 17;
            assert!(pending[empty_fields..].iter().all(|byte| *byte == 0));
            pending.truncate(empty_fields);
            pending.extend_from_slice(&u64::try_from(patchset.len()).unwrap().to_be_bytes());
            pending.extend_from_slice(&patchset);
            pending.extend_from_slice(&0_u64.to_be_bytes());
            pending.push(0);
        } else {
            assert_eq!(pending.pop(), Some(0));
            pending.push(1);
            pending.extend_from_slice(&u64::try_from(patchset.len()).unwrap().to_be_bytes());
            pending.extend_from_slice(&patchset);
        }
        zstd::encode_all(pending.as_slice(), 3).expect("compress pending")
    });
    let mut target = device(SYNCED_DDL, TIER_DDL, "alice").await;
    let plan = target
        .conn
        .import_local_data(std::io::Cursor::new(altered))
        .expect("plan");
    target
        .conn
        .apply_import(&plan, &ImportChoices::keeping_the_file())
        .expect("restore patchset");
    let restored_label = if derived { "uploaded" } else { "local" };
    assert_eq!(items(&mut target.conn)[0].label, restored_label);
    let sequence = target.conn.unsynced()[0].seq;
    if derived {
        write_offline(&mut target, "UPDATE items SET label = 'later' WHERE id = 1").await;
    }
    target
        .conn
        .attach(FakeTransport::accepting_then_delivering([
            IncomingFrame::Control(ControlMessage::MutationReject(MutationReject {
                client_seq: sequence,
                reason: MutationRejectReason::Unauthorized,
            })),
        ]))
        .await
        .expect("attach");
    let failure = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match target.conn.pump_one().await {
                Err(error) => break error,
                Ok(connetto_client::ClientEvent::Closed) => panic!("missing refusal"),
                Ok(_) => {}
            }
        }
    })
    .await
    .expect("IMPORTED-PATCHSET-REFUSAL deadline");
    let expected = if derived {
        "a derived capture is not a changeset"
    } else {
        "inverting rejected changeset"
    };
    assert!(
        matches!(&failure, ClientError::Apply(message) if message.contains(expected)),
        "{failure:?}"
    );
    assert_eq!(
        items(&mut target.conn)[0].label,
        if derived { "later" } else { restored_label }
    );
}

#[tokio::test]
async fn an_imported_local_patchset_reports_its_missing_inverse_on_refusal() {
    reject_imported_patchset(false).await;
}

#[tokio::test]
async fn an_imported_derived_patchset_reports_its_missing_inverse_on_refusal() {
    reject_imported_patchset(true).await;
}
