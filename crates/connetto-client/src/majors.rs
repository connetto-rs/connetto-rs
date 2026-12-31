//! The application schema major a replica records, and the in-place rebuild a
//! build at a newer major runs (R31).
//!
//! The replica records its major in `main`'s `PRAGMA user_version`, the
//! bundle hash it was built from in the one-row `_connetto_build` table, and
//! its split tables' wire names in `_connetto_build_renames`, all written in
//! the transaction that creates or rebuilds it. A rebuild keeps the file,
//! because the device-private tier was created through this file's `ATTACH`
//! and carries its key salt, so a new file would orphan the tier.
//!
//! An old major's queued write is stored in its wire form. The renames that
//! turn a captured changeset's physical table names into the names its server
//! reads belong to the build that captured it, and the build draining it is
//! another one.

use std::collections::HashMap;

use connetto_core::{Major, SchemaVersion, quote_ident};
use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use diesel::sqlite::SqliteConnection;

use crate::{
    _connetto_pending, ClientError, ContentHooks, PolicyTables, rename_diffset, sqlite_catalog,
};

/// The record of the build a replica was made under: its bundle hash, and the
/// wire name of each split table.
pub(crate) const BUILD_DDL: &str = "CREATE TABLE IF NOT EXISTS _connetto_build \
    (id INTEGER PRIMARY KEY CHECK (id = 1), version BLOB NOT NULL); \
    CREATE TABLE IF NOT EXISTS _connetto_build_renames \
    (physical TEXT PRIMARY KEY, logical TEXT NOT NULL)";

/// The old majors a rebuild left work for, one batch row each with the bundle
/// hash its drain presents.
pub(crate) const HELD_DDL: &str = "CREATE TABLE IF NOT EXISTS _connetto_held_batch \
    (major INTEGER PRIMARY KEY, version BLOB NOT NULL)";

diesel::table! {
    /// The bundle hash a replica was built from.
    #[sql_name = "_connetto_build"]
    connetto_build (id) {
        /// Always 1.
        id -> Integer,
        /// The bundle hash.
        version -> Binary,
    }
}

diesel::table! {
    /// The wire name of each split table, as the recording build renamed it.
    #[sql_name = "_connetto_build_renames"]
    build_renames (physical) {
        /// The backing table on the replica.
        physical -> Text,
        /// The name the server reads.
        logical -> Text,
    }
}

diesel::table! {
    /// One old major whose work a rebuild held, with that build's hash.
    #[sql_name = "_connetto_held_batch"]
    held_batch (major) {
        /// The old major.
        major -> BigInt,
        /// Its bundle hash, which the drain presents.
        version -> Binary,
    }
}

/// Connetto's own tables a rebuild keeps beside the held batches: the build
/// record, the device's enrolment, the writer queues with their retirement
/// bookkeeping and the entries kept for a restore, whose frontiers the server
/// keeps across majors, and the peer cursors, held peer entries and
/// retraction log, whose owners settle across majors (R77, R78 decision 7).
const KEPT: [&str; 15] = [
    "_connetto_build",
    "_connetto_build_renames",
    "_connetto_device_certificate",
    "_connetto_revocation_list",
    "_connetto_peer_cursor",
    "_connetto_peer_entry",
    "_connetto_retraction",
    "_connetto_writers",
    "_connetto_pending",
    "_connetto_derived",
    "_connetto_derived_marks",
    "_connetto_rollback",
    "_connetto_acked",
    "_connetto_retire",
    "_connetto_retired_keys",
];

/// What an existing replica needs before this build can serve it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Record {
    /// Recorded at this build's major and hash.
    Current,
    /// Made before majors existed, so it takes this build's record.
    Unrecorded,
    /// Recorded at an older major, so it is rebuilt in place.
    Behind(Recorded),
}

/// What an older replica recorded about the build that made it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Recorded {
    /// The major it was built under.
    pub(crate) major: Major,
    /// The bundle hash it was built from.
    pub(crate) version: SchemaVersion,
}

/// One `user_version` reading.
#[derive(QueryableByName)]
struct UserVersion {
    #[diesel(sql_type = diesel::sql_types::Integer)]
    user_version: i32,
}

/// The major `main` records, 0 for none.
fn recorded_major(db: &mut SqliteConnection) -> Result<u32, ClientError> {
    // A vendor pragma, which the typed DSL cannot express.
    let reading: UserVersion = diesel::sql_query("PRAGMA main.user_version").get_result(db)?;
    // A negative reading is no major connetto wrote.
    Ok(u32::try_from(reading.user_version).unwrap_or(0))
}

/// Whether `main` holds a table named `name`.
pub(crate) fn has_table(db: &mut SqliteConnection, name: &str) -> Result<bool, ClientError> {
    let count: i64 = sqlite_catalog::table
        .filter(sqlite_catalog::kind.eq("table"))
        .filter(sqlite_catalog::name.eq(name))
        .count()
        .get_result(db)?;
    Ok(count > 0)
}

/// The bundle hash `main` records it was built from, absent when it records
/// none.
///
/// # Errors
///
/// A database failure.
pub(crate) fn built_from(db: &mut SqliteConnection) -> Result<Option<Vec<u8>>, ClientError> {
    if !has_table(db, "_connetto_build")? {
        return Ok(None);
    }
    Ok(connetto_build::table
        .select(connetto_build::version)
        .first(db)
        .optional()?)
}

/// Read what an existing replica records against `build` and `version`.
///
/// # Errors
///
/// [`ClientError::ReplicaNewer`] for a replica at a newer major,
/// [`ClientError::ReplicaSchemaChanged`] for one at this major built from
/// another schema, [`ClientError::ReplicaRecordMissing`] for one recording a
/// major without the hash beside it, and a database failure.
pub(crate) fn read(
    db: &mut SqliteConnection,
    build: Major,
    version: &SchemaVersion,
) -> Result<Record, ClientError> {
    let recorded = recorded_major(db)?;
    let hash = built_from(db)?;
    let Some(major) = Major::new(recorded) else {
        return Ok(Record::Unrecorded);
    };
    let Some(hash) = hash else {
        return Err(ClientError::ReplicaRecordMissing { recorded: major });
    };
    let Some(recorded_version) = prior_version(major, hash, build, version)? else {
        return Ok(Record::Current);
    };
    Ok(Record::Behind(Recorded {
        major,
        version: recorded_version,
    }))
}

/// Write this build's major, hash and split-table names, the record a fresh
/// or rebuilt replica carries.
///
/// # Errors
///
/// A database failure.
pub(crate) fn stamp(
    db: &mut SqliteConnection,
    build: Major,
    version: &SchemaVersion,
    tables: &PolicyTables,
) -> Result<(), ClientError> {
    db.batch_execute(BUILD_DDL)?;
    diesel::insert_into(connetto_build::table)
        .values((
            connetto_build::id.eq(1),
            connetto_build::version.eq(version.hash()),
        ))
        .on_conflict(connetto_build::id)
        .do_update()
        .set(connetto_build::version.eq(version.hash()))
        .execute(db)?;
    diesel::delete(build_renames::table).execute(db)?;
    let renames: Vec<_> = tables
        .renames()
        .map(|(physical, logical)| {
            (
                build_renames::physical.eq(physical),
                build_renames::logical.eq(logical),
            )
        })
        .collect();
    diesel::insert_into(build_renames::table)
        .values(renames)
        .execute(db)?;
    // A vendor pragma, which the typed DSL cannot express. The value is a
    // number, so formatting it in is no injection.
    db.batch_execute(&format!("PRAGMA main.user_version = {}", build.get()))?;
    Ok(())
}

/// Hold the old major's work and clear its account schema inside the installation transaction.
pub(crate) fn prepare_rebuild(
    db: &mut SqliteConnection,
    from: &Recorded,
    content: ContentHooks,
) -> Result<(), ClientError> {
    db.batch_execute(HELD_DDL)?;
    let old_major = i64::from(from.major.get());
    let held_writes = diesel::select(diesel::dsl::exists(
        _connetto_pending::table.filter(_connetto_pending::major.eq(old_major)),
    ))
    .get_result::<bool>(db)?;
    if has_table(db, "_connetto_build_renames")? {
        let renames: HashMap<String, String> = build_renames::table
            .select((build_renames::physical, build_renames::logical))
            .load::<(String, String)>(db)?
            .into_iter()
            .collect();
        if !renames.is_empty() {
            let rewrite = |changeset: Vec<u8>| {
                rename_diffset(changeset, |name| renames.get(&name.to_lowercase()).cloned())
            };
            if held_writes {
                let writes: Vec<(String, i64, Vec<u8>)> = _connetto_pending::table
                    .filter(_connetto_pending::major.eq(old_major))
                    .select((
                        _connetto_pending::writer,
                        _connetto_pending::seq,
                        _connetto_pending::changeset,
                    ))
                    .load(db)?;
                for (writer, seq, changeset) in writes {
                    diesel::update(
                        _connetto_pending::table
                            .filter(_connetto_pending::writer.eq(&writer))
                            .filter(_connetto_pending::seq.eq(seq)),
                    )
                    .set(_connetto_pending::changeset.eq(rewrite(changeset)?))
                    .execute(db)?;
                }
            }
            rewrite_rollback_major(db, old_major, rewrite)?;
            // A replica older than the retained entries has no table to rewrite.
            if has_table(db, "_connetto_acked")? {
                crate::acked::rewrite_major(db, old_major, rewrite)?;
            }
        }
    }
    // A replica older than the retained entries has no table to fill.
    if has_table(db, "_connetto_acked")? {
        crate::acked::fill_version(db, old_major, &from.version)?;
    }
    #[cfg(feature = "peer")]
    crate::peer::hold_for_rebuild(db)?;
    let held_content = (content.hold)(db, from.major)?;
    if held_writes || held_content {
        diesel::insert_into(held_batch::table)
            .values((
                held_batch::major.eq(old_major),
                held_batch::version.eq(from.version.hash()),
            ))
            .execute(db)?;
    }
    drop_synced(db, Store::Account)
}

fn rewrite_rollback_major(
    database: &mut SqliteConnection,
    major: i64,
    mut rewrite: impl FnMut(Vec<u8>) -> Result<Vec<u8>, ClientError>,
) -> Result<(), ClientError> {
    use crate::derived::_connetto_rollback;
    if !has_table(database, "_connetto_rollback")? {
        return Ok(());
    }
    let entries = _connetto_rollback::table
        .filter(diesel::dsl::exists(
            _connetto_pending::table
                .filter(_connetto_pending::writer.eq(_connetto_rollback::writer))
                .filter(_connetto_pending::seq.eq(_connetto_rollback::seq))
                .filter(_connetto_pending::major.eq(major)),
        ))
        .select((
            _connetto_rollback::writer,
            _connetto_rollback::seq,
            _connetto_rollback::changeset,
        ))
        .load::<(String, i64, Vec<u8>)>(database)?;
    for (writer, sequence, changeset) in entries {
        diesel::update(
            _connetto_rollback::table
                .filter(_connetto_rollback::writer.eq(writer))
                .filter(_connetto_rollback::seq.eq(sequence)),
        )
        .set(_connetto_rollback::changeset.eq(rewrite(changeset)?))
        .execute(database)?;
    }
    Ok(())
}

/// Whether a rebuild ever held work on this replica.
///
/// # Errors
///
/// A database failure.
pub(crate) fn has_held(db: &mut SqliteConnection) -> Result<bool, ClientError> {
    has_table(db, "_connetto_held_batch")
}

/// The build each held batch was captured under, as `(major, version)`,
/// oldest major first.
///
/// # Errors
///
/// A database failure, or a batch row naming no valid major.
pub(crate) fn held_builds(
    db: &mut SqliteConnection,
) -> Result<Vec<(Major, SchemaVersion)>, ClientError> {
    if !has_held(db)? {
        return Ok(Vec::new());
    }
    held_batch::table
        .select((held_batch::major, held_batch::version))
        .order(held_batch::major)
        .load::<(i64, Vec<u8>)>(db)?
        .into_iter()
        .map(|(major, version)| {
            let major = u32::try_from(major)
                .ok()
                .and_then(Major::new)
                .ok_or_else(|| {
                    ClientError::Session(format!("a held batch records major {major}"))
                })?;
            Ok((major, SchemaVersion::from_hash(version)))
        })
        .collect()
}

/// Forget the batch row of `major` and, through `content`, its files. Says how
/// many files there were. The writes it captured live in the writer queues,
/// which settle or lose them on their own.
///
/// # Errors
///
/// A database failure.
pub(crate) fn forget_batch(
    db: &mut SqliteConnection,
    major: Major,
    content: ContentHooks,
) -> Result<u64, ClientError> {
    db.immediate_transaction(|db| {
        let stored = i64::from(major.get());
        diesel::delete(held_batch::table.filter(held_batch::major.eq(stored))).execute(db)?;
        (content.forget)(db, major)
    })
}

/// The file whose synced objects a rebuild replaces.
#[derive(Clone, Copy)]
pub(crate) enum Store {
    Account,
    Shared,
}

#[derive(QueryableByName)]
struct SchemaObject {
    #[diesel(sql_type = diesel::sql_types::Text)]
    kind: String,
    #[diesel(sql_type = diesel::sql_types::Text)]
    name: String,
}

/// Clear one cache while retaining its build record and any account-owned work.
pub(crate) fn drop_synced(db: &mut SqliteConnection, store: Store) -> Result<(), ClientError> {
    if matches!(store, Store::Account) && has_table(db, "_connetto_derived")? {
        diesel::delete(crate::derived::_connetto_derived::table).execute(db)?;
    }
    let (schema, query, kept): (&str, &str, &[&str]) = match store {
        Store::Account => (
            "main",
            "SELECT type AS kind, name FROM main.sqlite_master",
            &KEPT,
        ),
        Store::Shared => (
            crate::SHARED_SCHEMA,
            "SELECT type AS kind, name FROM connetto_shared.sqlite_master",
            &["_connetto_build"],
        ),
    };
    let objects = diesel::sql_query(query).load::<SchemaObject>(db)?;
    for (kind, keyword) in [("trigger", "TRIGGER"), ("view", "VIEW"), ("table", "TABLE")] {
        for object in objects.iter().filter(|object| {
            !(object.kind != kind
                || object.name.starts_with("sqlite_")
                || (matches!(store, Store::Account) && object.name.starts_with("_connetto_held_"))
                || kept.contains(&object.name.as_str()))
        }) {
            db.batch_execute(&format!(
                "DROP {keyword} IF EXISTS {schema}.{}",
                quote_ident(&object.name)
            ))?;
        }
    }
    Ok(())
}

fn prior_version(
    recorded: Major,
    hash: Vec<u8>,
    build: Major,
    version: &SchemaVersion,
) -> Result<Option<SchemaVersion>, ClientError> {
    if recorded > build {
        return Err(ClientError::ReplicaNewer { recorded, build });
    }
    if recorded == build {
        return if hash == version.hash() {
            Ok(None)
        } else {
            Err(ClientError::ReplicaSchemaChanged {
                major: recorded,
                recorded: SchemaVersion::from_hash(hash),
                build: version.clone(),
            })
        };
    }
    Ok(Some(SchemaVersion::from_hash(hash)))
}

/// A shared file's cache lifetime, independent of its application major.
#[derive(QueryableByName)]
pub(crate) struct SharedGeneration {
    #[diesel(sql_type = diesel::sql_types::Binary)]
    generation: Vec<u8>,
}

/// The shared file's independently validated installation state.
pub(crate) enum SharedRecord {
    Fresh,
    Unrecorded,
    Current(SharedGeneration),
    Behind,
}

#[derive(QueryableByName)]
struct SharedBuild {
    #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::Binary>)]
    version: Option<Vec<u8>>,
    #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::Binary>)]
    generation: Option<Vec<u8>>,
}

/// Validate the attached shared file before changing either file's schema.
pub(crate) fn read_shared(
    db: &mut SqliteConnection,
    build: Major,
    version: &SchemaVersion,
) -> Result<SharedRecord, ClientError> {
    let reading: UserVersion =
        diesel::sql_query("PRAGMA connetto_shared.user_version").get_result(db)?;
    let Some(recorded) = u32::try_from(reading.user_version)
        .ok()
        .and_then(Major::new)
    else {
        let present = diesel::sql_query(
            "SELECT 1 AS present FROM connetto_shared.sqlite_master WHERE type = 'table' LIMIT 1",
        )
        .get_result::<crate::Present>(db)
        .optional()?;
        return Ok(if present.is_some() {
            SharedRecord::Unrecorded
        } else {
            SharedRecord::Fresh
        });
    };
    let columns = diesel::sql_query("PRAGMA connetto_shared.table_info(_connetto_build)")
        .load::<crate::SchemaTableRow>(db)?;
    if !["version", "generation"]
        .iter()
        .all(|name| columns.iter().any(|column| column.name == *name))
    {
        return Err(ClientError::ReplicaRecordMissing { recorded });
    }
    let Some(row) = diesel::sql_query(
        "SELECT version, generation FROM connetto_shared._connetto_build WHERE id = 1",
    )
    .get_result::<SharedBuild>(db)
    .optional()?
    else {
        return Err(ClientError::ReplicaRecordMissing { recorded });
    };
    let (Some(hash), Some(generation)) = (row.version, row.generation) else {
        return Err(ClientError::ReplicaRecordMissing { recorded });
    };
    Ok(
        if prior_version(recorded, hash, build, version)?.is_some() {
            SharedRecord::Behind
        } else {
            SharedRecord::Current(SharedGeneration { generation })
        },
    )
}

/// Record a shared cache's build and mint its independent lifetime token.
pub(crate) fn stamp_shared(
    db: &mut SqliteConnection,
    build: Major,
    version: &SchemaVersion,
) -> Result<SharedGeneration, ClientError> {
    db.batch_execute(
        "CREATE TABLE IF NOT EXISTS connetto_shared._connetto_build \
         (id INTEGER PRIMARY KEY CHECK (id = 1), version BLOB NOT NULL, generation BLOB NOT NULL)",
    )?;
    let generation = diesel::sql_query(
        "INSERT INTO connetto_shared._connetto_build (id, version, generation) \
         VALUES (1, ?, randomblob(16)) ON CONFLICT(id) DO UPDATE SET \
         version = excluded.version, generation = excluded.generation RETURNING generation",
    )
    .bind::<diesel::sql_types::Binary, _>(version.hash())
    .get_result(db)?;
    db.batch_execute(&format!(
        "PRAGMA connetto_shared.user_version = {}",
        build.get()
    ))?;
    Ok(generation)
}

/// Invalidate stale resume state while retaining query registrations and queued work.
pub(crate) fn remember_shared_generation(
    db: &mut SqliteConnection,
    attached: &SharedGeneration,
) -> Result<bool, ClientError> {
    db.batch_execute(
        "CREATE TABLE IF NOT EXISTS _connetto_shared_generation \
         (id INTEGER PRIMARY KEY CHECK (id = 1), generation BLOB NOT NULL)",
    )?;
    let saved =
        diesel::sql_query("SELECT generation FROM _connetto_shared_generation WHERE id = 1")
            .get_result::<SharedGeneration>(db)
            .optional()?;
    if saved.is_some_and(|saved| saved.generation == attached.generation) {
        return Ok(false);
    }
    db.batch_execute("UPDATE _connetto_meta SET cursor = x'', cursor_subjects = NULL")?;
    crate::aggregates::drop_all(db)?;
    crate::holdings::release_account(db)?;
    diesel::sql_query(
        "INSERT INTO _connetto_shared_generation (id, generation) VALUES (1, ?) \
         ON CONFLICT(id) DO UPDATE SET generation = excluded.generation",
    )
    .bind::<diesel::sql_types::Binary, _>(&attached.generation)
    .execute(db)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::derived::_connetto_derived;

    #[test]
    fn account_rebuild_clears_derived_rows_and_preserves_local_changesets() {
        let mut database = SqliteConnection::establish(":memory:").expect("database");
        database
            .batch_execute(
                "CREATE TABLE _connetto_derived (writer TEXT, seq INTEGER, changeset BLOB); \
                 INSERT INTO _connetto_derived VALUES ('number:1', 1, X'0102'); \
                 CREATE TABLE _connetto_derived_marks (writer TEXT PRIMARY KEY, through_seq INTEGER NOT NULL); \
                 INSERT INTO _connetto_derived_marks VALUES ('number:1', 37); \
                 CREATE TABLE _connetto_rollback (writer TEXT, seq INTEGER, changeset BLOB); \
                 INSERT INTO _connetto_rollback VALUES ('number:1', 2, X'0304'); \
                 CREATE TABLE application_rows (id INTEGER PRIMARY KEY)",
            )
            .expect("schema");
        drop_synced(&mut database, Store::Account).expect("clear account");
        assert_eq!(
            _connetto_derived::table
                .select(_connetto_derived::changeset)
                .load::<Vec<u8>>(&mut database)
                .expect("derived rows"),
            Vec::<Vec<u8>>::new()
        );
        assert_eq!(
            crate::derived::dropped_mark(&mut database, "number:1").expect("dropped mark"),
            37
        );
        assert_eq!(
            crate::derived::_connetto_rollback::table
                .select(crate::derived::_connetto_rollback::changeset)
                .first::<Vec<u8>>(&mut database)
                .expect("local changeset"),
            vec![3, 4],
        );
        assert!(!has_table(&mut database, "application_rows").expect("table lookup"));
    }

    #[test]
    fn account_rebuild_clears_pending_and_acknowledged_derived_rows() {
        let mut database = SqliteConnection::establish(":memory:").expect("database");
        database
            .batch_execute(
                "CREATE TABLE _connetto_derived (writer TEXT, seq INTEGER, changeset BLOB); \
                 CREATE TABLE _connetto_pending (writer TEXT, seq INTEGER, major INTEGER); \
                 CREATE TABLE _connetto_acked (writer TEXT, seq INTEGER, major INTEGER); \
                 INSERT INTO _connetto_pending VALUES ('number:1', 1, 2), ('number:1', 3, 1); \
                 INSERT INTO _connetto_acked VALUES ('number:1', 2, 2); \
                 INSERT INTO _connetto_derived VALUES \
                 ('number:1', 1, X'01'), ('number:1', 2, X'02'), ('number:1', 3, X'03')",
            )
            .expect("schema");
        drop_synced(&mut database, Store::Account).expect("clear account");
        assert_eq!(
            _connetto_derived::table
                .order(_connetto_derived::seq)
                .select(_connetto_derived::changeset)
                .load::<Vec<u8>>(&mut database)
                .expect("derived rows"),
            Vec::<Vec<u8>>::new()
        );
    }

    #[test]
    fn account_rebuild_drops_overlays_and_keeps_held_local_changesets() {
        use crate::derived::_connetto_rollback;
        let mut database = SqliteConnection::establish(":memory:").expect("database");
        database
            .batch_execute(crate::overlay::DDL)
            .expect("metadata");
        database
            .batch_execute(crate::derived::DDL)
            .expect("derived metadata");
        database.batch_execute(
            "CREATE TABLE sample_overlay (id INTEGER PRIMARY KEY NOT NULL); \
             INSERT INTO sample_overlay VALUES (17); \
             INSERT INTO _connetto_overlays VALUES ('sample', 'sample_backing', 'sample_overlay'); \
             INSERT INTO _connetto_overlay_tags (tbl, key, writer, seq) VALUES ('sample_overlay', '(\"id\" IS 17)', 'number:1', 7); \
             INSERT INTO _connetto_rollback VALUES ('number:1', 7, X'0102'); \
             CREATE TABLE application_rows (id INTEGER PRIMARY KEY)"
        ).expect("schema");
        drop_synced(&mut database, Store::Account).expect("rebuild");
        assert!(!has_table(&mut database, "sample_overlay").expect("overlay lookup"));
        assert!(!has_table(&mut database, "_connetto_overlay_tags").expect("tag lookup"));
        assert!(!has_table(&mut database, "_connetto_overlays").expect("registry lookup"));
        assert_eq!(
            _connetto_rollback::table
                .select(_connetto_rollback::changeset)
                .first::<Vec<u8>>(&mut database)
                .expect("local writes"),
            vec![1, 2]
        );
        assert!(!has_table(&mut database, "application_rows").expect("table lookup"));
    }

    #[test]
    fn local_write_rewrite_selects_capture_major() {
        use crate::derived::_connetto_rollback;
        let mut database = SqliteConnection::establish(":memory:").expect("database");
        database
            .batch_execute(crate::derived::DDL)
            .expect("metadata");
        database
            .batch_execute(crate::META_DDL)
            .expect("queue metadata");
        for (sequence, major, value) in [(1_i64, 2_i64, 1_u8), (2, 1, 2)] {
            diesel::insert_into(_connetto_pending::table)
                .values((
                    _connetto_pending::writer.eq("number:1"),
                    _connetto_pending::seq.eq(sequence),
                    _connetto_pending::major.eq(major),
                    _connetto_pending::changeset.eq(&[value][..]),
                    _connetto_pending::entry_hash.eq(&[0_u8; 32][..]),
                    _connetto_pending::position.eq(sequence),
                ))
                .execute(&mut database)
                .expect("pending entry");
            diesel::insert_into(_connetto_rollback::table)
                .values((
                    _connetto_rollback::writer.eq("number:1"),
                    _connetto_rollback::seq.eq(sequence),
                    _connetto_rollback::changeset.eq(&[value][..]),
                ))
                .execute(&mut database)
                .expect("local changeset");
        }
        rewrite_rollback_major(&mut database, 2, |mut changeset| {
            changeset.push(9);
            Ok(changeset)
        })
        .expect("rewrite");
        assert_eq!(
            _connetto_rollback::table
                .order(_connetto_rollback::seq)
                .select(_connetto_rollback::changeset)
                .load::<Vec<u8>>(&mut database)
                .expect("local writes"),
            vec![vec![1, 9], vec![2]]
        );
    }
}
