//! The content bookkeeping in the replica: manifests, the upload outbox and
//! the content pins.
//!
//! These tables live in the replica rather than in the device-private tier,
//! and the reason is load-bearing. The invariant is that a manifest and the
//! application row that names its file commit together, and the replica is
//! opened `journal_mode=WAL` before the tier is attached, so the two are
//! separate files and SQLite's cross-file atomic commit does not apply: a
//! transaction over both commits with no error while a host crash may update
//! one file and not the other. The `_connetto_` prefix is what keeps these
//! tables out of capture, out of the tier's application-table listing and off
//! the wire, exactly as it does for `_connetto_pending`.

use std::collections::HashSet;

use connetto_file_core::{ChunkHash, ChunkMeta, FileId, Manifest};
use diesel::connection::SimpleConnection;
use diesel::prelude::*;

use crate::error::ContentError;
use connetto_client::ClientError;
use connetto_core::Major;

diesel::table! {
    /// One row per chunk of one manifest, ordered by `ordinal`.
    ///
    /// There is no manifest header table beside this one, because there is
    /// nothing for it to hold: a file's identity is its key here, its total
    /// length is the sum of these lengths, and file-core emits one chunk even
    /// for an empty file, so a manifest with no chunk row cannot exist.
    _connetto_content_chunks (file_id, ordinal) {
        /// BLAKE3 identity of the file this chunk belongs to.
        file_id -> Binary,
        /// Position of this chunk in the file, from zero.
        ordinal -> Integer,
        /// BLAKE3 hash of the chunk's plaintext, its key in the chunk store.
        hash -> Binary,
        /// Plaintext byte length of the chunk.
        len -> BigInt,
    }
}

diesel::table! {
    use diesel::sql_types::{Binary, Nullable, Text, Bool};
    use rosetta_uuid::diesel_impls::Uuid;

    /// One row per file this device must upload, authored here, healing a file the server lost, or carried for another account's settled row, and `outbox` and `outbox_count` read only the authored rows.
    _connetto_content_outbox (file_id) {
        /// BLAKE3 identity of the file awaiting upload.
        file_id -> Binary,
        /// Permanent refusal detail, set when no later attempt can succeed.
        refused -> Nullable<Text>,
        /// Whether the entry heals a file the server lost rather than sending one this device authored.
        heal -> Bool,
        /// The account a carried upload credits, set for a custody copy whose row settled while the server lacked it (R79 decision 17).
        carried_for -> Nullable<Uuid>,
    }
}

diesel::table! {
    /// One row per file whose unsent bytes were found unreadable.
    ///
    /// Retiring an outbox entry destroys the only record that this device ever
    /// declared the file, and the application's own row still names it, so the
    /// identity is kept here until the application says it has dealt with it.
    _connetto_content_retired (file_id) {
        /// BLAKE3 identity of the file whose bytes are gone.
        file_id -> Binary,
    }
}

diesel::table! {
    /// One row per content pin, under the application's chosen name.
    _connetto_content_pins (name) {
        /// The application-chosen pin name, its identity for replace and end.
        name -> Text,
        /// The SQLite query whose result names the pinned files.
        query -> Text,
        /// The result column of `query` that carries the file identity.
        file_id_column -> Text,
    }
}

diesel::table! {
    /// One row per file a rebuild held for an older major's drain (R31).
    _connetto_held_content_outbox (major, file_id) {
        /// The major the file was captured under.
        major -> BigInt,
        /// BLAKE3 identity of the held file.
        file_id -> Binary,
    }
}

diesel::table! {
    /// One row per chunk of a held file's manifest (R31).
    _connetto_held_content_chunks (major, file_id, ordinal) {
        /// The major the file was captured under.
        major -> BigInt,
        /// BLAKE3 identity of the held file.
        file_id -> Binary,
        /// Position of this chunk in the file, from zero.
        ordinal -> Integer,
        /// BLAKE3 hash of the chunk's plaintext, its key in the chunk store.
        hash -> Binary,
        /// Plaintext byte length of the chunk.
        len -> BigInt,
    }
}

diesel::table! {
    /// One row per held file of more than one 16 KiB group, naming the chunk
    /// store object that holds its BLAKE3 outboard (R79).
    _connetto_content_outboard (file_id) {
        /// BLAKE3 identity of the file the outboard proves.
        file_id -> Binary,
        /// BLAKE3 hash of the outboard's bytes, its key in the chunk store.
        hash -> Binary,
    }
}

diesel::table! {
    use diesel::sql_types::{Binary, Nullable, Text, BigInt, Bool};
    use rosetta_uuid::diesel_impls::Uuid;

    /// One row per file this device holds in custody for another device's
    /// row, kept until the server acknowledges it (R79 decision 15).
    _connetto_content_custody (file_id) {
        /// BLAKE3 identity of the held file.
        file_id -> Binary,
        /// The key id of the provisional row's author, `NULL` for a copy a
        /// `lost` state returned to custody or one taken over after its row
        /// settled.
        author_key -> Nullable<Binary>,
        /// The account a carried upload of the copy credits, from the
        /// author's cursor or the holder it was taken over from (R79
        /// decision 17).
        owner -> Nullable<Uuid>,
        /// Where the copy stands, `held` until placement marks one leaving.
        state -> Text,
        /// When this device learned the row settled, in Unix seconds.
        settled_seen_at -> Nullable<BigInt>,
        /// Whether this device's carried upload of the file committed, so
        /// the copy waits for the state column (R79 decision 17).
        uploaded -> Bool,
    }
}

allow_tables_to_appear_in_same_query!(_connetto_content_chunks, _connetto_content_outbox);
allow_tables_to_appear_in_same_query!(_connetto_content_chunks, _connetto_content_custody);

/// The bookkeeping schema, applied on every open so a new replica gains all
/// tables, the same way `_connetto_meta` arrives.
pub(crate) const CONTENT_DDL: &str = "\
    CREATE TABLE IF NOT EXISTS _connetto_content_chunks \
    (file_id BLOB NOT NULL, ordinal INTEGER NOT NULL, hash BLOB NOT NULL, \
     len BIGINT NOT NULL, PRIMARY KEY (file_id, ordinal)); \
    CREATE TABLE IF NOT EXISTS _connetto_content_outbox \
    (file_id BLOB NOT NULL PRIMARY KEY, refused TEXT, heal BOOLEAN NOT NULL DEFAULT FALSE, \
     carried_for BLOB); \
    CREATE TABLE IF NOT EXISTS _connetto_content_retired \
    (file_id BLOB NOT NULL PRIMARY KEY); \
    CREATE TABLE IF NOT EXISTS _connetto_content_pins \
    (name TEXT NOT NULL PRIMARY KEY, query TEXT NOT NULL, file_id_column TEXT NOT NULL); \
    CREATE TABLE IF NOT EXISTS _connetto_content_outboard \
    (file_id BLOB NOT NULL PRIMARY KEY, hash BLOB NOT NULL); \
    CREATE TABLE IF NOT EXISTS _connetto_content_custody \
    (file_id BLOB NOT NULL PRIMARY KEY, author_key BLOB, owner BLOB, state TEXT NOT NULL, \
     settled_seen_at INTEGER, uploaded BOOLEAN NOT NULL DEFAULT FALSE)";

/// The held-content half of the schema (R31), created by a rebuild inside
/// the rebuild transaction and on every content attach.
pub(crate) const HELD_CONTENT_DDL: &str = "\
    CREATE TABLE IF NOT EXISTS _connetto_held_content_outbox \
    (major INTEGER NOT NULL, file_id BLOB NOT NULL, PRIMARY KEY (major, file_id)); \
    CREATE TABLE IF NOT EXISTS _connetto_held_content_chunks \
    (major INTEGER NOT NULL, file_id BLOB NOT NULL, ordinal INTEGER NOT NULL, \
     hash BLOB NOT NULL, len BIGINT NOT NULL, PRIMARY KEY (major, file_id, ordinal))";

/// Adds the `refused`, `heal` and `carried_for` columns to an existing outbox table that predates them.
///
/// Run as separate statements after `CONTENT_DDL` because `batch_execute`
/// aborts the whole batch on the first error, and each statement is expected
/// to fail with a duplicate-column error on replicas that already have it.
///
/// # Errors
///
/// [`diesel::result::Error`] for any error other than a duplicate-column name.
pub(crate) fn add_outbox_columns(conn: &mut SqliteConnection) -> Result<(), diesel::result::Error> {
    add_column(
        conn,
        "ALTER TABLE _connetto_content_outbox ADD COLUMN refused TEXT",
    )?;
    add_column(
        conn,
        "ALTER TABLE _connetto_content_outbox ADD COLUMN heal BOOLEAN NOT NULL DEFAULT FALSE",
    )?;
    add_column(
        conn,
        "ALTER TABLE _connetto_content_outbox ADD COLUMN carried_for BLOB",
    )
}

fn add_column(conn: &mut SqliteConnection, statement: &str) -> Result<(), diesel::result::Error> {
    match conn.batch_execute(statement) {
        Ok(()) => Ok(()),
        Err(diesel::result::Error::DatabaseError(_, ref info))
            if info.message().contains("duplicate column name") =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Writes a manifest's chunk rows, replacing any the same file already had.
///
/// Replacing rather than failing is what makes a re-stage of the same bytes
/// idempotent: the identity is the bytes, so a second stage of the same file
/// describes the same chunks in the same order.
pub(crate) fn put_manifest(
    conn: &mut SqliteConnection,
    manifest: &Manifest,
) -> Result<(), diesel::result::Error> {
    let id = manifest.file_id().as_bytes().to_vec();
    diesel::delete(_connetto_content_chunks::table)
        .filter(_connetto_content_chunks::file_id.eq(&id))
        .execute(conn)?;
    for (ordinal, chunk) in manifest.chunks().iter().enumerate() {
        let ordinal = i32::try_from(ordinal).map_err(|_| {
            diesel::result::Error::SerializationError(
                "a manifest with more than two billion chunks cannot be recorded".into(),
            )
        })?;
        let len = i64::try_from(chunk.len).map_err(|_| {
            diesel::result::Error::SerializationError(
                "a chunk longer than i64::MAX cannot be recorded".into(),
            )
        })?;
        diesel::insert_into(_connetto_content_chunks::table)
            .values((
                _connetto_content_chunks::file_id.eq(&id),
                _connetto_content_chunks::ordinal.eq(ordinal),
                _connetto_content_chunks::hash.eq(chunk.hash.as_bytes().to_vec()),
                _connetto_content_chunks::len.eq(len),
            ))
            .execute(conn)?;
    }
    Ok(())
}

/// Reads back a manifest, or `None` when this device holds none for the file.
pub(crate) fn load_manifest(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<Option<Manifest>, ContentError> {
    let rows: Vec<(Vec<u8>, i64)> = _connetto_content_chunks::table
        .filter(_connetto_content_chunks::file_id.eq(file_id.as_bytes().to_vec()))
        .order(_connetto_content_chunks::ordinal.asc())
        .select((
            _connetto_content_chunks::hash,
            _connetto_content_chunks::len,
        ))
        .load(conn)?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut chunks = Vec::with_capacity(rows.len());
    for (hash, len) in rows {
        chunks.push(ChunkMeta {
            hash: ChunkHash::from_bytes(exactly_32(&hash)?),
            len: u64::try_from(len).map_err(|_| ContentError::Replica(negative_length()))?,
        });
    }
    Ok(Some(Manifest::new(file_id, chunks)))
}

diesel::table! {
    /// The replica's own catalogue, as the held-content hooks read it.
    #[sql_name = "sqlite_schema"]
    held_catalogue (name) {
        /// The object kind.
        #[sql_name = "type"]
        kind -> Text,
        /// The object name.
        name -> Text,
    }
}

/// Whether `main` holds a table named `name`.
fn holds_table(conn: &mut SqliteConnection, name: &str) -> Result<bool, diesel::result::Error> {
    let count = held_catalogue::table
        .filter(held_catalogue::kind.eq("table"))
        .filter(held_catalogue::name.eq(name))
        .count()
        .get_result::<i64>(conn)?;
    Ok(count > 0)
}

/// Moves an old major's unsent files into the held tables inside the rebuild
/// transaction (R31), and says whether it held any.
pub(crate) fn hold(conn: &mut SqliteConnection, major: Major) -> Result<bool, ClientError> {
    conn.batch_execute(HELD_CONTENT_DDL)?;
    if !holds_table(conn, "_connetto_content_outbox")? {
        return Ok(false);
    }
    let authored = _connetto_content_outbox::table
        .filter(_connetto_content_outbox::heal.eq(false))
        .count()
        .get_result::<i64>(conn)?;
    if authored == 0 {
        return Ok(false);
    }
    let stored = i64::from(major.get());
    let source = _connetto_content_outbox::table
        .filter(_connetto_content_outbox::heal.eq(false))
        .select(_connetto_content_outbox::file_id);
    diesel::insert_into(_connetto_held_content_outbox::table)
        .values(source.select((
            stored.into_sql::<diesel::sql_types::BigInt>(),
            _connetto_content_outbox::file_id,
        )))
        .into_columns((
            _connetto_held_content_outbox::major,
            _connetto_held_content_outbox::file_id,
        ))
        .execute(conn)?;
    diesel::insert_into(_connetto_held_content_chunks::table)
        .values(
            _connetto_content_chunks::table
                .filter(
                    _connetto_content_chunks::file_id
                        .eq_any(source.select(_connetto_content_outbox::file_id)),
                )
                .select((
                    stored.into_sql::<diesel::sql_types::BigInt>(),
                    _connetto_content_chunks::file_id,
                    _connetto_content_chunks::ordinal,
                    _connetto_content_chunks::hash,
                    _connetto_content_chunks::len,
                )),
        )
        .into_columns((
            _connetto_held_content_chunks::major,
            _connetto_held_content_chunks::file_id,
            _connetto_held_content_chunks::ordinal,
            _connetto_held_content_chunks::hash,
            _connetto_held_content_chunks::len,
        ))
        .execute(conn)?;
    Ok(true)
}

/// How many files are still held for `major` (R31).
pub(crate) fn held_count(conn: &mut SqliteConnection, major: Major) -> Result<u64, ClientError> {
    conn.batch_execute(HELD_CONTENT_DDL)?;
    let stored = i64::from(major.get());
    let count = _connetto_held_content_outbox::table
        .filter(_connetto_held_content_outbox::major.eq(stored))
        .count()
        .get_result::<i64>(conn)?;
    Ok(u64::try_from(count).expect("SQLite COUNT is non-negative"))
}

/// Forgets `major`'s held files and says how many there were (R31).
pub(crate) fn forget_held(conn: &mut SqliteConnection, major: Major) -> Result<u64, ClientError> {
    conn.batch_execute(HELD_CONTENT_DDL)?;
    let stored = i64::from(major.get());
    let gone = diesel::delete(
        _connetto_held_content_outbox::table
            .filter(_connetto_held_content_outbox::major.eq(stored)),
    )
    .execute(conn)?;
    diesel::delete(
        _connetto_held_content_chunks::table
            .filter(_connetto_held_content_chunks::major.eq(stored)),
    )
    .execute(conn)?;
    Ok(u64::try_from(gone).expect("SQLite DELETE count is non-negative"))
}

/// The content layer's hooks, one value for every platform: the held files
/// of a rebuild (R31) and the unsynced files the snapshot lists.
pub fn content_hooks() -> connetto_client::ContentHooks {
    connetto_client::ContentHooks {
        hold,
        count: held_count,
        forget: forget_held,
        unsynced: unsynced_files,
        tables: &["_connetto_content_outbox", "_connetto_held_content_outbox"],
    }
}

/// Every authored file whose bytes have not reached the server, the ones a
/// rebuild held for an older major included, in identity order. A heal and
/// a file carried for another account are not this device's own work.
fn unsynced_files(
    conn: &mut SqliteConnection,
) -> Result<Vec<connetto_client::UnsyncedFile>, ClientError> {
    use connetto_client::{FileState, UnsyncedFile};

    let mut files = Vec::new();
    if holds_table(conn, "_connetto_content_outbox")? {
        let authored: Vec<(Vec<u8>, Option<String>)> = _connetto_content_outbox::table
            .filter(_connetto_content_outbox::heal.eq(false))
            .filter(_connetto_content_outbox::carried_for.is_null())
            .select((
                _connetto_content_outbox::file_id,
                _connetto_content_outbox::refused,
            ))
            .load(conn)?;
        for (file_id, refused) in authored {
            files.push(UnsyncedFile {
                file_id: hex_identity(&file_id)?,
                major: None,
                state: refused.map_or(FileState::Queued, FileState::Refused),
            });
        }
    }
    if holds_table(conn, "_connetto_held_content_outbox")? {
        let held: Vec<(i64, Vec<u8>)> = _connetto_held_content_outbox::table
            .select((
                _connetto_held_content_outbox::major,
                _connetto_held_content_outbox::file_id,
            ))
            .load(conn)?;
        for (major, file_id) in held {
            files.push(UnsyncedFile {
                file_id: hex_identity(&file_id)?,
                major: u32::try_from(major).ok().and_then(Major::new),
                state: FileState::Queued,
            });
        }
    }
    files.sort_by(|left, right| (&left.file_id, left.major).cmp(&(&right.file_id, right.major)));
    Ok(files)
}

/// A stored file identity as the hex the application names files by.
fn hex_identity(stored: &[u8]) -> Result<String, ClientError> {
    exactly_32(stored)
        .map(|bytes| FileId::from_bytes(bytes).to_string())
        .map_err(|err| ClientError::Session(format!("a stored file identity: {err}")))
}

/// The files held for `major`, in stored order (R31).
pub(crate) fn held_files(
    conn: &mut SqliteConnection,
    major: Major,
) -> Result<Vec<FileId>, ContentError> {
    let stored = i64::from(major.get());
    let rows: Vec<Vec<u8>> = _connetto_held_content_outbox::table
        .filter(_connetto_held_content_outbox::major.eq(stored))
        .order(_connetto_held_content_outbox::file_id.asc())
        .select(_connetto_held_content_outbox::file_id)
        .load(conn)?;
    rows.into_iter()
        .map(|id| Ok(FileId::from_bytes(exactly_32(&id)?)))
        .collect()
}

/// The held manifest of one file of `major`, from its held chunk rows (R31).
pub(crate) fn load_held_manifest(
    conn: &mut SqliteConnection,
    major: Major,
    file_id: FileId,
) -> Result<Option<Manifest>, ContentError> {
    let stored = i64::from(major.get());
    let rows: Vec<(Vec<u8>, i64)> = _connetto_held_content_chunks::table
        .filter(_connetto_held_content_chunks::major.eq(stored))
        .filter(_connetto_held_content_chunks::file_id.eq(file_id.as_bytes().to_vec()))
        .order(_connetto_held_content_chunks::ordinal.asc())
        .select((
            _connetto_held_content_chunks::hash,
            _connetto_held_content_chunks::len,
        ))
        .load(conn)?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut chunks = Vec::with_capacity(rows.len());
    for (hash, len) in rows {
        chunks.push(ChunkMeta {
            hash: ChunkHash::from_bytes(exactly_32(&hash)?),
            len: u64::try_from(len).map_err(|_| ContentError::Replica(negative_length()))?,
        });
    }
    Ok(Some(Manifest::new(file_id, chunks)))
}

/// Deletes one held file's rows once it is settled or lost (R31).
pub(crate) fn forget_held_file(
    conn: &mut SqliteConnection,
    major: Major,
    file_id: FileId,
) -> Result<(), diesel::result::Error> {
    let stored = i64::from(major.get());
    diesel::delete(
        _connetto_held_content_outbox::table
            .filter(_connetto_held_content_outbox::major.eq(stored))
            .filter(_connetto_held_content_outbox::file_id.eq(file_id.as_bytes().to_vec())),
    )
    .execute(conn)?;
    diesel::delete(
        _connetto_held_content_chunks::table
            .filter(_connetto_held_content_chunks::major.eq(stored))
            .filter(_connetto_held_content_chunks::file_id.eq(file_id.as_bytes().to_vec())),
    )
    .execute(conn)
    .map(|_| ())
}

/// Deletes a manifest's chunk rows and its outboard row.
pub(crate) fn drop_manifest(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<(), diesel::result::Error> {
    let id = file_id.as_bytes().to_vec();
    diesel::delete(_connetto_content_chunks::table)
        .filter(_connetto_content_chunks::file_id.eq(&id))
        .execute(conn)?;
    diesel::delete(_connetto_content_outboard::table)
        .filter(_connetto_content_outboard::file_id.eq(&id))
        .execute(conn)
        .map(|_| ())
}

/// Names the store object holding a file's outboard, replacing any earlier one.
pub(crate) fn put_outboard(
    conn: &mut SqliteConnection,
    file_id: FileId,
    hash: &ChunkHash,
) -> Result<(), diesel::result::Error> {
    diesel::replace_into(_connetto_content_outboard::table)
        .values((
            _connetto_content_outboard::file_id.eq(file_id.as_bytes().to_vec()),
            _connetto_content_outboard::hash.eq(hash.as_bytes().to_vec()),
        ))
        .execute(conn)
        .map(|_| ())
}

/// The store object holding a file's outboard, or `None` when none is named.
pub(crate) fn outboard_hash(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<Option<ChunkHash>, ContentError> {
    let hash: Option<Vec<u8>> = _connetto_content_outboard::table
        .filter(_connetto_content_outboard::file_id.eq(file_id.as_bytes().to_vec()))
        .select(_connetto_content_outboard::hash)
        .first(conn)
        .optional()?;
    hash.map(|hash| Ok(ChunkHash::from_bytes(exactly_32(&hash)?)))
        .transpose()
}

/// Every file this device holds a manifest for.
pub(crate) fn all_manifests(conn: &mut SqliteConnection) -> Result<Vec<FileId>, ContentError> {
    let rows: Vec<Vec<u8>> = _connetto_content_chunks::table
        .select(_connetto_content_chunks::file_id)
        .distinct()
        .load(conn)?;
    rows.into_iter()
        .map(|id| Ok(FileId::from_bytes(exactly_32(&id)?)))
        .collect()
}

/// The state of a copy held in custody and not marked leaving.
pub(crate) const HELD: &str = "held";

/// The state of a copy above the count, marked leaving (R79 decision 15).
#[cfg(feature = "peer")]
pub(crate) const LEAVING: &str = "leaving";

/// The state of a copy marked leaving under storage pressure (R79 decision
/// 16).
#[cfg(feature = "peer")]
pub(crate) const PRESSED: &str = "pressed";

/// Takes `file_id` into custody for `author`'s row, credited to `owner`,
/// `None` authors for a copy a `lost` state returned or one taken over
/// after its row settled. A file already in custody keeps its record.
pub(crate) fn enter_custody(
    conn: &mut SqliteConnection,
    file_id: FileId,
    author: Option<&[u8]>,
    owner: Option<rosetta_uuid::Uuid>,
) -> Result<(), diesel::result::Error> {
    diesel::insert_or_ignore_into(_connetto_content_custody::table)
        .values((
            _connetto_content_custody::file_id.eq(file_id.as_bytes().to_vec()),
            _connetto_content_custody::author_key.eq(author),
            _connetto_content_custody::owner.eq(owner),
            _connetto_content_custody::state.eq(HELD),
        ))
        .execute(conn)
        .map(|_| ())
}

/// The account a carried upload of custody copy `file_id` credits, `None`
/// when the copy is not in custody or names none.
#[cfg(feature = "peer")]
pub(crate) fn custody_owner(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<Option<rosetta_uuid::Uuid>, diesel::result::Error> {
    Ok(_connetto_content_custody::table
        .filter(_connetto_content_custody::file_id.eq(file_id.as_bytes().to_vec()))
        .select(_connetto_content_custody::owner)
        .first::<Option<rosetta_uuid::Uuid>>(conn)
        .optional()?
        .flatten())
}

/// Releases `file_id` from custody, which leaves its bytes ordinary cache,
/// and cancels its carried upload when one waits (R79 decision 17).
pub(crate) fn leave_custody(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<(), diesel::result::Error> {
    diesel::delete(_connetto_content_outbox::table)
        .filter(_connetto_content_outbox::file_id.eq(file_id.as_bytes().to_vec()))
        .filter(_connetto_content_outbox::carried_for.is_not_null())
        .execute(conn)?;
    diesel::delete(_connetto_content_custody::table)
        .filter(_connetto_content_custody::file_id.eq(file_id.as_bytes().to_vec()))
        .execute(conn)
        .map(|_| ())
}

/// Records `now` as when this device learned `file_id`'s row settled, unless
/// it already knew.
#[cfg(feature = "peer")]
pub(crate) fn custody_settled(
    conn: &mut SqliteConnection,
    file_id: FileId,
    now: i64,
) -> Result<(), diesel::result::Error> {
    diesel::update(_connetto_content_custody::table)
        .filter(_connetto_content_custody::file_id.eq(file_id.as_bytes().to_vec()))
        .filter(_connetto_content_custody::settled_seen_at.is_null())
        .set(_connetto_content_custody::settled_seen_at.eq(now))
        .execute(conn)
        .map(|_| ())
}

/// Sets the state of `file_id`'s custody copy, [`HELD`], [`LEAVING`] or
/// [`PRESSED`].
#[cfg(feature = "peer")]
pub(crate) fn set_custody_state(
    conn: &mut SqliteConnection,
    file_id: FileId,
    state: &str,
) -> Result<(), diesel::result::Error> {
    diesel::update(_connetto_content_custody::table)
        .filter(_connetto_content_custody::file_id.eq(file_id.as_bytes().to_vec()))
        .set(_connetto_content_custody::state.eq(state))
        .execute(conn)
        .map(|_| ())
}

/// Where a custody copy's upload stands (R79 decision 17).
#[cfg(feature = "peer")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Upload {
    /// No upload of the file is queued here.
    None,
    /// An upload of the file waits in the outbox, the copy in C5.
    Queued,
    /// The upload was refused permanently and waits for the application.
    Refused,
    /// This device's upload committed, the copy in C5 until the state column
    /// reads `available`.
    Committed,
}

#[cfg(feature = "peer")]
impl Upload {
    /// Whether the copy is in C5, where the upload decides and placement
    /// leaves it be.
    pub(crate) fn decides(self) -> bool {
        matches!(self, Self::Queued | Self::Committed)
    }
}

/// One custody copy as the media driver reads it.
#[cfg(feature = "peer")]
#[derive(Clone)]
pub(crate) struct CustodyRow {
    pub(crate) file_id: FileId,
    /// [`HELD`], [`LEAVING`] or [`PRESSED`].
    pub(crate) state: String,
    /// The file's size in bytes.
    pub(crate) size: u64,
    /// The key id of the provisional row's author, `None` for a copy a
    /// `lost` state returned or one taken over after its row settled.
    pub(crate) author: Option<Vec<u8>>,
    /// The account a carried upload credits, `None` when not yet known.
    pub(crate) owner: Option<rosetta_uuid::Uuid>,
    /// When this device learned the row settled, in Unix seconds.
    pub(crate) settled_seen_at: Option<i64>,
    /// Where the copy's upload stands.
    pub(crate) upload: Upload,
}

#[cfg(feature = "peer")]
impl CustodyRow {
    /// Whether the copy is marked leaving, as surplus or under pressure.
    pub(crate) fn leaving(&self) -> bool {
        self.state != HELD
    }
}

/// Every custody copy with its state, size, author, owner, settling and
/// upload.
#[cfg(feature = "peer")]
pub(crate) fn custody_states(conn: &mut SqliteConnection) -> Result<Vec<CustodyRow>, ContentError> {
    type Stored = (
        Vec<u8>,
        String,
        Option<Vec<u8>>,
        Option<rosetta_uuid::Uuid>,
        Option<i64>,
        bool,
    );
    let rows: Vec<Stored> = _connetto_content_custody::table
        .select((
            _connetto_content_custody::file_id,
            _connetto_content_custody::state,
            _connetto_content_custody::author_key,
            _connetto_content_custody::owner,
            _connetto_content_custody::settled_seen_at,
            _connetto_content_custody::uploaded,
        ))
        .load(conn)?;
    rows.into_iter()
        .map(|(id, state, author, owner, settled_seen_at, uploaded)| {
            let file_id = FileId::from_bytes(exactly_32(&id)?);
            let queued: Option<Option<String>> = _connetto_content_outbox::table
                .filter(_connetto_content_outbox::file_id.eq(id))
                .select(_connetto_content_outbox::refused)
                .first(conn)
                .optional()?;
            let upload = match queued {
                Some(None) => Upload::Queued,
                Some(Some(_)) => Upload::Refused,
                None if uploaded => Upload::Committed,
                None => Upload::None,
            };
            Ok(CustodyRow {
                file_id,
                state,
                size: manifest_size(conn, file_id)?,
                author,
                owner,
                settled_seen_at,
                upload,
            })
        })
        .collect()
}

/// Queues the upload of custody copy `file_id` credited to `owner` (R79
/// decision 17). A file already queued keeps its entry.
#[cfg(feature = "peer")]
pub(crate) fn enqueue_carried(
    conn: &mut SqliteConnection,
    file_id: FileId,
    owner: rosetta_uuid::Uuid,
) -> Result<(), diesel::result::Error> {
    diesel::insert_or_ignore_into(_connetto_content_outbox::table)
        .values((
            _connetto_content_outbox::file_id.eq(file_id.as_bytes().to_vec()),
            _connetto_content_outbox::carried_for.eq(owner),
        ))
        .execute(conn)
        .map(|_| ())
}

/// The size in bytes of the file `file_id`'s held manifest names, 0 for none.
#[cfg(feature = "peer")]
pub(crate) fn manifest_size(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<u64, diesel::result::Error> {
    let lens: Vec<i64> = _connetto_content_chunks::table
        .filter(_connetto_content_chunks::file_id.eq(file_id.as_bytes().to_vec()))
        .select(_connetto_content_chunks::len)
        .load(conn)?;
    Ok(lens
        .into_iter()
        .map(|len| u64::try_from(len).unwrap_or(0))
        .sum())
}

/// Every file this device holds in custody.
#[cfg(feature = "peer")]
pub(crate) fn custody(conn: &mut SqliteConnection) -> Result<Vec<FileId>, ContentError> {
    let rows: Vec<Vec<u8>> = _connetto_content_custody::table
        .select(_connetto_content_custody::file_id)
        .load(conn)?;
    rows.into_iter()
        .map(|id| Ok(FileId::from_bytes(exactly_32(&id)?)))
        .collect()
}

/// The bytes of every file held in custody, a chunk two of them share
/// counted for each.
#[cfg(feature = "peer")]
pub(crate) fn custody_bytes(conn: &mut SqliteConnection) -> Result<u64, ContentError> {
    let lens: Vec<i64> =
        _connetto_content_chunks::table
            .filter(_connetto_content_chunks::file_id.eq_any(
                _connetto_content_custody::table.select(_connetto_content_custody::file_id),
            ))
            .select(_connetto_content_chunks::len)
            .load(conn)?;
    Ok(lens
        .into_iter()
        .map(|len| u64::try_from(len).unwrap_or(0))
        .sum())
}

/// One custody record as the device archive carries it.
pub(crate) struct ArchivedCustody {
    pub(crate) file_id: FileId,
    pub(crate) custody: crate::archive::Custody,
}

/// Every custody record with what the device archive keeps of it, in
/// identity order (R79 decision 18).
pub(crate) fn custody_records(
    conn: &mut SqliteConnection,
) -> Result<Vec<ArchivedCustody>, ContentError> {
    type Stored = (
        Vec<u8>,
        Option<Vec<u8>>,
        Option<rosetta_uuid::Uuid>,
        Option<i64>,
    );
    let rows: Vec<Stored> = _connetto_content_custody::table
        .order(_connetto_content_custody::file_id.asc())
        .select((
            _connetto_content_custody::file_id,
            _connetto_content_custody::author_key,
            _connetto_content_custody::owner,
            _connetto_content_custody::settled_seen_at,
        ))
        .load(conn)?;
    rows.into_iter()
        .map(|(id, author, owner, settled_seen_at)| {
            Ok(ArchivedCustody {
                file_id: FileId::from_bytes(exactly_32(&id)?),
                custody: crate::archive::Custody {
                    author_key: author.as_deref().map(exactly_32).transpose()?,
                    owner,
                    settled_seen_at,
                },
            })
        })
        .collect()
}

/// Restores an archived custody record held, in C2, with its author, owner
/// and settling. A file already in custody keeps its record.
pub(crate) fn restore_custody(
    conn: &mut SqliteConnection,
    file_id: FileId,
    author: Option<&[u8]>,
    owner: Option<rosetta_uuid::Uuid>,
    settled_seen_at: Option<i64>,
) -> Result<(), diesel::result::Error> {
    diesel::insert_or_ignore_into(_connetto_content_custody::table)
        .values((
            _connetto_content_custody::file_id.eq(file_id.as_bytes().to_vec()),
            _connetto_content_custody::author_key.eq(author),
            _connetto_content_custody::owner.eq(owner),
            _connetto_content_custody::state.eq(HELD),
            _connetto_content_custody::settled_seen_at.eq(settled_seen_at),
        ))
        .execute(conn)
        .map(|_| ())
}

/// Whether this device learned the row of custody copy `file_id` settled.
#[cfg(feature = "peer")]
pub(crate) fn seen_settled(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<bool, diesel::result::Error> {
    _connetto_content_custody::table
        .filter(_connetto_content_custody::file_id.eq(file_id.as_bytes().to_vec()))
        .filter(_connetto_content_custody::settled_seen_at.is_not_null())
        .count()
        .get_result::<i64>(conn)
        .map(|n| n > 0)
}

/// Every chunk hash some manifest still names.
///
/// The set a sweep keeps. Asking the replica what is referenced, rather than
/// asking which of a candidate list is not, is what lets the sweep also see
/// chunks no manifest ever named: a staging call whose transaction failed
/// leaves files on disk that no released-hash list would ever mention.
pub(crate) fn referenced_hashes(
    conn: &mut SqliteConnection,
) -> Result<HashSet<ChunkHash>, ContentError> {
    // Held files' chunks live in the held tables, and their bytes must stay
    // until the drain settles them, so the sweep keeps those hashes too.
    let mut rows: Vec<Vec<u8>> = _connetto_content_chunks::table
        .select(_connetto_content_chunks::hash)
        .distinct()
        .load(conn)?;
    rows.extend(
        _connetto_held_content_chunks::table
            .select(_connetto_held_content_chunks::hash)
            .distinct()
            .load(conn)?,
    );
    rows.extend(
        _connetto_content_outboard::table
            .select(_connetto_content_outboard::hash)
            .load(conn)?,
    );
    rows.into_iter()
        .map(|hash| Ok(ChunkHash::from_bytes(exactly_32(&hash)?)))
        .collect()
}

/// Records that this device holds a file the server lost and should upload it again.
pub(crate) fn enqueue_heal(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<(), diesel::result::Error> {
    diesel::insert_or_ignore_into(_connetto_content_outbox::table)
        .values((
            _connetto_content_outbox::file_id.eq(file_id.as_bytes().to_vec()),
            _connetto_content_outbox::heal.eq(true),
        ))
        .execute(conn)
        .map(|_| ())
}

/// Every heal entry in the outbox.
pub(crate) fn heal_entries(conn: &mut SqliteConnection) -> Result<Vec<FileId>, ContentError> {
    let rows: Vec<Vec<u8>> = _connetto_content_outbox::table
        .filter(_connetto_content_outbox::heal.eq(true))
        .select(_connetto_content_outbox::file_id)
        .load(conn)?;
    rows.into_iter()
        .map(|id| Ok(FileId::from_bytes(exactly_32(&id)?)))
        .collect()
}

/// Whether this file's outbox entry is one this device authored, neither a
/// heal nor a carried upload.
pub(crate) fn is_authored(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<bool, diesel::result::Error> {
    _connetto_content_outbox::table
        .filter(_connetto_content_outbox::file_id.eq(file_id.as_bytes().to_vec()))
        .filter(_connetto_content_outbox::heal.eq(false))
        .filter(_connetto_content_outbox::carried_for.is_null())
        .count()
        .get_result::<i64>(conn)
        .map(|n| n > 0)
}

/// The account this file's queued upload credits, `None` for an upload
/// under this device's own account (R79 decision 17).
pub(crate) fn carried_for(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<Option<rosetta_uuid::Uuid>, diesel::result::Error> {
    Ok(_connetto_content_outbox::table
        .filter(_connetto_content_outbox::file_id.eq(file_id.as_bytes().to_vec()))
        .select(_connetto_content_outbox::carried_for)
        .first::<Option<rosetta_uuid::Uuid>>(conn)
        .optional()?
        .flatten())
}

/// A file still waiting for upload and not refused.
pub(crate) struct Sendable {
    /// The account its upload credits, `None` for this device's own.
    pub(crate) carried_for: Option<rosetta_uuid::Uuid>,
}

/// The file's entry when it is still sendable, `None` when it is no longer
/// queued or was refused since (R79 decision 17).
pub(crate) fn sendable_entry(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<Option<Sendable>, diesel::result::Error> {
    Ok(_connetto_content_outbox::table
        .filter(_connetto_content_outbox::file_id.eq(file_id.as_bytes().to_vec()))
        .filter(_connetto_content_outbox::refused.is_null())
        .select(_connetto_content_outbox::carried_for)
        .first::<Option<rosetta_uuid::Uuid>>(conn)
        .optional()?
        .map(|carried_for| Sendable { carried_for }))
}

/// Records that a file is authored here and not yet uploaded, turning a queued heal or carried upload of it authored.
pub(crate) fn enqueue(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<(), diesel::result::Error> {
    diesel::insert_into(_connetto_content_outbox::table)
        .values(_connetto_content_outbox::file_id.eq(file_id.as_bytes().to_vec()))
        .on_conflict(_connetto_content_outbox::file_id)
        .do_update()
        .set((
            _connetto_content_outbox::heal.eq(false),
            _connetto_content_outbox::carried_for.eq::<Option<rosetta_uuid::Uuid>>(None),
        ))
        .execute(conn)
        .map(|_| ())
}

/// Retires an outbox entry, whether the upload succeeded or gave up.
pub(crate) fn dequeue(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<(), diesel::result::Error> {
    diesel::delete(_connetto_content_outbox::table)
        .filter(_connetto_content_outbox::file_id.eq(file_id.as_bytes().to_vec()))
        .execute(conn)
        .map(|_| ())
}

/// Retires the outbox entry of a file whose upload committed, a custody
/// copy of it then waiting for the state column (R79 decision 17).
pub(crate) fn upload_committed(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<(), diesel::result::Error> {
    conn.transaction(|conn| {
        diesel::update(_connetto_content_custody::table)
            .filter(_connetto_content_custody::file_id.eq(file_id.as_bytes().to_vec()))
            .set(_connetto_content_custody::uploaded.eq(true))
            .execute(conn)?;
        dequeue(conn, file_id)
    })
}

/// Records that a file's unsent bytes were unreadable, so the loss survives a restart.
pub(crate) fn record_retired(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<(), diesel::result::Error> {
    diesel::insert_or_ignore_into(_connetto_content_retired::table)
        .values(_connetto_content_retired::file_id.eq(file_id.as_bytes().to_vec()))
        .execute(conn)
        .map(|_| ())
}

/// Every file whose loss the application has not acknowledged.
pub(crate) fn retired(conn: &mut SqliteConnection) -> Result<Vec<FileId>, ContentError> {
    let rows: Vec<Vec<u8>> = _connetto_content_retired::table
        .order(_connetto_content_retired::file_id.asc())
        .select(_connetto_content_retired::file_id)
        .load(conn)?;
    rows.into_iter()
        .map(|id| Ok(FileId::from_bytes(exactly_32(&id)?)))
        .collect()
}

/// Drops one acknowledged loss.
pub(crate) fn forget_retired(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<(), diesel::result::Error> {
    diesel::delete(_connetto_content_retired::table)
        .filter(_connetto_content_retired::file_id.eq(file_id.as_bytes().to_vec()))
        .execute(conn)
        .map(|_| ())
}

/// Every authored file awaiting upload, oldest identity first for a stable walk order.
pub(crate) fn outbox(conn: &mut SqliteConnection) -> Result<Vec<FileId>, ContentError> {
    let rows: Vec<Vec<u8>> = _connetto_content_outbox::table
        .filter(_connetto_content_outbox::heal.eq(false))
        .filter(_connetto_content_outbox::carried_for.is_null())
        .order(_connetto_content_outbox::file_id.asc())
        .select(_connetto_content_outbox::file_id)
        .load(conn)?;
    rows.into_iter()
        .map(|id| Ok(FileId::from_bytes(exactly_32(&id)?)))
        .collect()
}

/// Number of authored files waiting for upload.
pub(crate) fn outbox_count(conn: &mut SqliteConnection) -> Result<u64, ContentError> {
    let count = _connetto_content_outbox::table
        .filter(_connetto_content_outbox::heal.eq(false))
        .filter(_connetto_content_outbox::carried_for.is_null())
        .count()
        .get_result::<i64>(conn)?;
    Ok(u64::try_from(count).expect("SQLite COUNT is non-negative"))
}

/// Number of files waiting for upload that have not been marked as permanently refused.
pub(crate) fn sendable_count(conn: &mut SqliteConnection) -> Result<u64, ContentError> {
    let count = _connetto_content_outbox::table
        .count()
        .filter(_connetto_content_outbox::refused.is_null())
        .get_result::<i64>(conn)?;
    Ok(u64::try_from(count).expect("SQLite COUNT is non-negative"))
}

/// Marks an outbox entry as permanently refused, recording the detail.
///
/// The entry stays in the outbox and is counted by `outbox` and
/// `outbox_count`, but `sendable` excludes it until `clear_refusal` clears
/// the mark.
///
/// # Errors
///
/// [`diesel::result::Error`] when the update cannot be written.
pub(crate) fn refuse(
    conn: &mut SqliteConnection,
    file_id: FileId,
    detail: &str,
) -> Result<(), diesel::result::Error> {
    diesel::update(_connetto_content_outbox::table)
        .filter(_connetto_content_outbox::file_id.eq(file_id.as_bytes().to_vec()))
        .set(_connetto_content_outbox::refused.eq(detail))
        .execute(conn)
        .map(|_| ())
}

/// Clears the refusal mark on one outbox entry so the next walk attempts it.
///
/// # Errors
///
/// [`diesel::result::Error`] when the update cannot be written.
pub(crate) fn clear_refusal(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<(), diesel::result::Error> {
    diesel::update(_connetto_content_outbox::table)
        .filter(_connetto_content_outbox::file_id.eq(file_id.as_bytes().to_vec()))
        .set(_connetto_content_outbox::refused.eq::<Option<String>>(None))
        .execute(conn)
        .map(|_| ())
}

/// Outbox entries that have not been marked as permanently refused, in
/// identity order.
///
/// This is the candidate list the upload driver walks: refused entries wait
/// for an explicit retry and are never re-attempted on their own.
///
/// # Errors
///
/// [`ContentError::Replica`] when the outbox cannot be read.
pub(crate) fn sendable(conn: &mut SqliteConnection) -> Result<Vec<FileId>, ContentError> {
    let rows: Vec<Vec<u8>> = _connetto_content_outbox::table
        .order(_connetto_content_outbox::file_id.asc())
        .filter(_connetto_content_outbox::refused.is_null())
        .select(_connetto_content_outbox::file_id)
        .load(conn)?;
    rows.into_iter()
        .map(|id| Ok(FileId::from_bytes(exactly_32(&id)?)))
        .collect()
}

/// Every refused outbox entry with its permanent refusal detail, in identity order.
///
/// # Errors
///
/// [`ContentError::Replica`] when the outbox cannot be read.
pub(crate) fn refusals(conn: &mut SqliteConnection) -> Result<Vec<(FileId, String)>, ContentError> {
    let rows: Vec<(Vec<u8>, Option<String>)> = _connetto_content_outbox::table
        .order(_connetto_content_outbox::file_id.asc())
        .filter(_connetto_content_outbox::refused.is_not_null())
        .select((
            _connetto_content_outbox::file_id,
            _connetto_content_outbox::refused,
        ))
        .load(conn)?;
    rows.into_iter()
        .map(|(id, detail)| {
            let file_id = FileId::from_bytes(exactly_32(&id)?);
            let detail = detail.ok_or_else(|| {
                diesel::result::Error::DeserializationError(
                    "refused column was null after IS NOT NULL filter".into(),
                )
            })?;
            Ok((file_id, detail))
        })
        .collect()
}

/// Whether this file is still awaiting upload.
pub(crate) fn is_unsent(
    conn: &mut SqliteConnection,
    file_id: FileId,
) -> Result<bool, diesel::result::Error> {
    _connetto_content_outbox::table
        .filter(_connetto_content_outbox::file_id.eq(file_id.as_bytes().to_vec()))
        .count()
        .get_result::<i64>(conn)
        .map(|n| n > 0)
}

/// Whether any manifest, held or not, or any outboard still names this chunk.
pub(crate) fn hash_is_referenced(
    conn: &mut SqliteConnection,
    hash: &ChunkHash,
) -> Result<bool, diesel::result::Error> {
    let bytes = hash.as_bytes().to_vec();
    let live = _connetto_content_chunks::table
        .filter(_connetto_content_chunks::hash.eq(bytes.clone()))
        .count()
        .get_result::<i64>(conn)?;
    let held = _connetto_held_content_chunks::table
        .filter(_connetto_held_content_chunks::hash.eq(bytes.clone()))
        .count()
        .get_result::<i64>(conn)?;
    let outboards = _connetto_content_outboard::table
        .filter(_connetto_content_outboard::hash.eq(bytes))
        .count()
        .get_result::<i64>(conn)?;
    Ok(live > 0 || held > 0 || outboards > 0)
}

/// Creates or replaces a pin under `name`.
pub(crate) fn put_pin(
    conn: &mut SqliteConnection,
    name: &str,
    query: &str,
    file_id_column: &str,
) -> Result<(), diesel::result::Error> {
    diesel::replace_into(_connetto_content_pins::table)
        .values((
            _connetto_content_pins::name.eq(name),
            _connetto_content_pins::query.eq(query),
            _connetto_content_pins::file_id_column.eq(file_id_column),
        ))
        .execute(conn)
        .map(|_| ())
}

/// Ends the pin under `name`. Unknown names are a no-op.
pub(crate) fn drop_pin(
    conn: &mut SqliteConnection,
    name: &str,
) -> Result<(), diesel::result::Error> {
    diesel::delete(_connetto_content_pins::table)
        .filter(_connetto_content_pins::name.eq(name))
        .execute(conn)
        .map(|_| ())
}

/// Every pin as name, query and file-id column, in name order.
pub(crate) fn pins(
    conn: &mut SqliteConnection,
) -> Result<Vec<(String, String, String)>, diesel::result::Error> {
    _connetto_content_pins::table
        .order(_connetto_content_pins::name.asc())
        .select((
            _connetto_content_pins::name,
            _connetto_content_pins::query,
            _connetto_content_pins::file_id_column,
        ))
        .load(conn)
}

/// Rejects a hash column that is not 32 bytes wide.
fn exactly_32(bytes: &[u8]) -> Result<[u8; 32], ContentError> {
    <[u8; 32]>::try_from(bytes).map_err(|_| {
        ContentError::Replica(diesel::result::Error::DeserializationError(
            format!("a content hash column holds {} bytes, not 32", bytes.len()).into(),
        ))
    })
}

/// The error a negative stored chunk length produces.
fn negative_length() -> diesel::result::Error {
    diesel::result::Error::DeserializationError("a chunk length column is negative".into())
}
