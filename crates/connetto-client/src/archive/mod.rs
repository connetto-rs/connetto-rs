//! Device archives carry zstd-compressed SQLite change records plus optional opaque attachments.
//!
//! The archive is unencrypted and must be protected like the data itself.

pub(crate) mod rows;
pub(crate) mod zip;

use connetto_core::Major;

use crate::ClientError;

/// How much of the device an export carries.
///
/// An import restores only what the server does not have, so the two values
/// differ in whether the cache of server rows rides along (R56 decision 11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExportScope {
    /// Every row the device holds: the synced replica and the device-private
    /// tier. The default, so an export stays a copy of the device.
    #[default]
    Everything,
    /// Only what an import restores: the device-private tier and the writes
    /// that never reached the server. As small as the thing it is for.
    Unsynced,
}

impl ExportScope {
    /// The manifest spelling.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Everything => "everything",
            Self::Unsynced => "unsynced",
        }
    }
}

/// The archive format name.
const FORMAT: &str = "connetto-local-data";
const VERSION: u32 = 9;
const MANIFEST: &str = "manifest.json";
const SYNCED_ROWS: &str = "synced.patchset";
const LOCAL_ROWS: &str = "device-private.patchset";
const PENDING: &str = "pending.changesets";
const HELD_OVERLAYS: &str = "held-overlays.patchset";
/// The stored peer entries a build that exchanges with peers carries.
const PEER_ENTRIES: &str = "_connetto_peer_entry";
/// The per-author peer cursors a build that exchanges with peers carries.
const PEER_CURSORS: &str = "_connetto_peer_cursor";
/// Human-readable description of the entry encodings.
const NOTE: &str = "rows are zstd SQLite change records. Attachments declare their encoding";
/// The most one attachment may ask a device to hold on disk, and in memory
/// while its own entry is written or read.
pub const MAX_ATTACHMENT_BYTES: u64 = 256 * 1024 * 1024;
/// The most every attachment together may ask a device to hold on disk.
///
/// Nothing bounds an archive's total size, because neither direction holds
/// one.
pub const MAX_ATTACHMENTS_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// An opaque file another client layer carries in the device archive, named
/// and sized rather than held.
///
/// The bytes travel through the archive one entry at a time, so an attachment
/// is a declaration on the way out, written with
/// [`LocalDataExport::write_attachment`](crate::LocalDataExport::write_attachment),
/// and a name on the way in, read with
/// [`ImportPlan::read_attachment`](crate::ImportPlan::read_attachment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArchiveAttachment {
    path: String,
    byte_len: u64,
}

impl ArchiveAttachment {
    /// Declares a safe raw archive entry of `byte_len` bytes.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when `path` is unsafe or reserved by the archive format.
    pub fn new(path: impl Into<String>, byte_len: u64) -> Result<Self, ClientError> {
        let path = path.into();
        zip::validate_attachment_path(&path, ClientError::Export)?;
        Ok(Self { path, byte_len })
    }

    /// The entry's relative archive path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// How many bytes the entry carries.
    #[must_use]
    pub const fn byte_len(&self) -> u64 {
        self.byte_len
    }

    /// Constructs a pre-validated declaration directly, for use by the zip reader.
    const fn from_raw(path: String, byte_len: u64) -> Self {
        Self { path, byte_len }
    }
}

/// One archive about to be written.
#[derive(Debug)]
pub(crate) struct Archive<'a> {
    /// How much of the device it carries.
    pub(crate) scope: ExportScope,
    /// The schema it was made under.
    pub(crate) fingerprint: String,
    /// The application schema major it was made under, absent for a build
    /// declaring none.
    pub(crate) major: Option<Major>,
    /// The account it was made under, absent when the deployment names no
    /// caller.
    pub(crate) account: Option<rosetta_uuid::Uuid>,
    /// The synced replica's rows, absent under [`ExportScope::Unsynced`].
    pub(crate) synced_rows: Option<Vec<u8>>,
    /// The device-private tier's rows, absent when no tier is attached.
    pub(crate) local_rows: Option<Vec<u8>>,
    /// Unconfirmed writes in causal append order.
    pub(crate) pending: Vec<ArchivedEntry>,
    /// Dropped frontiers in each original writer's sequence space.
    pub(crate) derived_marks: Vec<(connetto_core::messages::WriterRef, u64)>,
    /// Acknowledged overlay rows and their original ownership tags.
    pub(crate) held_overlays: Vec<u8>,
    /// The stored peer entries in their position order, carried by a build
    /// that exchanges with peers (R77 decision 16).
    pub(crate) peer_entries: Vec<ArchivedPeerEntry>,
    /// The per-author peer cursors, carried by a build that exchanges with
    /// peers (R77 decision 16).
    pub(crate) peer_cursors: Vec<ArchivedPeerCursor>,
    /// Opaque files supplied by an optional client layer.
    pub(crate) attachments: &'a [ArchiveAttachment],
}

/// One queued write an archive carries, named by the writer and the sequence
/// it was the writer's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArchivedEntry {
    /// The writer the write was queued under.
    pub(crate) writer: connetto_core::messages::WriterRef,
    /// The write's sequence in that writer's queue.
    pub(crate) seq: u64,
    /// The write's chain hash.
    pub(crate) hash: [u8; 32],
    /// The application schema major the write was captured under (R31).
    pub(crate) major: Option<Major>,
    /// The captured changeset.
    pub(crate) changeset: Vec<u8>,
    /// The provisional derived changeset, empty when no effects remain.
    pub(crate) derived: Vec<u8>,
    /// The entry's shared overlay rows and ownership tags.
    pub(crate) overlay: Vec<u8>,
    /// The exact local backing changeset, absent when upload bytes apply locally.
    pub(crate) local_changeset: Option<Vec<u8>>,
    /// The secret the queue's number writer was issued under, so an import
    /// names that number to the server (R70 decision 22).
    pub(crate) secret: Option<connetto_core::messages::WriterSecret>,
    /// The writer and sequence the write was first made under, present when
    /// the write was carried to a fresh writer or restored by an earlier
    /// import.
    pub(crate) provenance: Option<connetto_core::messages::Provenance>,
}

/// One held peer entry an archive carries, as the store holds it (R77
/// decision 16, R78 decision 20), the entries travelling in their position
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArchivedPeerEntry {
    /// The author's key id.
    pub(crate) author: Vec<u8>,
    /// The author's queue sequence.
    pub(crate) seq: i64,
    /// What the entry is held as, the stored value of a
    /// `connetto_client::peer::HeldState`.
    pub(crate) state: i64,
    /// The major the entry was captured under.
    pub(crate) major: i64,
    /// The entry's original writer and sequence as stored, `MessagePack`.
    pub(crate) origin: Option<Vec<u8>>,
    /// The hash of the entry's body, its manifest row's digest.
    pub(crate) digest: [u8; 32],
    /// The entry's body, as stored, absent for a digest-only entry.
    pub(crate) changeset: Option<Vec<u8>>,
    /// The author's certificate account.
    pub(crate) account: rosetta_uuid::Uuid,
    /// The author's certificate bot list, absent when it carried none.
    pub(crate) bot_list: Option<String>,
    /// The wall clock the entry was received at, in seconds.
    pub(crate) received_at: i64,
}

/// One per-author peer cursor an archive carries (R77 decision 16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ArchivedPeerCursor {
    /// The author's key id.
    pub(crate) author: Vec<u8>,
    /// The author's certificate account.
    pub(crate) account: rosetta_uuid::Uuid,
    /// The last verified sequence.
    pub(crate) seq: i64,
    /// The chain hash at it.
    pub(crate) head: [u8; 32],
    /// The author's last verified signed offer, as stored.
    pub(crate) offer: Vec<u8>,
    /// When the author's certificate ends, in Unix seconds (R78 decision
    /// 17).
    pub(crate) expires_at: i64,
}

/// What an import reads out of an archive.
///
/// The synced replica's rows are named rather than carried: an import never
/// restores the server's own copy (R56 decision 1), so decompressing the
/// largest entry in the file to discard it would be the one avoidable cost on
/// this path.
#[derive(Debug)]
pub(crate) struct Incoming {
    /// How much of the device the file carries.
    pub(crate) scope: ExportScope,
    /// The schema it was made under.
    pub(crate) fingerprint: String,
    /// The application schema major it was made under.
    pub(crate) major: Option<Major>,
    /// The account it was made under.
    pub(crate) account: Option<rosetta_uuid::Uuid>,
    /// Whether it carries the synced replica's rows at all.
    pub(crate) synced_present: bool,
    /// The device-private tier's rows.
    pub(crate) local_rows: Option<Vec<u8>>,
    /// Unconfirmed writes in causal append order.
    pub(crate) pending: Vec<ArchivedEntry>,
    /// Dropped frontiers in each original writer's sequence space.
    pub(crate) derived_marks: Vec<(connetto_core::messages::WriterRef, u64)>,
    /// Acknowledged overlay rows and their original ownership tags.
    pub(crate) held_overlays: Vec<u8>,
    /// The stored peer entries in their position order, absent from an
    /// archive made by a build that exchanges with no peers.
    pub(crate) peer_entries: Vec<ArchivedPeerEntry>,
    /// The per-author peer cursors, absent from an archive made by a build
    /// that exchanges with no peers.
    #[cfg_attr(
        not(feature = "peer"),
        expect(
            dead_code,
            reason = "a build without peer tables counts the entries and reads no cursors"
        )
    )]
    pub(crate) peer_cursors: Vec<ArchivedPeerCursor>,
    /// Opaque files supplied by optional client layers.
    pub(crate) attachments: Vec<ArchiveAttachment>,
}

/// One value of a row.
///
/// Typed, never a text rendering of the value: a blob or a string holding a
/// `NUL` cannot survive one, which is the mistake `R26` made and had to undo.
pub type Cell = sqlite_diff_rs::Value<String, Vec<u8>>;

/// One row an import would overwrite: the key it is keyed by, this device's
/// version and the file's.
#[derive(Debug, Clone, PartialEq)]
pub struct Collision {
    /// The table it belongs to.
    pub table: String,
    /// Its primary-key values, in key order.
    pub key: Vec<Cell>,
    /// The column names, in table order, for both versions below.
    pub columns: Vec<String>,
    /// The version on this device.
    pub mine: Vec<Cell>,
    /// The version in the file.
    pub theirs: Vec<Cell>,
}

/// One column whose value differs between the two versions of a row.
#[derive(Debug, Clone, PartialEq)]
pub struct Difference {
    /// The column's name.
    pub column: String,
    /// This device's value.
    pub mine: Cell,
    /// The file's value.
    pub theirs: Cell,
}

impl Collision {
    /// The columns whose values differ, so an application has something to
    /// show without writing a comparison of its own.
    ///
    /// A convenience rather than the answer: an application that wants to
    /// present the pair its own way reads `mine` and `theirs` directly.
    #[must_use]
    pub fn differences(&self) -> Vec<Difference> {
        self.columns
            .iter()
            .enumerate()
            .filter_map(|(at, column)| {
                let mine = self.mine.get(at)?;
                let theirs = self.theirs.get(at)?;
                (mine != theirs).then(|| Difference {
                    column: column.clone(),
                    mine: mine.clone(),
                    theirs: theirs.clone(),
                })
            })
            .collect()
    }
}

/// Which version of a clashing row an import keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keep {
    /// What this device already holds.
    Mine,
    /// What the file carries. The default, because an import exists to bring
    /// data back.
    TheFile,
}

/// The answers an application gives to a plan's collisions.
///
/// A blanket rule with per-row exceptions, so a person facing hundreds of
/// clashes is not asked hundreds of questions and one who cares about a
/// particular row still decides it (R56 decision 3b).
pub struct ImportChoices {
    blanket: Keep,
    per_row: std::collections::HashMap<usize, Keep>,
}

impl ImportChoices {
    /// Take the file's version of every clashing row.
    #[must_use]
    pub fn keeping_the_file() -> Self {
        Self {
            blanket: Keep::TheFile,
            per_row: std::collections::HashMap::new(),
        }
    }

    /// Keep this device's version of every clashing row.
    #[must_use]
    pub fn keeping_mine() -> Self {
        Self {
            blanket: Keep::Mine,
            per_row: std::collections::HashMap::new(),
        }
    }

    /// Answer one clash by its index in [`ImportPlan::collisions`], overriding
    /// the blanket rule.
    #[must_use]
    pub fn keep(mut self, collision: usize, keep: Keep) -> Self {
        self.per_row.insert(collision, keep);
        self
    }

    /// The answer for one planned row.
    pub(crate) fn answer(&self, collision: Option<usize>) -> Keep {
        match collision {
            None => Keep::TheFile,
            Some(at) => self.per_row.get(&at).copied().unwrap_or(self.blanket),
        }
    }
}

/// One device-only row the file carries, and the clash it would cause.
#[derive(Debug)]
pub(crate) struct PlannedRow {
    pub(crate) table: String,
    pub(crate) columns: Vec<String>,
    pub(crate) key_columns: Vec<String>,
    pub(crate) values: Vec<Cell>,
    pub(crate) collision: Option<usize>,
}

/// A checked archive, still open, and what applying it would overwrite.
///
/// Nothing has been written when this exists, because every refusal the rows
/// and the manifest can raise happened while it was built, and the collisions
/// are reported before anything is overwritten, which is the shape the logout
/// protocol already has (R56 decision 3).
///
/// The plan holds the source open, because the attachments it names are read
/// from it one at a time rather than carried.
#[must_use = "pass this plan and an ImportChoices to apply_import. Dropping it leaves the import incomplete"]
pub struct ImportPlan<R> {
    pub(crate) archive: Incoming,
    pub(crate) rows: Vec<PlannedRow>,
    pub(crate) collisions: Vec<Collision>,
    pub(crate) reader: zip::read::ArchiveReader<R>,
}

impl<R> core::fmt::Debug for ImportPlan<R> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("ImportPlan")
            .field("archive", &self.archive)
            .field("rows", &self.rows)
            .field("collisions", &self.collisions)
            .finish_non_exhaustive()
    }
}

impl<R> ImportPlan<R> {
    /// The rows this import would overwrite, each with both versions.
    #[must_use]
    pub fn collisions(&self) -> &[Collision] {
        &self.collisions
    }

    /// How many device-only rows the file carries.
    #[must_use]
    pub fn device_only_rows(&self) -> usize {
        self.rows.len()
    }

    /// How many writes that never reached the server the file carries.
    #[must_use]
    pub fn queued_writes(&self) -> usize {
        self.archive.pending.len()
    }

    /// How many stored peer entries the file carries and this import leaves
    /// out, `0` for a build that exchanges with peers, which re-applies
    /// them. The rows arrive on this device once the server holds them.
    #[must_use]
    pub fn peer_entries_left_out(&self) -> usize {
        #[cfg(feature = "peer")]
        {
            0
        }
        #[cfg(not(feature = "peer"))]
        {
            self.archive.peer_entries.len()
        }
    }

    /// The opaque files optional client layers supplied, each named and sized.
    #[must_use]
    pub fn attachments(&self) -> &[ArchiveAttachment] {
        &self.archive.attachments
    }

    /// How much of the device the file was written with.
    #[must_use]
    pub const fn scope(&self) -> ExportScope {
        self.archive.scope
    }

    /// Whether the file also carries the cache of rows the server holds, which
    /// an import never restores: the server sends those again, and writing them
    /// back would have them deleted without warning at the next refresh.
    ///
    /// Worth saying to a person who exported everything and is told that two
    /// rows came back.
    #[must_use]
    pub const fn carries_the_server_cache(&self) -> bool {
        self.archive.synced_present
    }
}

impl<R: std::io::Read + std::io::Seek> ImportPlan<R> {
    /// Reads one attachment the plan names into `into`, replacing its contents.
    ///
    /// The caller owns the buffer, so a walk over every attachment holds one
    /// of them at a time.
    ///
    /// # Errors
    ///
    /// [`ClientError::Import`] when the archive carries no attachment at
    /// `path`, or when the entry does not read back at its declared length.
    pub fn read_attachment(&mut self, path: &str, into: &mut Vec<u8>) -> Result<(), ClientError> {
        self.reader.read_attachment(path, into)
    }
}

/// What an import did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ImportOutcome {
    /// Device-only rows written.
    pub rows_restored: usize,
    /// Clashing rows left as this device had them.
    pub rows_kept: usize,
    /// Writes put back in the queue, each also applied locally.
    pub writes_restored: usize,
}

fn zip_error(error: impl core::fmt::Display) -> ClientError {
    ClientError::Export(format!("writing the zip archive: {error}"))
}

fn read_error(error: impl core::fmt::Display) -> ClientError {
    ClientError::Import(format!("reading the archive: {error}"))
}

pub(crate) use rows::{fingerprint, index_rows, read_rows, schema_columns, write_row};
pub(crate) use zip::read::open;
pub use zip::write::LocalDataExport;
pub(crate) use zip::write::start;
