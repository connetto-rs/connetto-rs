//! Retention-bounded, commit-ordered oplog and the reconnect catchup decision.
//!
//! The oplog is an ordered log of [`ChangeRecord`]s keyed by their commit position.
//! On reconnect the server replays the records a client missed instead of
//! re-snapshotting, falling back to a full snapshot only when the client's
//! resume position has fallen outside the retained window. Deletes are kept as
//! tombstones so they replay too.
//!
//! [`Oplog`] is the seam, shaped like
//! [`SnapshotSource`](crate::session::SnapshotSource): an async, `Send + Sync`
//! trait. [`InMemoryOplog`] is the ring-buffer test double. [`PgOplog`] is the
//! production target, a Postgres table, so the log survives a restart and a
//! promoted standby carries it with every other table (`06-reconnect.md`).
//!
//! # Pruning policy
//!
//! `06-reconnect.md` contradicts itself: line 69 prunes unconditionally on the
//! retention window with no per-client cursor tracking, while the Notes at line
//! 173 say never prune tombstones older than the oldest client cursor. This
//! crate resolves the conflict in favor of line 69: pruning is unconditional on
//! the window, and a client whose resume LSN has fallen behind the window gets a
//! [`FullResyncRequired`](connetto_core::messages::FullResyncRequired) instead of
//! a partial replay. It is simpler, needs no cross-client bookkeeping, and is the
//! stated default.
//!
//! # Retention window
//!
//! [`OplogConfig`] bounds the log by entry count, age and stored bytes,
//! whichever is hit first (default one million entries, 72 hours or 1 GiB).
//! All three are configurable per deployment, and the log names the bound
//! that prunes whenever it changes.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use subql::backend::CdcEvent;
use subql::{
    ClockHandle, EventKind, PgChangeEvent, PgCommit, PgCommitPosition, PgLsn, PgXid, StdClock,
};

use crate::fence::{Unseen, UnseenIds};

/// Default retention age: 72 hours (`06-reconnect.md` line 69).
const DEFAULT_MAX_AGE: Duration = Duration::from_hours(72);
/// Default retention count: one million entries (`06-reconnect.md` line 69).
const DEFAULT_MAX_ENTRIES: usize = 1_000_000;
/// Default retention size: 1 GiB of stored entries, a starting point with no measurement behind it.
const DEFAULT_MAX_BYTES: u64 = 1 << 30;
/// How many recorded commits pass between two truncations of the transaction index.
const XID_TRUNCATION_PERIOD: u64 = 1024;

/// Retention window for an [`Oplog`]: entries outside any bound are pruned,
/// whichever bound is hit first.
#[derive(Debug, Clone)]
pub struct OplogConfig {
    /// Maximum number of retained entries. The oldest are dropped first.
    entries: usize,
    /// Maximum age of a retained entry, measured against the oplog's clock.
    age: Duration,
    /// Maximum total of the retained entries' [`ChangeRecord::stored_bytes`].
    bytes: u64,
}

impl Default for OplogConfig {
    fn default() -> Self {
        Self {
            entries: DEFAULT_MAX_ENTRIES,
            age: DEFAULT_MAX_AGE,
            bytes: DEFAULT_MAX_BYTES,
        }
    }
}

impl OplogConfig {
    /// Returns the defaults.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the maximum number of retained entries.
    #[must_use]
    pub const fn with_max_entries(mut self, max_entries: usize) -> Self {
        self.entries = max_entries;
        self
    }

    /// Sets the maximum age of a retained entry.
    #[must_use]
    pub const fn with_max_age(mut self, max_age: Duration) -> Self {
        self.age = max_age;
        self
    }

    /// Sets the most bytes the retained entries may store together, each
    /// counted as its [`ChangeRecord::stored_bytes`].
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: u64) -> Self {
        self.bytes = max_bytes;
        self
    }
}

/// The retention bound that dropped an entry from the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetentionBound {
    Age,
    Entries,
    Bytes,
}

impl RetentionBound {
    const fn name(self) -> &'static str {
        match self {
            Self::Age => "age",
            Self::Entries => "entries",
            Self::Bytes => "bytes",
        }
    }
}

/// How many entries one prune dropped under each bound.
#[derive(Debug, Default)]
struct Pruned {
    age: u64,
    entries: u64,
    bytes: u64,
}

impl Pruned {
    /// The bound that pruned, the first of age, entry count and bytes that dropped anything.
    const fn bound(&self) -> Option<RetentionBound> {
        if self.age > 0 {
            Some(RetentionBound::Age)
        } else if self.entries > 0 {
            Some(RetentionBound::Entries)
        } else if self.bytes > 0 {
            Some(RetentionBound::Bytes)
        } else {
            None
        }
    }

    const fn total(&self) -> u64 {
        self.age
            .saturating_add(self.entries)
            .saturating_add(self.bytes)
    }

    /// Log this prune, naming its bound at info level when another bound pruned the time before, since extra full resyncs look like a client defect and are a retention setting.
    fn report(&self, last: &mut Option<RetentionBound>, config: &OplogConfig) {
        let Some(bound) = self.bound() else {
            return;
        };
        tracing::debug!(
            by_age = self.age,
            by_entries = self.entries,
            by_bytes = self.bytes,
            "the oplog pruned its oldest entries"
        );
        if *last != Some(bound) {
            tracing::info!(
                bound = bound.name(),
                max_entries = config.entries,
                max_age_secs = config.age.as_secs(),
                max_bytes = config.bytes,
                "the oplog started pruning by another bound"
            );
            *last = Some(bound);
        }
    }
}

/// Counts what a serializer writes without keeping it.
struct ByteCount(u64);

impl std::io::Write for ByteCount {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(len_bytes(buf.len()));
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `len` as a byte count, saturating where `usize` is wider than `u64`.
fn len_bytes(len: usize) -> u64 {
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// One change retained in the oplog, keyed by its commit position.
///
/// The [`PgChangeEvent`] is what catchup matches and asks the visibility
/// question about, and `payload` is the compressed patch built once when the
/// change was dispatched, which catchup sends as it is. The table name and
/// primary-key bytes are resolved once at append time (they need the catalog,
/// which the oplog impls do not carry) so the auth read filter on the catchup
/// path has them without a second catalog pass.
#[derive(Debug, Clone)]
pub struct ChangeRecord {
    table: String,
    pk: Vec<u8>,
    event: PgChangeEvent,
    payload: Option<Vec<u8>>,
    /// Whether this record marks a table serving again after a refusal.
    refused: bool,
    rules: bool,
}

impl ChangeRecord {
    /// Build a record from its resolved parts.
    ///
    /// `event` must be a row DML event (Insert, Update, Delete, or Truncate);
    /// the dispatch path only appends such events, since a non-row event never
    /// reaches a successful dispatch. [`op`](Self::op) and
    /// [`is_tombstone`](Self::is_tombstone) rely on that invariant. `payload`
    /// is the event's compressed patch, the bytes the live path sends.
    #[must_use]
    pub fn new(
        table: impl Into<String>,
        pk: Vec<u8>,
        event: PgChangeEvent,
        payload: Vec<u8>,
    ) -> Self {
        Self {
            table: table.into(),
            pk,
            event,
            payload: Some(payload),
            refused: false,
            rules: false,
        }
    }

    /// Build the record an event keeps when the event holds a value the
    /// replica cannot store, the event and no payload, so a catchup can match
    /// the event and refuse the subscriptions the event would have sent.
    #[must_use]
    pub fn marker(table: impl Into<String>, pk: Vec<u8>, event: PgChangeEvent) -> Self {
        Self {
            table: table.into(),
            pk,
            event,
            payload: None,
            refused: false,
            rules: false,
        }
    }

    /// Build the record a table serving again after a drift refusal leaves
    /// at `position`, so a catchup from any earlier cursor resyncs the table
    /// (R107 decision 11).
    ///
    /// The event is the table's truncate, which names the table the way a
    /// truncate does, and the record carries no payload.
    #[must_use]
    pub fn refusal(table: impl Into<String>, position: PgCommitPosition) -> Self {
        let table = table.into();
        let change = subql::ChangeEvent::truncate(
            vec![Arc::from(table.as_str())],
            false,
            false,
            pg_walstream::Lsn::new(position.commit_lsn().0),
        );
        Self {
            table,
            pk: Vec::new(),
            event: PgChangeEvent::new(change, position),
            payload: None,
            refused: true,
            rules: false,
        }
    }

    /// Whether this record marks a table serving again after a refusal.
    #[must_use]
    pub const fn is_refusal(&self) -> bool {
        self.refused
    }

    /// Build a record requiring authorization replacement for `table`.
    #[must_use]
    pub fn rules(table: impl Into<String>, position: PgCommitPosition) -> Self {
        let mut record = Self::refusal(table, position);
        record.refused = false;
        record.rules = true;
        record
    }

    /// Whether this record marks changed authorization rules.
    #[must_use]
    pub const fn is_rules(&self) -> bool {
        self.rules
    }

    /// The change's commit position, the oplog key. The wire cursor is this
    /// value stamped with the timeline it was read on ([`crate::timeline`]).
    #[must_use]
    pub const fn position(&self) -> PgCommitPosition {
        self.event.position()
    }

    /// The table the change touched.
    #[must_use]
    pub fn table(&self) -> &str {
        &self.table
    }

    /// Stable primary-key bytes for the auth read filter.
    #[must_use]
    pub fn pk(&self) -> &[u8] {
        &self.pk
    }

    /// The retained CDC event, replayed on catchup.
    #[must_use]
    pub const fn event(&self) -> &PgChangeEvent {
        &self.event
    }

    /// The event's compressed patch, built once when it was dispatched, or
    /// `None` on a marker record kept for an event the replica cannot store.
    #[must_use]
    pub fn payload(&self) -> Option<&[u8]> {
        self.payload.as_deref()
    }

    /// The bytes this record counts against the log's byte bound, what the
    /// Postgres oplog stores for it: the event encoded as JSON, the patch, the
    /// primary key and the table name.
    ///
    /// # Panics
    ///
    /// Never in practice: a change event's fields all encode as JSON, so the
    /// one failure `serde_json` reports cannot happen.
    #[must_use]
    pub fn stored_bytes(&self) -> u64 {
        let mut event = ByteCount(0);
        serde_json::to_writer(&mut event, self.event.change())
            .expect("a change event's fields all encode as JSON");
        event
            .0
            .saturating_add(len_bytes(self.payload.as_ref().map_or(0, Vec::len)))
            .saturating_add(len_bytes(self.pk.len()))
            .saturating_add(len_bytes(self.table.len()))
    }

    /// Whether this record is a delete tombstone.
    #[must_use]
    pub fn is_tombstone(&self) -> bool {
        matches!(self.event.kind(), EventKind::Delete)
    }

    /// The change verb, for the Postgres oplog `op` column.
    #[must_use]
    pub fn op(&self) -> ChangeOp {
        if self.refused {
            return ChangeOp::Refused;
        }
        if self.rules {
            return ChangeOp::Rules;
        }
        ChangeOp::from(self.event.kind())
    }
}

/// The verb a retained change carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeOp {
    /// The row was created.
    Insert,
    /// The row's values were replaced.
    Update,
    /// The row was removed.
    Delete,
    /// The whole table was emptied.
    Truncate,
    /// The table serves again after a drift refusal, so every cursor before
    /// this record resyncs it.
    Refused,
    /// The table's authorization rules changed.
    Rules,
}

impl ChangeOp {
    /// The label this verb carries in Postgres, and the one the enum type
    /// declares.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Insert => "insert",
            Self::Update => "update",
            Self::Delete => "delete",
            Self::Truncate => "truncate",
            Self::Refused => "refused",
            Self::Rules => "rules",
        }
    }
}

impl From<EventKind> for ChangeOp {
    fn from(kind: EventKind) -> Self {
        match kind {
            EventKind::Insert => Self::Insert,
            EventKind::Update => Self::Update,
            EventKind::Delete => Self::Delete,
            EventKind::Truncate => Self::Truncate,
        }
    }
}

impl From<ChangeOp> for connetto_schema_sync::public_connetto_change_op::ConnettoChangeOp {
    fn from(operation: ChangeOp) -> Self {
        match operation {
            ChangeOp::Insert => Self::Insert,
            ChangeOp::Update => Self::Update,
            ChangeOp::Delete => Self::Delete,
            ChangeOp::Truncate => Self::Truncate,
            ChangeOp::Refused => Self::Refused,
            ChangeOp::Rules => Self::Rules,
        }
    }
}

/// A retention-bounded, commit-ordered log whose catch-up read futures are `Send`.
#[expect(
    async_fn_in_trait,
    reason = "only reads used by the shared catch-up worker require `Send` futures"
)]
pub trait Oplog: Send + Sync {
    /// Oplog-source error.
    type Error: core::fmt::Debug + core::fmt::Display + Send + Sync + 'static;

    /// Whether a read that failed with `err` may succeed if made again, as when the database cut the connection.
    fn is_transient(err: &Self::Error) -> bool {
        let _ = err;
        false
    }

    /// Append one record, then drop whatever the retention window no longer
    /// covers. Pruning is not a separate seam: an external caller would race
    /// the append it belongs to. A record at a position already appended is
    /// ignored, since a source resuming after a failed dispatch delivers it again.
    /// The record is borrowed, so a caller whose append failed retries with it.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store write failure.
    async fn append(&self, record: &ChangeRecord) -> Result<(), Self::Error>;

    /// Records strictly after `after`, in commit order.
    ///
    /// The client already applied `after`, so catchup replays everything past it,
    /// the rest of `after`'s own transaction included.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store read failure.
    fn entries_since(
        &self,
        after: PgCommitPosition,
    ) -> impl Future<Output = Result<Vec<ChangeRecord>, Self::Error>> + Send;

    /// At most `limit` records strictly after `after` and at or below `upto`, in commit order.
    ///
    /// The catch-up walk reads the gap a page at a time, so a wave holds one
    /// page in memory rather than the whole gap. The default serves the page
    /// from [`entries_since`](Self::entries_since), and a backend that can
    /// bound the read itself overrides it.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store read failure.
    fn entries_page(
        &self,
        after: PgCommitPosition,
        upto: PgCommitPosition,
        limit: usize,
    ) -> impl Future<Output = Result<Vec<ChangeRecord>, Self::Error>> + Send {
        async move {
            let mut records = self.entries_since(after).await?;
            records.retain(|record| record.position() <= upto);
            records.truncate(limit);
            Ok(records)
        }
    }

    /// Records of the transactions `unseen` names, in commit order, for the changes a snapshot missed.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store read failure.
    fn entries_of(
        &self,
        unseen: &Unseen,
    ) -> impl Future<Output = Result<Vec<ChangeRecord>, Self::Error>> + Send;

    /// The recorded transactions among those `unseen` names that committed at or before `through`, with the index's horizon.
    ///
    /// A snapshot cursor's fence names the transactions its read could not see, and this is what proves none of their rows left the window (`06-reconnect.md`).
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store read failure.
    fn commits_of(
        &self,
        unseen: &UnseenIds,
        through: PgLsn,
    ) -> impl Future<Output = Result<Commits, Self::Error>> + Send;

    /// The earliest retained position, or `None` when the log holds no entries.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store read failure.
    fn min_position(
        &self,
    ) -> impl Future<Output = Result<Option<PgCommitPosition>, Self::Error>> + Send;

    /// The server's current watermark: the latest position ever appended. It
    /// does not decrease when the window prunes, so it names the server's live
    /// position. `None` when nothing has been appended.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store read failure.
    async fn current_position(&self) -> Result<Option<PgCommitPosition>, Self::Error>;

    /// Remember `commit` as the last transaction the change feed delivered in full,
    /// unless a later one is already recorded.
    ///
    /// Its `end_lsn` is where the replication slot resumes once the commit is
    /// acknowledged, so it is recorded before the acknowledgement, and a slot past
    /// it on the next connect names changes this log never received.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store write failure.
    async fn record_commit(&self, commit: PgCommit) -> Result<(), Self::Error>;

    /// The last commit [`record_commit`](Self::record_commit) kept, `None` before the first.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store read failure.
    async fn last_commit(&self) -> Result<Option<PgCommit>, Self::Error>;

    /// Drop every record at or before `through`, because continuity across it can no
    /// longer be proven.
    ///
    /// This is retention with a different trigger, not a new concept: the log
    /// is a bounded window that already deletes what it no longer covers, and a
    /// gap in the feed means it no longer covers anything before the point the
    /// feed resumed. Forgetting is what makes [`catchup_decision`] tell the
    /// truth afterwards, with no second thing to consult and nothing to keep in
    /// step (R32).
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store write failure.
    async fn forget_through(&self, through: PgCommitPosition) -> Result<(), Self::Error>;

    /// Remember that `table` is refused, so the process that next serves it
    /// resyncs every cursor older than its return (R107).
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store write failure.
    async fn record_refusal(&self, table: &str) -> Result<(), Self::Error>;

    /// The tables a refusal left refused, by the names the catalog stores.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store read failure.
    async fn refusals(&self) -> Result<Vec<String>, Self::Error>;

    /// Serve `tables` again: append one [`ChangeRecord::refusal`] each at the
    /// position the change stream resumes from, then forget their refusals.
    ///
    /// A log that never recorded a commit gets no record, since every resume
    /// from it resyncs.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store write failure.
    async fn readmit(&self, tables: &[String]) -> Result<(), Self::Error>;

    /// The persisted fingerprint of each table's translated rules.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store read failure.
    async fn rules_fingerprints(&self) -> Result<BTreeMap<String, String>, Self::Error>;

    /// Append one [`ChangeRecord::rules`] for each of `tables` at the position
    /// the change stream resumes from, and upsert `fingerprints`, in one step.
    ///
    /// # Errors
    ///
    /// Implementation-defined: a backing-store write failure.
    async fn record_rules(
        &self,
        tables: &[String],
        fingerprints: &BTreeMap<String, String>,
    ) -> Result<(), Self::Error>;
}

/// Where the records of tables serving again go: ahead of the commit the
/// change stream resumes after, one ordinal each, so they sort after every
/// record already held and before every row the stream appends.
fn readmission_records(last_commit: Option<PgCommit>, tables: &[String]) -> Vec<ChangeRecord> {
    let Some(last_commit) = last_commit else {
        return Vec::new();
    };
    (0_u64..)
        .zip(tables)
        .map(|(ordinal, table)| {
            ChangeRecord::refusal(
                table.clone(),
                PgCommitPosition::new(last_commit.end_lsn(), PgXid::INVALID, ordinal),
            )
        })
        .collect()
}

/// Decide whether a client resuming from `resume` can catch up from the
/// oplog, given its `min` (earliest retained) and `current` (watermark).
///
/// `true` replays the gap; `false` forces a full resync. The rule:
///
/// * A resume at the origin (never synced) always resyncs.
/// * A non-empty log replays when `resume >= min`: everything the client is
///   missing (positions after `resume`) is then retained. The check is
///   deliberately conservative at the exact boundary, favoring a full resync
///   over a replay it cannot prove complete.
/// * An empty log resyncs, whichever kind of empty it is. Nothing in it can
///   prove the client has everything, and a log that has recorded nothing is
///   most often a process that has just started rather than a world in which
///   nothing happened. Reading it the other way lost data on every restart,
///   silently, because the shipped binary keeps the log in memory (R32).
#[must_use]
pub fn catchup_decision(
    resume: PgCommitPosition,
    min: Option<PgCommitPosition>,
    current: Option<PgCommitPosition>,
) -> CatchupDecision {
    if resume.commit_lsn() == PgLsn(0) {
        return CatchupDecision::FullResync;
    }
    match (min, current) {
        // Non-empty log: replay when the client sits at or after the oldest
        // retained entry, so nothing it is missing has been pruned.
        (Some(min), _) => {
            if resume >= min {
                CatchupDecision::Catchup
            } else {
                CatchupDecision::FullResync
            }
        }
        // Empty either way: nothing retained can prove the client is current,
        // so it resyncs.
        (None, _) => CatchupDecision::FullResync,
    }
}

/// Outcome of [`catchup_decision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CatchupDecision {
    /// Replay the oplog gap since the client's resume position.
    Catchup,
    /// The resume position is outside the retained window: send a full snapshot.
    FullResync,
}

/// What the log still knows about some transactions, by full transaction id.
///
/// The log records every transaction whose rows it appended, and forgets the oldest ones in id order behind a horizon that only advances, the way Postgres truncates its commit log behind `oldestClogXid`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Commits {
    /// Every recorded transaction from this id on is still known, `None` while none was forgotten.
    pub horizon: Option<u64>,
    /// The asked-for transactions the log recorded, with the commit position of each.
    pub commits: Vec<(u64, PgLsn)>,
}

impl Commits {
    /// Whether rows of any transaction `unseen` names may have left a window whose oldest entry is `min`.
    ///
    /// An id below the horizon is unknown and counts as gone, and so does the whole range from `unseen.from` when the horizon passed it. A known transaction is gone once its first row, ordinal 1 as the change stream numbers them, precedes `min`.
    #[must_use]
    pub fn may_have_dropped(&self, unseen: &UnseenIds, min: PgCommitPosition) -> bool {
        let forgotten = self.horizon.is_some_and(|horizon| {
            unseen.from < horizon || unseen.running.iter().any(|&xid| xid < horizon)
        });
        forgotten
            || self.commits.iter().any(|&(xid, commit_lsn)| {
                (xid >= unseen.from || unseen.running.contains(&xid))
                    && PgCommitPosition::new(commit_lsn, low_xid(xid), 1) < min
            })
    }
}

/// The 32 bits of `xid` a change carries.
fn low_xid(xid: u64) -> PgXid {
    PgXid(u32::try_from(xid & u64::from(u32::MAX)).unwrap_or_default())
}

/// The full id whose low 32 bits are `xid`, the one nearest `near`.
fn widen_xid(near: u64, xid: PgXid) -> u64 {
    let back = low_xid(near).0.wrapping_sub(xid.0);
    if back < 1 << 31
        && let Some(widened) = near.checked_sub(u64::from(back))
    {
        widened
    } else {
        near.saturating_add(u64::from(xid.0.wrapping_sub(low_xid(near).0)))
    }
}

/// One retained entry plus the clock reading taken when it was appended.
struct Entry {
    appended_micros: u64,
    /// The entry's [`ChangeRecord::stored_bytes`], counted once at append.
    bytes: u64,
    record: ChangeRecord,
}

/// Mutable interior of an [`InMemoryOplog`].
struct Inner {
    /// Entries in commit order (equivalently, ascending append time).
    entries: VecDeque<Entry>,
    /// Latest position ever appended. Monotone: never lowered by pruning.
    max_position: Option<PgCommitPosition>,
    /// The last commit recorded, the one ending furthest along the log.
    last_commit: Option<PgCommit>,
    /// Each recorded transaction's commit position, by full id.
    xids: BTreeMap<u64, PgLsn>,
    /// Every recorded transaction from this id on is in `xids`.
    horizon: Option<u64>,
    /// The newest full id recorded, the reference a 32-bit id widens against.
    newest_xid: u64,
    /// Commits recorded since `xids` was last truncated.
    since_truncation: u64,
    /// The total of every retained entry's bytes.
    bytes: u64,
    /// The bound that pruned last, so the log names a bound only when it takes over.
    pruning_by: Option<RetentionBound>,
    /// The tables a refusal left refused.
    refused: BTreeSet<String>,
    rules_fingerprints: BTreeMap<String, String>,
}

/// An in-memory ring-buffer [`Oplog`] for Docker-free tests and single-node use.
///
/// Guarded by a synchronous [`Mutex`]; no lock is ever held across an `.await`
/// because the operations do no async work. Age-based retention reads a
/// [`ClockHandle`] (a real clock by default, a
/// [`ManualClock`](subql::ManualClock) in tests that need deterministic aging).
pub struct InMemoryOplog {
    inner: Mutex<Inner>,
    config: OplogConfig,
    clock: ClockHandle,
}

impl InMemoryOplog {
    /// Build an oplog with the given retention window and a real clock.
    #[must_use]
    pub fn new(config: OplogConfig) -> Self {
        Self::with_clock(config, Arc::new(StdClock::new()))
    }

    /// Build an oplog with an explicit clock, for deterministic age tests.
    #[must_use]
    pub fn with_clock(config: OplogConfig, clock: ClockHandle) -> Self {
        Self {
            inner: Mutex::new(Inner {
                entries: VecDeque::new(),
                max_position: None,
                last_commit: None,
                xids: BTreeMap::new(),
                horizon: None,
                newest_xid: 0,
                since_truncation: 0,
                bytes: 0,
                pruning_by: None,
                refused: BTreeSet::new(),
                rules_fingerprints: BTreeMap::new(),
            }),
            config,
            clock,
        }
    }

    /// Drop entries outside the window. `now` is the current clock reading.
    fn prune_locked(&self, inner: &mut Inner, now: u64) {
        // `Duration::as_micros` is u128; saturate into u64 the same way
        // `StdClock` does, so an absurd configured age never wraps.
        let max_age_micros = u64::try_from(self.config.age.as_micros()).unwrap_or(u64::MAX);
        let mut pruned = Pruned::default();
        while let Some(front) = inner.entries.front() {
            let tally = if now.saturating_sub(front.appended_micros) > max_age_micros {
                &mut pruned.age
            } else if inner.entries.len() > self.config.entries {
                &mut pruned.entries
            } else if inner.bytes > self.config.bytes {
                &mut pruned.bytes
            } else {
                break;
            };
            *tally += 1;
            inner.bytes = inner.bytes.saturating_sub(front.bytes);
            inner.entries.pop_front();
        }
        inner.since_truncation += pruned.total();
        pruned.report(&mut inner.pruning_by, &self.config);
        if inner.since_truncation >= XID_TRUNCATION_PERIOD {
            inner.since_truncation = 0;
            Self::truncate_xids_locked(inner);
        }
    }

    /// Forget recorded transactions older than every one whose rows the log still holds, advancing the horizon first.
    fn truncate_xids_locked(inner: &mut Inner) {
        let Some(front) = inner.entries.front() else {
            return;
        };
        let oldest = front.record.position().commit_lsn();
        let Some(floor) = inner
            .xids
            .iter()
            .filter(|&(_, &commit_lsn)| commit_lsn >= oldest)
            .map(|(&xid, _)| xid)
            .min()
        else {
            return;
        };
        let horizon = inner.horizon.map_or(floor, |horizon| horizon.max(floor));
        inner.horizon = Some(horizon);
        inner.xids = inner.xids.split_off(&horizon);
    }
}

impl Default for InMemoryOplog {
    fn default() -> Self {
        Self::new(OplogConfig::default())
    }
}

impl Oplog for InMemoryOplog {
    type Error = Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn append(&self, record: &ChangeRecord) -> Result<(), Infallible> {
        let now = self.clock.now_micros();
        let bytes = record.stored_bytes();
        let mut inner = self.inner.lock();
        let position = record.position();
        // Positions arrive in commit order, so one at or before the latest was appended already.
        if inner.max_position.is_some_and(|latest| position <= latest) {
            return Ok(());
        }
        inner.max_position = Some(position);
        inner.bytes = inner.bytes.saturating_add(bytes);
        inner.entries.push_back(Entry {
            appended_micros: now,
            bytes,
            record: record.clone(),
        });
        self.prune_locked(&mut inner, now);
        Ok(())
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn entries_since(
        &self,
        after: PgCommitPosition,
    ) -> Result<Vec<ChangeRecord>, Infallible> {
        let inner = self.inner.lock();
        Ok(inner
            .entries
            .iter()
            .filter(|entry| entry.record.position() > after)
            .map(|entry| entry.record.clone())
            .collect())
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn entries_page(
        &self,
        after: PgCommitPosition,
        upto: PgCommitPosition,
        limit: usize,
    ) -> Result<Vec<ChangeRecord>, Infallible> {
        let inner = self.inner.lock();
        let start = inner
            .entries
            .partition_point(|entry| entry.record.position() <= after);
        Ok(inner
            .entries
            .range(start..)
            .take_while(|entry| entry.record.position() <= upto)
            .take(limit)
            .map(|entry| entry.record.clone())
            .collect())
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn entries_of(&self, unseen: &Unseen) -> Result<Vec<ChangeRecord>, Infallible> {
        let inner = self.inner.lock();
        Ok(inner
            .entries
            .iter()
            .filter(|entry| unseen.contains(entry.record.position().xid()))
            .map(|entry| entry.record.clone())
            .collect())
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn min_position(&self) -> Result<Option<PgCommitPosition>, Infallible> {
        let inner = self.inner.lock();
        Ok(inner.entries.front().map(|entry| entry.record.position()))
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn current_position(&self) -> Result<Option<PgCommitPosition>, Infallible> {
        Ok(self.inner.lock().max_position)
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn record_commit(&self, commit: PgCommit) -> Result<(), Infallible> {
        let mut inner = self.inner.lock();
        if inner
            .last_commit
            .is_none_or(|last| last.end_lsn() < commit.end_lsn())
        {
            inner.last_commit = Some(commit);
        }
        // A boundary [`forget_through`](Oplog::forget_through) records carries no transaction.
        let xid = commit.position().xid();
        if xid != PgXid::INVALID {
            let full = widen_xid(inner.newest_xid, xid);
            inner.newest_xid = inner.newest_xid.max(full);
            inner.xids.insert(full, commit.position().commit_lsn());
        }
        Ok(())
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn commits_of(&self, unseen: &UnseenIds, through: PgLsn) -> Result<Commits, Infallible> {
        let inner = self.inner.lock();
        let running = unseen
            .running
            .iter()
            .filter(|&&xid| xid < unseen.from)
            .filter_map(|xid| inner.xids.get_key_value(xid));
        Ok(Commits {
            horizon: inner.horizon,
            commits: running
                .chain(inner.xids.range(unseen.from..))
                .filter(|&(_, &commit_lsn)| commit_lsn <= through)
                .map(|(&xid, &commit_lsn)| (xid, commit_lsn))
                .collect(),
        })
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn last_commit(&self) -> Result<Option<PgCommit>, Infallible> {
        Ok(self.inner.lock().last_commit)
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn forget_through(&self, through: PgCommitPosition) -> Result<(), Infallible> {
        let mut guard = self.inner.lock();
        let inner = &mut *guard;
        // Entries run in commit order, so the forgotten ones are a prefix.
        while let Some(front) = inner.entries.front() {
            if front.record.position() > through {
                break;
            }
            inner.bytes = inner.bytes.saturating_sub(front.bytes);
            inner.entries.pop_front();
        }
        Ok(())
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn record_refusal(&self, table: &str) -> Result<(), Infallible> {
        self.inner.lock().refused.insert(table.to_owned());
        Ok(())
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn refusals(&self) -> Result<Vec<String>, Infallible> {
        Ok(self.inner.lock().refused.iter().cloned().collect())
    }

    async fn readmit(&self, tables: &[String]) -> Result<(), Infallible> {
        let last_commit = self.inner.lock().last_commit;
        for record in readmission_records(last_commit, tables) {
            self.append(&record).await?;
        }
        let mut inner = self.inner.lock();
        for table in tables {
            inner.refused.remove(table);
        }
        Ok(())
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn rules_fingerprints(&self) -> Result<BTreeMap<String, String>, Infallible> {
        Ok(self.inner.lock().rules_fingerprints.clone())
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn record_rules(
        &self,
        tables: &[String],
        fingerprints: &BTreeMap<String, String>,
    ) -> Result<(), Infallible> {
        let mut inner = self.inner.lock();
        let now = self.clock.now_micros();
        if let Some(commit) = inner.last_commit {
            let first = inner
                .max_position
                .filter(|position| position.commit_lsn() == commit.end_lsn())
                .map_or(0, |position| position.ordinal() + 1);
            for (ordinal, table) in (first..).zip(tables) {
                let position = PgCommitPosition::new(commit.end_lsn(), PgXid::INVALID, ordinal);
                let record = ChangeRecord::rules(table, position);
                let bytes = record.stored_bytes();
                inner.max_position = Some(position);
                inner.bytes = inner.bytes.saturating_add(bytes);
                inner.entries.push_back(Entry {
                    appended_micros: now,
                    bytes,
                    record,
                });
            }
            self.prune_locked(&mut inner, now);
        }
        inner.rules_fingerprints.extend(fingerprints.clone());
        Ok(())
    }
}

pub(crate) use pg::write_commit;
pub use pg::{PgOplog, PgOplogError};

mod pg {
    use std::collections::BTreeMap;

    use connetto_schema_sync::public_connetto_change_op::ConnettoChangeOp;
    use connetto_schema_sync::{
        connetto_oplog_commits as commits, connetto_oplog_entries as entries,
        connetto_oplog_refusals as refusals, connetto_oplog_rules as rules,
    };
    use diesel::prelude::*;
    use diesel::sql_types::{Array, BigInt, Nullable};
    use diesel::{QueryableByName, sql_query};
    use diesel_async::pooled_connection::bb8::Pool;
    use diesel_async::{AsyncConnection, RunQueryDsl};
    use parking_lot::Mutex;
    use subql::{ChangeEvent, PgChangeEvent, PgCommit, PgCommitPosition, PgLsn, PgXid};

    use crate::capability::{ServiceRole, act_as};
    use crate::fence::{Unseen, UnseenIds};

    use super::{ChangeRecord, Oplog, OplogConfig, Pruned, RetentionBound};

    diesel::define_sql_function! {
        #[sql_name = "ROW"]
        fn position_record(commit_lsn: BigInt, xid: BigInt, ordinal: BigInt)
            -> diesel::sql_types::Record<(BigInt, BigInt, BigInt)>;
    }

    /// Failure surfaced by [`PgOplog`].
    #[derive(Debug, thiserror::Error)]
    pub enum PgOplogError {
        /// The connection pool could not hand out a connection.
        #[error("oplog pool error: {0}")]
        Pool(String),
        /// A query against the oplog failed.
        #[error(transparent)]
        Query(#[from] diesel::result::Error),
        /// A retained event could not be encoded or decoded.
        #[error("oplog event codec error: {0}")]
        Codec(#[from] serde_json::Error),
        /// A position part exceeded its signed column.
        #[error("oplog position part {0} is out of BIGINT range")]
        LsnRange(u64),
    }

    /// A PostgreSQL reconnect log scoped to one schema major.
    pub struct PgOplog {
        pool: Pool<diesel_async::AsyncPgConnection>,
        major: i64,
        config: OplogConfig,
        since_truncation: core::sync::atomic::AtomicU64,
        pruning_by: Mutex<Option<RetentionBound>>,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = entries)]
    struct OplogRow {
        commit_lsn: i64,
        xid: i64,
        ordinal: i64,
        table_name: String,
        pk: Vec<u8>,
        event: Vec<u8>,
        payload: Vec<u8>,
        op: ConnettoChangeOp,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = commits)]
    struct CommitRow {
        commit_lsn: i64,
        xid: i64,
        end_lsn: i64,
    }

    #[derive(QueryableByName)]
    struct XidRow {
        #[diesel(sql_type = Nullable<BigInt>)]
        xid: Option<i64>,
        #[diesel(sql_type = Nullable<BigInt>)]
        commit_lsn: Option<i64>,
        #[diesel(sql_type = Nullable<BigInt>)]
        horizon: Option<i64>,
    }

    /// Widen a position part into its signed column.
    fn part_to_i64(part: u64) -> Result<i64, PgOplogError> {
        i64::try_from(part).map_err(|_| PgOplogError::LsnRange(part))
    }

    /// The three columns storing a position.
    fn position_to_i64(position: PgCommitPosition) -> Result<(i64, i64, i64), PgOplogError> {
        Ok((
            part_to_i64(position.commit_lsn().0)?,
            i64::from(position.xid().0),
            part_to_i64(position.ordinal())?,
        ))
    }

    /// Decode a stored position.
    fn position_from_i64(commit_lsn: i64, xid: i64, ordinal: i64) -> PgCommitPosition {
        let part = |value: i64| u64::try_from(value).unwrap_or(0);
        PgCommitPosition::new(
            PgLsn(part(commit_lsn)),
            PgXid(u32::try_from(xid).unwrap_or(0)),
            part(ordinal),
        )
    }

    impl PgOplog {
        /// Build a reconnect log for `major`.
        #[must_use]
        pub fn new(
            pool: Pool<diesel_async::AsyncPgConnection>,
            major: u32,
            config: OplogConfig,
        ) -> Self {
            Self {
                pool,
                major: i64::from(major),
                config,
                since_truncation: core::sync::atomic::AtomicU64::new(0),
                pruning_by: Mutex::new(None),
            }
        }

        /// Create this major's partitions through the layer's provisioning function.
        ///
        /// # Errors
        ///
        /// Returns an error when the pool or provisioning fails.
        pub async fn provision_major(&self) -> Result<(), PgOplogError> {
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    // The provisioning function returns PostgreSQL `VOID`.
                    sql_query("SELECT connetto_oplog_add_major($1)")
                        .bind::<BigInt, _>(self.major)
                        .execute(connection)
                        .await?;
                    Ok(())
                })
                .await
        }

        /// Advance the transaction horizon and discard older indexed transactions atomically.
        async fn truncate_xids(&self) -> Result<(), PgOplogError> {
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection.transaction::<_, PgOplogError, _>(async |connection| {
                act_as(connection, ServiceRole::Log).await?;
                // The data-modifying CTE keeps the horizon and index atomic.
                sql_query(
                    "WITH floor AS (\
                         SELECT min(x.xid) AS xid FROM connetto_oplog_xids x \
                         WHERE x.major = $1 AND x.commit_lsn >= \
                             (SELECT min(commit_lsn) FROM connetto_oplog_entries WHERE major = $1)), \
                     moved AS (\
                         UPDATE connetto_oplog_commits \
                         SET xid_horizon = GREATEST(xid_horizon, (SELECT xid FROM floor)) \
                         WHERE major = $1 AND (SELECT xid FROM floor) IS NOT NULL RETURNING xid_horizon) \
                     DELETE FROM connetto_oplog_xids WHERE major = $1 AND xid < (SELECT xid_horizon FROM moved)"
                ).bind::<BigInt, _>(self.major).execute(connection).await?;
                Ok(())
            }).await
        }

        /// Decode a retained event or marker.
        fn record(row: OplogRow) -> Result<ChangeRecord, PgOplogError> {
            let position = position_from_i64(row.commit_lsn, row.xid, row.ordinal);
            if row.op == ConnettoChangeOp::Refused {
                return Ok(ChangeRecord::refusal(row.table_name, position));
            }
            if row.op == ConnettoChangeOp::Rules {
                return Ok(ChangeRecord::rules(row.table_name, position));
            }
            let change: ChangeEvent = serde_json::from_slice(&row.event)?;
            if row.payload.is_empty() {
                Ok(ChangeRecord::marker(
                    row.table_name,
                    row.pk,
                    PgChangeEvent::new(change, position),
                ))
            } else {
                Ok(ChangeRecord::new(
                    row.table_name,
                    row.pk,
                    PgChangeEvent::new(change, position),
                    row.payload,
                ))
            }
        }

        /// Read one end of the retained window.
        async fn end(&self, latest: bool) -> Result<Option<PgCommitPosition>, PgOplogError> {
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    let query = entries::table
                        .filter(entries::major.eq(self.major))
                        .select((entries::commit_lsn, entries::xid, entries::ordinal));
                    let position: Option<(i64, i64, i64)> = if latest {
                        query
                            .order((
                                entries::commit_lsn.desc(),
                                entries::xid.desc(),
                                entries::ordinal.desc(),
                            ))
                            .first(connection)
                            .await
                            .optional()?
                    } else {
                        query
                            .order((entries::commit_lsn, entries::xid, entries::ordinal))
                            .first(connection)
                            .await
                            .optional()?
                    };
                    Ok(position.map(|(commit_lsn, xid, ordinal)| {
                        position_from_i64(commit_lsn, xid, ordinal)
                    }))
                })
                .await
        }

        /// Prune this major to its configured retention bounds.
        async fn prune(&self) -> Result<(), PgOplogError> {
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            let tally = connection.transaction::<_, PgOplogError, _>(async |connection| {
                act_as(connection, ServiceRole::Log).await?;
                let keep = i64::try_from(self.config.entries).unwrap_or(i64::MAX);
                // Diesel cannot express a multi-column `IN` subquery.
                let by_count = sql_query(
                    "DELETE FROM connetto_oplog_entries WHERE major = $1 AND (commit_lsn, xid, ordinal) IN (\
                         SELECT commit_lsn, xid, ordinal FROM connetto_oplog_entries WHERE major = $1 \
                         ORDER BY commit_lsn DESC, xid DESC, ordinal DESC OFFSET $2)"
                ).bind::<BigInt, _>(self.major).bind::<BigInt, _>(keep).execute(connection).await?;
                let seconds = i64::try_from(self.config.age.as_secs()).unwrap_or(i64::MAX);
                let by_age = diesel::delete(entries::table.filter(entries::major.eq(self.major))
                    .filter(entries::appended_at.lt(diesel::dsl::sql::<diesel::dsl::SqlTypeOf<entries::appended_at>>(
                        "now() - make_interval(secs => ").bind::<BigInt, _>(seconds).sql(")"))))
                    .execute(connection).await?;
                let budget = i64::try_from(self.config.bytes).unwrap_or(i64::MAX);
                // The running byte total requires a window function.
                let by_bytes = sql_query(
                    "DELETE FROM connetto_oplog_entries WHERE major = $1 AND (commit_lsn, xid, ordinal) IN (\
                         SELECT commit_lsn, xid, ordinal FROM (\
                             SELECT commit_lsn, xid, ordinal, SUM(octet_length(event) \
                                 + octet_length(payload) + octet_length(pk) + octet_length(table_name)) \
                                 OVER (ORDER BY commit_lsn DESC, xid DESC, ordinal DESC) AS kept \
                             FROM connetto_oplog_entries WHERE major = $1) AS newest_first \
                         WHERE kept > $2)"
                ).bind::<BigInt, _>(self.major).bind::<BigInt, _>(budget).execute(connection).await?;
                let count = |rows: usize| u64::try_from(rows).unwrap_or(u64::MAX);
                Ok(Pruned { age: count(by_age), entries: count(by_count), bytes: count(by_bytes) })
            }).await?;
            drop(connection);
            tally.report(&mut self.pruning_by.lock(), &self.config);
            let pruned = tally.total();
            if pruned != 0 {
                let since = self
                    .since_truncation
                    .fetch_add(pruned, core::sync::atomic::Ordering::Relaxed)
                    .saturating_add(pruned);
                if since >= super::XID_TRUNCATION_PERIOD {
                    self.since_truncation
                        .store(0, core::sync::atomic::Ordering::Relaxed);
                    self.truncate_xids().await?;
                }
            }
            Ok(())
        }
    }

    /// Convert a pool failure to the store error.
    fn pool_err<Error: core::fmt::Display>(error: Error) -> PgOplogError {
        PgOplogError::Pool(error.to_string())
    }

    /// Record `commit` as `major`'s last commit and its transaction in the index, on `connection` acting as the log service, so a caller's transaction can carry it.
    ///
    /// # Errors
    ///
    /// [`PgOplogError`] when a position part is out of range or the write fails.
    pub(crate) async fn write_commit(
        connection: &mut diesel_async::AsyncPgConnection,
        major: i64,
        commit: PgCommit,
    ) -> Result<(), PgOplogError> {
        // A commit's ordinal is `u64::MAX`, which no column holds, and the table stores only what names the commit.
        let commit_lsn = part_to_i64(commit.position().commit_lsn().0)?;
        let xid = i64::from(commit.position().xid().0);
        let end_lsn = part_to_i64(commit.end_lsn().0)?;
        // The 32-bit id a change carries widens to the full id nearest below the server's next one, and a boundary commit carries none.
        sql_query(
            "WITH recorded AS (\
                 INSERT INTO connetto_oplog_xids (major, xid, commit_lsn) \
                 SELECT $1, next.id - ((next.id % 4294967296) - $3 + 4294967296) % 4294967296, $2 \
                 FROM (SELECT pg_snapshot_xmax(pg_current_snapshot())::text::bigint AS id) next \
                 WHERE $3 <> 0 \
                 ON CONFLICT (major, xid) DO UPDATE SET commit_lsn = EXCLUDED.commit_lsn) \
             INSERT INTO connetto_oplog_commits (major, commit_lsn, xid, end_lsn) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (major) DO UPDATE SET \
             commit_lsn = EXCLUDED.commit_lsn, xid = EXCLUDED.xid, end_lsn = EXCLUDED.end_lsn \
             WHERE connetto_oplog_commits.end_lsn < EXCLUDED.end_lsn",
        )
        .bind::<BigInt, _>(major)
        .bind::<BigInt, _>(commit_lsn)
        .bind::<BigInt, _>(xid)
        .bind::<BigInt, _>(end_lsn)
        .execute(connection)
        .await?;
        Ok(())
    }

    impl Oplog for PgOplog {
        type Error = PgOplogError;

        fn is_transient(error: &PgOplogError) -> bool {
            match error {
                PgOplogError::Pool(_) => true,
                PgOplogError::Query(error) => matches!(
                    crate::reexec::diesel_failure(error),
                    crate::reexec::ReadFailure::Transient
                ),
                PgOplogError::Codec(_) | PgOplogError::LsnRange(_) => false,
            }
        }

        async fn append(&self, record: &ChangeRecord) -> Result<(), PgOplogError> {
            let event = serde_json::to_vec(record.event().change())?;
            let (commit_lsn, xid, ordinal) = position_to_i64(record.position())?;
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    diesel::insert_into(entries::table)
                        .values((
                            entries::major.eq(self.major),
                            entries::commit_lsn.eq(commit_lsn),
                            entries::xid.eq(xid),
                            entries::ordinal.eq(ordinal),
                            entries::table_name.eq(record.table()),
                            entries::op.eq(ConnettoChangeOp::from(record.op())),
                            entries::pk.eq(record.pk()),
                            entries::is_tombstone.eq(record.is_tombstone()),
                            entries::event.eq(&event),
                            entries::payload.eq(record.payload().unwrap_or_default()),
                        ))
                        .on_conflict((
                            entries::major,
                            entries::commit_lsn,
                            entries::xid,
                            entries::ordinal,
                        ))
                        .do_nothing()
                        .execute(connection)
                        .await?;
                    Ok(())
                })
                .await?;
            drop(connection);
            self.prune().await
        }

        async fn entries_since(
            &self,
            after: PgCommitPosition,
        ) -> Result<Vec<ChangeRecord>, PgOplogError> {
            let after = position_to_i64(after)?;
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    let rows = entries::table
                        .filter(entries::major.eq(self.major))
                        .filter(
                            position_record(entries::commit_lsn, entries::xid, entries::ordinal)
                                .gt(position_record(after.0, after.1, after.2)),
                        )
                        .order((entries::commit_lsn, entries::xid, entries::ordinal))
                        .select(OplogRow::as_select())
                        .load(connection)
                        .await?;
                    rows.into_iter().map(Self::record).collect()
                })
                .await
        }

        async fn entries_page(
            &self,
            after: PgCommitPosition,
            upto: PgCommitPosition,
            limit: usize,
        ) -> Result<Vec<ChangeRecord>, PgOplogError> {
            let after = position_to_i64(after)?;
            let upto = position_to_i64(upto)?;
            let limit = i64::try_from(limit).unwrap_or(i64::MAX);
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    let rows = entries::table
                        .filter(entries::major.eq(self.major))
                        .filter(
                            position_record(entries::commit_lsn, entries::xid, entries::ordinal)
                                .gt(position_record(after.0, after.1, after.2)),
                        )
                        .filter(
                            position_record(entries::commit_lsn, entries::xid, entries::ordinal)
                                .le(position_record(upto.0, upto.1, upto.2)),
                        )
                        .order((entries::commit_lsn, entries::xid, entries::ordinal))
                        .limit(limit)
                        .select(OplogRow::as_select())
                        .load(connection)
                        .await?;
                    rows.into_iter().map(Self::record).collect()
                })
                .await
        }

        async fn entries_of(&self, unseen: &Unseen) -> Result<Vec<ChangeRecord>, PgOplogError> {
            const IDS: i64 = 1 << 32;
            let running: Vec<i64> = unseen.running.iter().map(|xid| i64::from(xid.0)).collect();
            let from = i64::from(unseen.from.0);
            let end = from + (1 << 31);
            let (upto, wrapped) = if end <= IDS {
                (end, 0)
            } else {
                (IDS, end - IDS)
            };
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    let rows = entries::table
                        .filter(entries::major.eq(self.major))
                        .filter(
                            entries::xid
                                .eq_any(&running)
                                .or(entries::xid.ge(from).and(entries::xid.lt(upto)))
                                .or(entries::xid.lt(wrapped)),
                        )
                        .order((entries::commit_lsn, entries::xid, entries::ordinal))
                        .select(OplogRow::as_select())
                        .load(connection)
                        .await?;
                    rows.into_iter().map(Self::record).collect()
                })
                .await
        }

        async fn min_position(&self) -> Result<Option<PgCommitPosition>, PgOplogError> {
            self.end(false).await
        }

        async fn current_position(&self) -> Result<Option<PgCommitPosition>, PgOplogError> {
            self.end(true).await
        }

        async fn record_commit(&self, commit: PgCommit) -> Result<(), PgOplogError> {
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    write_commit(connection, self.major, commit).await
                })
                .await
        }

        async fn commits_of(
            &self,
            unseen: &UnseenIds,
            through: PgLsn,
        ) -> Result<super::Commits, PgOplogError> {
            let running: Vec<i64> = unseen
                .running
                .iter()
                .filter_map(|&xid| i64::try_from(xid).ok())
                .collect();
            let from = i64::try_from(unseen.from).unwrap_or(i64::MAX);
            let through = part_to_i64(through.0)?;
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection.transaction::<_, PgOplogError, _>(async |connection| {
                act_as(connection, ServiceRole::Log).await?;
                // One snapshot observes the index and its horizon through a materialized CTE.
                let rows: Vec<XidRow> = sql_query(
                    "WITH behind AS MATERIALIZED (\
                         SELECT xid, commit_lsn FROM connetto_oplog_xids WHERE major = $1 AND commit_lsn <= $4) \
                     SELECT xid, commit_lsn, NULL::bigint AS horizon FROM behind \
                     WHERE xid = ANY($2) OR xid >= $3 \
                     UNION ALL SELECT NULL, NULL, xid_horizon FROM connetto_oplog_commits WHERE major = $1"
                ).bind::<BigInt, _>(self.major).bind::<Array<BigInt>, _>(&running)
                    .bind::<BigInt, _>(from).bind::<BigInt, _>(through).load(connection).await?;
                let mut known = super::Commits::default();
                for row in rows {
                    match (row.xid, row.commit_lsn, row.horizon) {
                        (Some(xid), Some(commit_lsn), _) => known.commits.push((
                            u64::try_from(xid).unwrap_or(0), PgLsn(u64::try_from(commit_lsn).unwrap_or(0)),
                        )),
                        (_, _, horizon) => known.horizon = horizon.and_then(|horizon| u64::try_from(horizon).ok()),
                    }
                }
                Ok(known)
            }).await
        }

        async fn last_commit(&self) -> Result<Option<PgCommit>, PgOplogError> {
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    let row = commits::table
                        .find(self.major)
                        .select(CommitRow::as_select())
                        .first(connection)
                        .await
                        .optional()?;
                    let part = |value: i64| PgLsn(u64::try_from(value).unwrap_or(0));
                    Ok(row.map(|row| {
                        PgCommit::new(
                            PgCommitPosition::at_commit(
                                part(row.commit_lsn),
                                PgXid(u32::try_from(row.xid).unwrap_or(0)),
                            ),
                            part(row.end_lsn),
                        )
                    }))
                })
                .await
        }

        async fn forget_through(&self, through: PgCommitPosition) -> Result<(), PgOplogError> {
            let through = position_to_i64(through)?;
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    diesel::delete(
                        entries::table.filter(entries::major.eq(self.major)).filter(
                            position_record(entries::commit_lsn, entries::xid, entries::ordinal)
                                .le(position_record(through.0, through.1, through.2)),
                        ),
                    )
                    .execute(connection)
                    .await?;
                    Ok(())
                })
                .await
        }

        async fn record_refusal(&self, table: &str) -> Result<(), PgOplogError> {
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    diesel::insert_into(refusals::table)
                        .values((
                            refusals::major.eq(self.major),
                            refusals::table_name.eq(table),
                        ))
                        .on_conflict((refusals::major, refusals::table_name))
                        .do_nothing()
                        .execute(connection)
                        .await?;
                    Ok(())
                })
                .await
        }

        async fn refusals(&self) -> Result<Vec<String>, PgOplogError> {
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    Ok(refusals::table
                        .filter(refusals::major.eq(self.major))
                        .order(refusals::table_name)
                        .select(refusals::table_name)
                        .load(connection)
                        .await?)
                })
                .await
        }

        async fn readmit(&self, tables: &[String]) -> Result<(), PgOplogError> {
            for record in super::readmission_records(self.last_commit().await?, tables) {
                self.append(&record).await?;
            }
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    diesel::delete(
                        refusals::table
                            .filter(refusals::major.eq(self.major))
                            .filter(refusals::table_name.eq_any(tables)),
                    )
                    .execute(connection)
                    .await?;
                    Ok(())
                })
                .await
        }

        async fn rules_fingerprints(&self) -> Result<BTreeMap<String, String>, PgOplogError> {
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    let rows: Vec<(String, String)> = rules::table
                        .filter(rules::major.eq(self.major))
                        .select((rules::table_name, rules::fingerprint))
                        .load(connection)
                        .await?;
                    Ok(rows.into_iter().collect())
                })
                .await
        }

        async fn record_rules(
            &self,
            tables: &[String],
            fingerprints: &BTreeMap<String, String>,
        ) -> Result<(), PgOplogError> {
            let mut connection = self.pool.get().await.map_err(pool_err)?;
            connection
                .transaction::<_, PgOplogError, _>(async |connection| {
                    act_as(connection, ServiceRole::Log).await?;
                    // Table locking serializes marker ordinal allocation with appends.
                    sql_query("LOCK TABLE connetto_oplog_entries IN SHARE ROW EXCLUSIVE MODE")
                        .execute(connection)
                        .await?;
                    let commit = commits::table
                        .find(self.major)
                        .select(CommitRow::as_select())
                        .first(connection)
                        .await
                        .optional()?;
                    if let Some(commit) = commit {
                        let ordinal: Option<i64> = entries::table
                            .filter(entries::major.eq(self.major))
                            .filter(entries::commit_lsn.eq(commit.end_lsn))
                            .order((entries::xid.desc(), entries::ordinal.desc()))
                            .select(entries::ordinal)
                            .first(connection)
                            .await
                            .optional()?;
                        let first = ordinal.map_or(0, |ordinal| ordinal + 1);
                        for (ordinal, table) in (first..).zip(tables) {
                            let position = position_from_i64(commit.end_lsn, 0, ordinal);
                            let record = ChangeRecord::rules(table, position);
                            let event = serde_json::to_vec(record.event().change())?;
                            diesel::insert_into(entries::table)
                                .values((
                                    entries::major.eq(self.major),
                                    entries::commit_lsn.eq(commit.end_lsn),
                                    entries::xid.eq(0),
                                    entries::ordinal.eq(ordinal),
                                    entries::table_name.eq(table),
                                    entries::op.eq(ConnettoChangeOp::Rules),
                                    entries::pk.eq(&[] as &[u8]),
                                    entries::is_tombstone.eq(false),
                                    entries::event.eq(&event),
                                    entries::payload.eq(&[] as &[u8]),
                                ))
                                .execute(connection)
                                .await?;
                        }
                    }
                    for (table, fingerprint) in fingerprints {
                        diesel::insert_into(rules::table)
                            .values((
                                rules::major.eq(self.major),
                                rules::table_name.eq(table),
                                rules::fingerprint.eq(fingerprint),
                            ))
                            .on_conflict((rules::major, rules::table_name))
                            .do_update()
                            .set(rules::fingerprint.eq(fingerprint))
                            .execute(connection)
                            .await?;
                    }
                    Ok(())
                })
                .await?;
            drop(connection);
            self.prune().await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use subql::PgXid;

    #[test]
    fn rules_records_are_distinct_from_refusals_and_truncates() {
        let record = ChangeRecord::rules("orders", at(10));
        assert!(record.is_rules());
        assert!(!record.is_refusal());
        assert_eq!(record.op(), ChangeOp::Rules);
        assert_eq!(record.op().label(), "rules");
        assert_eq!(record.position(), at(10));
        assert_eq!(record.table(), "orders");
        assert!(record.payload().is_none());
        assert!(!row(1, at(10)).is_rules());
        assert!(!ChangeRecord::refusal("orders", at(10)).is_rules());
    }

    #[tokio::test]
    async fn fingerprints_without_history_are_retained_without_records() {
        let log = InMemoryOplog::default();
        let fingerprints = BTreeMap::from([("orders".to_owned(), "first".to_owned())]);
        assert!(log.rules_fingerprints().await.expect("read").is_empty());
        log.record_rules(&["orders".to_owned()], &fingerprints)
            .await
            .expect("record");
        assert_eq!(log.rules_fingerprints().await.expect("read"), fingerprints);
        assert_eq!(log.current_position().await.expect("position"), None);
    }

    #[tokio::test]
    async fn rules_follow_readmissions_and_each_other_at_the_resume_position() {
        let log = InMemoryOplog::default();
        commit_one(&log, 1).await;
        log.readmit(&["orders".to_owned()]).await.expect("readmit");
        let readmission = log
            .current_position()
            .await
            .expect("position")
            .expect("record");
        let fingerprints = BTreeMap::from([("orders".to_owned(), "first".to_owned())]);
        log.record_rules(&["orders".to_owned(), "readers".to_owned()], &fingerprints)
            .await
            .expect("record");
        let records = log.entries_since(readmission).await.expect("read");
        assert_eq!(records.len(), 2);
        assert!(records.iter().all(ChangeRecord::is_rules));
        assert_eq!(records[0].table(), "orders");
        assert_eq!(records[1].table(), "readers");
        assert_eq!(records[0].position().commit_lsn(), PgLsn(0x130));
        assert!(records[0].position() < records[1].position());
        let previous = records[1].position();
        let changed = BTreeMap::from([("orders".to_owned(), "second".to_owned())]);
        log.record_rules(&["orders".to_owned()], &changed)
            .await
            .expect("record");
        let records = log.entries_since(previous).await.expect("read");
        assert_eq!(records.len(), 1);
        assert!(records[0].is_rules());
        assert_eq!(log.rules_fingerprints().await.expect("read"), changed);
    }

    #[tokio::test]
    async fn fingerprint_upserts_preserve_other_tables_and_survive_pruning() {
        let log = InMemoryOplog::new(OplogConfig::default().with_max_entries(1));
        commit_one(&log, 1).await;
        let first = BTreeMap::from([("orders".to_owned(), "first".to_owned())]);
        log.record_rules(&[], &first).await.expect("record");
        let second = BTreeMap::from([("readers".to_owned(), "second".to_owned())]);
        log.record_rules(&["orders".to_owned(), "readers".to_owned()], &second)
            .await
            .expect("record");
        let mut expected = first;
        expected.extend(second);
        assert_eq!(log.rules_fingerprints().await.expect("read"), expected);
        let records = log.entries_since(at(0)).await.expect("read");
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].table(), "readers");
    }

    /// Only a failure to reach the database may pass on a second read, so the default of no never hides a missing override.
    #[test]
    fn only_an_unreachable_database_is_a_transient_log_failure() {
        use diesel::result::{DatabaseErrorKind, Error};
        let cut =
            |kind| Error::DatabaseError(kind, Box::new(String::from("the connection went away")));
        assert!(PgOplog::is_transient(&PgOplogError::Pool(
            "timed out".to_owned()
        )));
        assert!(PgOplog::is_transient(&PgOplogError::Query(cut(
            DatabaseErrorKind::ClosedConnection
        ))));
        assert!(PgOplog::is_transient(&PgOplogError::Query(cut(
            DatabaseErrorKind::UnableToSendCommand
        ))));
        assert!(!PgOplog::is_transient(&PgOplogError::Query(
            Error::NotFound
        )));
        let refused_with = |code| {
            PgOplogError::Query(crate::reexec::coded_error(
                DatabaseErrorKind::Unknown,
                code,
                "the server said",
            ))
        };
        assert!(PgOplog::is_transient(&refused_with("57P01")));
        assert!(PgOplog::is_transient(&refused_with("53300")));
        assert!(!PgOplog::is_transient(&refused_with("42P01")));
        assert!(!PgOplog::is_transient(&PgOplogError::LsnRange(u64::MAX)));
        let codec = serde_json::from_str::<u8>("not a number").expect_err("malformed");
        assert!(!PgOplog::is_transient(&PgOplogError::Codec(codec)));
    }

    /// A row of one transaction at `lsn`.
    fn at(lsn: u64) -> PgCommitPosition {
        PgCommitPosition::new(PgLsn(lsn), PgXid(1), 1)
    }

    #[test]
    fn decision_zero_resume_always_resyncs() {
        assert_eq!(
            catchup_decision(at(0), Some(at(1)), Some(at(9))),
            CatchupDecision::FullResync,
        );
        assert_eq!(
            catchup_decision(at(0), None, None),
            CatchupDecision::FullResync
        );
    }

    #[test]
    fn decision_within_window_catches_up() {
        // Client at or after the oldest retained position replays the gap.
        assert_eq!(
            catchup_decision(at(5), Some(at(3)), Some(at(9))),
            CatchupDecision::Catchup,
        );
        assert_eq!(
            catchup_decision(at(3), Some(at(3)), Some(at(9))),
            CatchupDecision::Catchup,
        );
    }

    #[test]
    fn decision_behind_window_resyncs() {
        assert_eq!(
            catchup_decision(at(2), Some(at(3)), Some(at(9))),
            CatchupDecision::FullResync,
        );
    }

    #[test]
    fn decision_empty_log_resyncs() {
        // Never recorded, which is what every restart looks like: the log
        // cannot prove the client is current, so it must not claim to.
        assert_eq!(
            catchup_decision(at(5), None, None),
            CatchupDecision::FullResync
        );
        // Recorded then fully pruned: same answer for the same reason.
        assert_eq!(
            catchup_decision(at(5), None, Some(at(9))),
            CatchupDecision::FullResync,
        );
    }

    /// An insert of `id` into `orders` at `position`.
    fn row(id: i64, position: PgCommitPosition) -> ChangeRecord {
        use subql::ChangeEvent;
        let mut data = pg_walstream::RowData::with_capacity(1);
        data.push(
            Arc::from("id"),
            pg_walstream::ColumnValue::text(&id.to_string()),
        );
        let change = ChangeEvent::insert(
            "public",
            "orders",
            1,
            data,
            pg_walstream::Lsn::new(position.commit_lsn().0),
        );
        ChangeRecord::new(
            "orders",
            id.to_be_bytes().to_vec(),
            PgChangeEvent::new(change, position),
            Vec::new(),
        )
    }

    async fn page_positions(
        log: &InMemoryOplog,
        after: PgCommitPosition,
        upto: PgCommitPosition,
        limit: usize,
    ) -> Vec<PgCommitPosition> {
        log.entries_page(after, upto, limit)
            .await
            .expect("read")
            .iter()
            .map(ChangeRecord::position)
            .collect()
    }

    /// Two rows of one transaction share its commit LSN, so a client holding the first still catches up the second.
    #[tokio::test]
    async fn a_cursor_at_a_transactions_first_row_replays_its_second() {
        let log = InMemoryOplog::default();
        let first = PgCommitPosition::new(PgLsn(0x100), PgXid(1), 1);
        let second = PgCommitPosition::new(PgLsn(0x100), PgXid(1), 2);
        log.append(&row(1, first)).await.expect("append");
        log.append(&row(2, second)).await.expect("append");
        let replayed: Vec<_> = log
            .entries_since(first)
            .await
            .expect("read")
            .iter()
            .map(ChangeRecord::position)
            .collect();
        assert_eq!(replayed, vec![second]);
    }

    /// The recorded commit only moves forward, since the slot never resumes before a commit it was released past.
    #[tokio::test]
    async fn the_later_of_two_recorded_commits_stands() {
        let log = InMemoryOplog::default();
        let earlier = PgCommit::new(
            PgCommitPosition::at_commit(PgLsn(0x100), PgXid(1)),
            PgLsn(0x130),
        );
        let later = PgCommit::new(
            PgCommitPosition::at_commit(PgLsn(0x200), PgXid(1)),
            PgLsn(0x230),
        );
        assert_eq!(log.last_commit().await.expect("read"), None);
        log.record_commit(later).await.expect("record");
        log.record_commit(earlier)
            .await
            .expect("record an older commit");
        assert_eq!(log.last_commit().await.expect("read"), Some(later));
    }

    /// Past its byte budget the log drops its oldest entries, keeping the newest ones whose stored bytes fit, while the entry and age bounds are nowhere near.
    #[tokio::test]
    async fn the_byte_bound_drops_the_oldest_entries_past_the_budget() {
        let rows: Vec<ChangeRecord> = (1..=5_u32)
            .map(|n| {
                let position = PgCommitPosition::new(PgLsn(0x100 * u64::from(n)), PgXid(n), 1);
                row(i64::from(n), position)
            })
            .collect();
        let budget: u64 = rows[2..].iter().map(ChangeRecord::stored_bytes).sum();
        let log = InMemoryOplog::new(OplogConfig::default().with_max_bytes(budget));
        for record in &rows {
            log.append(record).await.expect("append");
        }
        let kept: Vec<_> = log
            .entries_since(PgCommitPosition::before_commit(PgLsn(0)))
            .await
            .expect("read")
            .iter()
            .map(ChangeRecord::position)
            .collect();
        let newest: Vec<_> = rows[2..].iter().map(ChangeRecord::position).collect();
        assert_eq!(kept, newest, "the three newest fit the budget exactly");
    }

    /// An entry older than the age bound is dropped at the next append, and one exactly at the bound stays.
    #[tokio::test]
    async fn the_age_bound_drops_entries_past_it_at_the_next_append() {
        let clock = Arc::new(subql::ManualClock::new(0));
        let handle: ClockHandle = clock.clone();
        let log = InMemoryOplog::with_clock(
            OplogConfig::default().with_max_age(Duration::from_secs(10)),
            handle,
        );
        let at = |n: u32| PgCommitPosition::new(PgLsn(0x100 * u64::from(n)), PgXid(n), 1);
        log.append(&row(1, at(1))).await.expect("append");
        clock.advance(Duration::from_secs(5));
        log.append(&row(2, at(2))).await.expect("append");
        clock.advance(Duration::from_secs(5));
        log.append(&row(3, at(3))).await.expect("append");
        assert_eq!(
            log.min_position().await.expect("min"),
            Some(at(1)),
            "ten seconds old stays"
        );
        clock.advance(Duration::from_secs(1));
        log.append(&row(4, at(4))).await.expect("append");
        assert_eq!(
            log.min_position().await.expect("min"),
            Some(at(2)),
            "eleven seconds old goes"
        );
    }

    /// A row delivered again after a failed dispatch is kept once.
    #[tokio::test]
    async fn a_row_appended_again_is_kept_once() {
        let log = InMemoryOplog::default();
        let position = PgCommitPosition::new(PgLsn(0x100), PgXid(1), 1);
        log.append(&row(1, position)).await.expect("append");
        log.append(&row(1, position)).await.expect("append again");
        assert_eq!(
            log.entries_since(PgCommitPosition::before_commit(PgLsn(0)))
                .await
                .expect("read")
                .len(),
            1
        );
    }

    /// A 32-bit id widens to the full id of its epoch nearest the reference, across a wrap in either direction.
    #[test]
    fn an_id_widens_to_the_epoch_nearest_its_reference() {
        let epoch = 1_u64 << 32;
        assert_eq!(widen_xid(epoch + 10, PgXid(7)), epoch + 7);
        assert_eq!(widen_xid(epoch + 10, PgXid(12)), epoch + 12);
        assert_eq!(
            widen_xid(epoch + 3, PgXid(u32::MAX)),
            epoch - 1,
            "an id just before the wrap"
        );
        assert_eq!(
            widen_xid(epoch - 1, PgXid(2)),
            epoch + 2,
            "an id just past the wrap"
        );
        assert_eq!(widen_xid(0, PgXid(5)), 5);
    }

    /// One single-row transaction `n` at commit `0x100 * n`, appended and committed.
    async fn commit_one(log: &InMemoryOplog, n: u32) {
        let commit_lsn = PgLsn(0x100 * u64::from(n));
        log.append(&row(
            i64::from(n),
            PgCommitPosition::new(commit_lsn, PgXid(n), 1),
        ))
        .await
        .expect("append");
        log.record_commit(PgCommit::new(
            PgCommitPosition::at_commit(commit_lsn, PgXid(n)),
            PgLsn(commit_lsn.0 + 0x30),
        ))
        .await
        .expect("record");
    }

    /// What the log says about the transactions a fence listing `running` and `from` could not see.
    async fn dropped(log: &InMemoryOplog, running: &[u64], from: u64) -> bool {
        let min = log
            .min_position()
            .await
            .expect("min")
            .expect("a non-empty log");
        let unseen = UnseenIds {
            running: running.to_vec(),
            from,
        };
        log.commits_of(&unseen, min.commit_lsn())
            .await
            .expect("read")
            .may_have_dropped(&unseen, min)
    }

    /// A fence's missed transaction counts as gone exactly when its rows were pruned, before and after the index forgets old transactions behind its horizon.
    #[tokio::test]
    async fn a_missed_transaction_counts_as_gone_only_once_its_rows_were_pruned() {
        let log = InMemoryOplog::new(OplogConfig::default().with_max_entries(10));
        for n in 1..=20 {
            commit_one(&log, n).await;
        }
        assert!(dropped(&log, &[5], 21).await, "pruned and still indexed");
        assert!(!dropped(&log, &[15], 21).await, "retained");
        assert!(!dropped(&log, &[4_000], 21).await, "never wrote a row");
        assert!(dropped(&log, &[], 5).await, "a pruned one from xmax on");
        assert!(
            !dropped(&log, &[], 15).await,
            "every one from xmax on retained"
        );

        for n in 21..=1_100 {
            commit_one(&log, n).await;
        }
        let horizon = log
            .commits_of(
                &UnseenIds {
                    running: Vec::new(),
                    from: u64::MAX,
                },
                PgLsn(0),
            )
            .await
            .expect("read")
            .horizon;
        assert_eq!(
            horizon,
            Some(1_025),
            "the oldest transaction whose rows the log held at the truncation"
        );
        assert!(
            dropped(&log, &[5], 1_101).await,
            "forgotten behind the horizon"
        );
        assert!(
            dropped(&log, &[1_050], 1_101).await,
            "pruned since the truncation and still indexed"
        );
        assert!(!dropped(&log, &[1_095], 1_101).await, "retained");
        assert!(
            dropped(&log, &[], 1_000).await,
            "a range from xmax that starts behind the horizon"
        );
        assert!(
            !dropped(&log, &[], 1_095).await,
            "a range from xmax whose transactions are all retained"
        );
    }

    /// A page holds the records after its start and at or below its end, in commit order, at most the limit of them.
    #[tokio::test]
    async fn a_page_is_bounded_on_both_ends_and_by_its_limit() {
        let log = InMemoryOplog::default();
        let at: Vec<PgCommitPosition> = (1..=5)
            .map(|n| PgCommitPosition::new(PgLsn(0x100 * n), PgXid(1), 1))
            .collect();
        for (id, position) in (1..).zip(&at) {
            log.append(&row(id, *position)).await.expect("append");
        }
        assert_eq!(
            page_positions(&log, at[0], at[3], 10).await,
            vec![at[1], at[2], at[3]]
        );
        assert_eq!(
            page_positions(&log, at[0], at[4], 2).await,
            vec![at[1], at[2]]
        );
        assert_eq!(
            page_positions(&log, at[2], at[4], 2).await,
            vec![at[3], at[4]]
        );
        assert_eq!(page_positions(&log, at[4], at[4], 2).await, Vec::new());
    }

    /// A cursor before the earliest retained entry pages from that entry, since the window holds nothing earlier to page.
    #[tokio::test]
    async fn a_cursor_before_the_retained_front_pages_from_the_front() {
        let log = InMemoryOplog::new(OplogConfig::default().with_max_entries(5));
        let at: Vec<PgCommitPosition> = (1..=10)
            .map(|n| PgCommitPosition::new(PgLsn(0x100 * n), PgXid(1), 1))
            .collect();
        for (id, position) in (1..).zip(&at) {
            log.append(&row(id, *position)).await.expect("append");
        }
        // Positions 1..=5 are pruned, so a cursor at one of them is before the retained front.
        assert_eq!(
            page_positions(&log, at[4], at[7], 10).await,
            vec![at[5], at[6], at[7]]
        );
        assert_eq!(
            page_positions(&log, at[0], at[9], 3).await,
            vec![at[5], at[6], at[7]]
        );
        assert_eq!(
            page_positions(&log, at[4], at[9], 3).await,
            vec![at[5], at[6], at[7]]
        );
    }

    /// A cursor at a transaction's first row pages the rest of that transaction, ordered by ordinal.
    #[tokio::test]
    async fn a_cursor_at_a_transactions_first_row_pages_the_rest_of_the_transaction() {
        let log = InMemoryOplog::default();
        let first = PgCommitPosition::new(PgLsn(0x100), PgXid(1), 1);
        let second = PgCommitPosition::new(PgLsn(0x100), PgXid(1), 2);
        let after_commit = PgCommitPosition::new(PgLsn(0x200), PgXid(1), 1);
        log.append(&row(1, first)).await.expect("append");
        log.append(&row(2, second)).await.expect("append");
        log.append(&row(3, after_commit)).await.expect("append");
        assert_eq!(page_positions(&log, first, first, 10).await, Vec::new());
        assert_eq!(
            page_positions(&log, first, after_commit, 10).await,
            vec![second, after_commit]
        );
        assert_eq!(
            page_positions(&log, second, after_commit, 10).await,
            vec![after_commit]
        );
    }

    /// A cursor past the watermark and a zero limit each find an empty page.
    #[tokio::test]
    async fn a_page_past_the_watermark_or_at_zero_limit_is_empty() {
        let log = InMemoryOplog::default();
        let at: Vec<PgCommitPosition> = (1..=5)
            .map(|n| PgCommitPosition::new(PgLsn(0x100 * n), PgXid(1), 1))
            .collect();
        for (id, position) in (1..).zip(&at) {
            log.append(&row(id, *position)).await.expect("append");
        }
        let future = PgCommitPosition::new(PgLsn(0x100 * 6), PgXid(1), 1);
        assert_eq!(page_positions(&log, future, future, 10).await, Vec::new());
        assert_eq!(page_positions(&log, at[0], at[4], 0).await, Vec::new());
    }
}
