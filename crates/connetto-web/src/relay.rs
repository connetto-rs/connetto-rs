//! Multi-tab relay hub, increment 3 of the browser relay topology.
//!
//! One worker-held [`ConnettoConnection`] owns the durable replica and the
//! server session, and any number of tabs speak the ordinary connetto wire
//! protocol to it over their own [`Transport`]s (an in-memory loopback, or a
//! [`MessageTransport`] over a `MessageChannel`
//! port). The hub is a single-task core fed by channels: each attached tab
//! gets a shovel task that owns its transport and exchanges frames with the
//! core, so the core never selects over a dynamic set of transports and sends
//! toward tabs never block it.
//!
//! Snapshots are generic: a throwaway capture session diffs each subscribed
//! table against an empty twin in an attached blank database, so values of
//! every storage class survive verbatim with no per-schema code. Live
//! patches are routed by table and forwarded at most once per tab. Tab
//! writes are applied to the worker replica with capture active, re-uploaded
//! by the worker connection, and an upstream verdict maps back to the owning
//! tab's own sequence number: a rejection as a `MutationReject` and a
//! conflict as a `MutationConflict`, so the tab draws the same distinction a
//! direct client would. A tab-level protocol violation closes that tab
//! alone, the hub and its other tabs keep running.
//!
//! A hub can also serve a device-local tier: tables living in their own
//! database file, never in the worker replica or on the server. A tab
//! mutation touching only those tables commits into the tier connection
//! (whose main schema IS the tier file, because a changeset apply always
//! targets main), is acknowledged by the hub itself as the terminal
//! authority, and fans out to every tab with a subscription reading a
//! touched table. A mutation spanning both tiers is rejected, because the
//! local half could not ride the rollback of an upstream rejection.
//!
//! Aggregate subscriptions are served by multiplexing a private upstream
//! subscription onto the worker connection per tab aggregate and demuxing the
//! server's pushes back to the owning tab, so a tab `watch_value` resolves
//! through the hub exactly as on a direct socket.
//!
//! A full resync propagates too. When the upstream cannot resume a subscription
//! incrementally it sends `FullResyncRequired` and a fresh snapshot, which the
//! worker's own client applies after clearing its stale replica rows. Once that
//! snapshot lands the hub fans a `FullResyncRequired` plus a fresh snapshot out
//! to every tab subscription reading the affected tables, so a tab drops rows
//! deleted during the outage exactly as a direct client would.
//!
//! Non-fatal errors stay scoped, so the relay never turns a recoverable per
//! request failure into a teardown. A tab subscription the hub cannot serve (an
//! unparsable or unservable query, a failed snapshot) draws a `NonFatalError`
//! correlated to that sub id, leaving the tab and its sibling subscriptions
//! alive, and the worker's own `NonFatal` for an aggregate or row upstream maps
//! back to the owning tab subscriptions the same way. Only a genuine protocol
//! violation closes a tab.
//!
//! Flow control matches the server: each tab has a delivery-credit window, so
//! bulk frames (`LivePatch`, `SnapshotPatch`) queue once credits reach zero and
//! drain on `AckCredits`. No control frame consumes a credit, so keepalive and
//! acknowledgements cannot deadlock behind a full window. `SnapshotEnd` is the
//! one control frame that still waits its turn in the queue, because it
//! describes rows the tab has not received yet.

mod audit;

use audit::{AuditRequests, Completion as AuditCompletion};

use core::time::Duration;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::auth::PendingWork;
use crate::content_wire::{
    ContentFrame, WireFetch, WirePins, WireQueue, WireResolve, mime_from_code,
};
use crate::frames::{
    InternalInbound, InternalLane, MessageSink, MessageTransport, MessageTransportError,
};
use crate::workers::blob_io::BlobSource;
use crate::workers::helpers::sleep_ms;
use connetto_client::away::Clock as _;
use connetto_client::reconnect::{ReconnectPolicy, Sleeper, TransportFactory};
use connetto_client::{
    AffectedRow, ClientError, ClientEvent, Colleague, ConnettoConnection, DrainTimer, ExportScope,
    GateAskOutcome, GateController, GateSink, ImportChoices, ImportOutcome, KeepaliveTimer,
    PolicyTables, Refused, RelayNotice, ResendTimer, ShareKeyTimer, SystemClock, WriterGrant,
    WriterRequest, replay_aborting, replica_schema,
};
use connetto_core::messages::{
    AggregateChange, AggregateColumns, AggregateUpdate, BulkMessage, ConflictRow, ControlMessage,
    CourierAuditRequest, CourierNotice, FatalError, FatalErrorReason, FullResyncReason,
    FullResyncRequired, GateState, HandshakeAck, LivePatch, MutationApplied, MutationConflict,
    MutationReject, MutationRejectReason, NonFatalError, Pong, RateLimited, SUBSCRIPTION_REFUSED,
    SettlementKind, SnapshotBegin, SnapshotEnd, SnapshotPatch, Subscribe, SubscriptionNotGranted,
    SubscriptionShape, SubscriptionSpec, SyncStatus, TabDeclaration, TabDeclarationConflict,
    TabDeclare, TabDeclareAnswer, TabDeclareOutcome, TabDismissAnswer, TabDismissOutcome,
    TabDismissRefusal, TabRelease, TabReset, TabResetAnswer, TabResetOutcome, TabShareKeyAnswer,
    TabShareKeyChange, TabShareKeyOutcome, TabStorageAnswer, TabStorageOutcome, TabStorageUse,
    UnsyncedWork, WriterRef, WritesSettled,
};
use connetto_core::traits::MaybeSend;
use connetto_core::{CallerKind, Cursor, IncomingFrame, Major, SharedOverlay, Transport};
use connetto_file_client::http::ContentHttp;
use connetto_file_client::{
    BrowserHttp, BrowserStore, ChunkScan, ContentArchive, ContentError, ContentFlush,
    ContentFlushStart, ContentFlushState, ContentUpload, FileId, PendingConnectionResolve,
    ResolveRoute, ResolveStart, Resolved, ScanStep, StageCommitError,
};
use connetto_file_core::MimeClass;
use diesel::SqliteConnection;
use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use diesel::sql_query;
use diesel_sqlite_session::SqliteSessionExt;
use futures_util::StreamExt;
use sqlite_diff_rs::{
    ChangesetOp, DiffOps, DiffSet, Insert, ParsedDiffSet, PatchSet, PatchsetFormat, PatchsetOp,
    TableSchema, Value,
};
use tokio::sync::mpsc::{
    UnboundedReceiver, UnboundedSender, WeakUnboundedSender, unbounded_channel,
};

use crate::standalone::{ChangeAuthor, ColleagueRefused, StandaloneChange};

/// The change-stream items a standalone worker's script may fall behind by
/// before the oldest is dropped.
const STANDALONE_CHANGES: usize = 64;

/// A colleague's diesel write, its value handed out by the closure itself.
pub(crate) type ColleagueWrite = Box<dyn FnOnce(&mut SqliteConnection) -> diesel::QueryResult<()>>;

/// Zstd level for relayed snapshot payloads, matching the client library default.
const ZSTD_LEVEL: i32 = 3;

/// Staged content older than this lost its mutation at the hub; the blob is
/// dropped when the tab next stages or writes.
const STALE_CONTENT: Duration = Duration::from_secs(15);

/// Staged blobs a single tab may hold at once, oldest dropped first.
const MAX_STAGED_CONTENT: usize = 8;

/// Longest a tab's resolve question waits on a ticket round trip before the
/// hub answers `Unavailable`.
const RESOLVE_WAIT: Duration = Duration::from_secs(15);

/// The delivery-credit window the hub advertises and enforces per tab,
/// matching the server's `initial_credits`. Only bulk frames (`LivePatch`,
/// `SnapshotPatch`) consume credits, so keepalive and acknowledgements cannot
/// deadlock behind a full window.
const INITIAL_CREDITS: u32 = 64;

/// Identifies one attached tab for the hub's lifetime.
pub type TabId = u64;

/// Failure surfaced by the hub pump. Tab-level faults never appear here,
/// they close the offending tab and the pump keeps running.
#[derive(Debug, thiserror::Error)]
pub enum RelayError {
    /// The worker-held upstream connection failed.
    #[error("worker client: {0}")]
    Worker(#[from] ClientError),
    /// A statement against the worker replica failed.
    #[error("replica: {0}")]
    Replica(#[from] diesel::result::Error),
    /// The snapshot capture session failed.
    #[error("snapshot session: {0}")]
    Session(String),
    /// The blank schema twin for a subscribed table could not be built.
    #[error("snapshot schema: {0}")]
    Snapshot(String),
    /// An upstream patchset could not be parsed for routing.
    #[error("patch routing: {0}")]
    Patch(String),
    /// Compressing or decompressing a payload failed.
    #[error("compress: {0}")]
    Compress(#[from] std::io::Error),
    /// Browser content bookkeeping could not be installed.
    #[error(transparent)]
    Content(#[from] ContentError),
}

#[derive(Debug, thiserror::Error)]
enum ArchiveServiceError {
    #[error(transparent)]
    Client(#[from] ClientError),
    #[error(transparent)]
    Content(#[from] ContentError),
    #[error(
        "the {bytes} bytes of unsent content are above the {ceiling} bytes an archive may carry as attachments"
    )]
    ContentTooLarge { bytes: u64, ceiling: u64 },
    #[error(transparent)]
    Blob(#[from] crate::workers::BlobError),
}

/// The hub core has ended, so it can no longer answer.
#[derive(Debug, thiserror::Error)]
#[error("the relay hub core has ended")]
pub struct HubGone;

/// Why an export request came back without an archive.
#[derive(Debug, thiserror::Error)]
pub enum ExportRefused {
    /// Nobody answered: the hub core has ended, or from a page's side of the
    /// channel, no DB worker is listening.
    #[error(transparent)]
    Gone(#[from] HubGone),
    /// Somebody answered, and no archive came of it.
    #[error("export: {0}")]
    Failed(String),
}

/// Why an import request came back without an outcome.
#[derive(Debug, thiserror::Error)]
pub enum ImportRefused {
    /// Nobody answered: the hub core has ended.
    #[error(transparent)]
    Gone(#[from] HubGone),
    /// The core answered and the import was refused or failed.
    #[error("import: {0}")]
    Failed(String),
}

/// Why acknowledging lost content files did not take effect.
#[derive(Debug, thiserror::Error)]
pub enum ForgetRefused {
    /// Nobody answered: the hub core has ended.
    #[error(transparent)]
    Gone(#[from] HubGone),
    /// The core answered and the replica write failed.
    #[error("forget retired content: {0}")]
    Failed(String),
}

/// Why listing refused content did not return results.
#[derive(Debug, thiserror::Error)]
pub enum RefusedContentRefused {
    /// Nobody answered: the hub core has ended.
    #[error(transparent)]
    Gone(#[from] HubGone),
    /// The core answered and the replica read failed.
    #[error("refused content: {0}")]
    Failed(String),
}

/// Why taking the worker's identity out of the shared store did not finish.
#[derive(Debug, thiserror::Error)]
pub enum LeaveSharedRefused {
    /// Nobody answered: the hub core has ended.
    #[error(transparent)]
    Gone(#[from] HubGone),
    /// The core answered and the shared store could not be read or written.
    #[error(transparent)]
    Store(#[from] connetto_client::ClientError),
}

/// Why clearing a content refusal did not take effect.
#[derive(Debug, thiserror::Error)]
pub enum RetryRefusalRefused {
    /// Nobody answered: the hub core has ended.
    #[error(transparent)]
    Gone(#[from] HubGone),
    /// The core answered and the replica write failed.
    #[error("retry refused: {0}")]
    Failed(String),
}

/// Something the hub tells its owner about, so platform glue can react
/// without living inside the core (the DB worker registers a liveness
/// watcher per handshake, for example).
#[derive(Debug)]
pub enum HubNotice {
    /// A tab completed its handshake.
    Handshake {
        /// The hub-assigned tab id.
        tab: TabId,
        /// The client id the tab declared, which names its liveness lock.
        client_id: String,
    },
}

/// What a shovel or a hub handle feeds into the core.
enum HubEvent {
    /// A new tab: registered before its shovel can emit any frame.
    Attached(TabId, UnboundedSender<TabOut>),
    /// One inbound frame from a tab.
    Frame(TabId, IncomingFrame),
    /// An audit request with its deadline captured at transport intake.
    AuditRequest(TabId, CourierAuditRequest, Duration),
    /// The tab's shovel ended (transport closed or failed).
    Gone(TabId),
    /// The owner wants this tab disconnected (a liveness watcher fired).
    Kill(TabId),
    /// Report local work that has not reached the server.
    Unsynced(futures_channel::oneshot::Sender<PendingWork>),
    /// Take the worker's identity out of the shared store before its replica
    /// is wiped, undoing its unsent shared writes when the flag is set (R11
    /// decision 7). Only the core can reach the connection.
    LeaveShared(
        bool,
        futures_channel::oneshot::Sender<
            Result<connetto_client::SharedDeparture, connetto_client::ClientError>,
        >,
    ),
    /// Undo a closed account's queued shared writes and release its holdings.
    ForgetShared(
        String,
        Vec<Vec<u8>>,
        futures_channel::oneshot::Sender<Result<(), connetto_client::ClientError>>,
    ),
    /// Export the worker's local tiers as an archive. Same reason as
    /// [`Unsynced`](Self::Unsynced): only the core can reach the connection.
    Export(
        ExportScope,
        futures_channel::oneshot::Sender<Result<web_sys::Blob, ArchiveServiceError>>,
    ),
    /// Acknowledge lost content files, so they stop being reported. Same
    /// reason: only the core can reach the connection.
    ForgetRetired(
        Vec<FileId>,
        futures_channel::oneshot::Sender<Result<(), ArchiveServiceError>>,
    ),
    /// Import an archive: device-private rows and queued writes. Same reason.
    Import(
        web_sys::Blob,
        futures_channel::oneshot::Sender<Result<(ImportOutcome, usize), ArchiveServiceError>>,
    ),
    /// Query every refused outbox entry with its detail, answered from the
    /// replica. Same reason: only the core can reach the connection.
    RefusedContent(
        futures_channel::oneshot::Sender<Result<Vec<(FileId, String)>, ArchiveServiceError>>,
    ),
    /// Clear the refusal mark on one outbox entry, answered from the replica.
    /// Same reason: only the core can reach the connection.
    RetryRefused(
        FileId,
        futures_channel::oneshot::Sender<Result<(), ArchiveServiceError>>,
    ),
    /// One content-protocol message from a tab's internal lane. A `Stage`
    /// arrives with its blob; the other frames carry none.
    Internal(TabId, ContentFrame, Option<web_sys::Blob>),
    /// The worker's gate state, emitted by the hub's gate controller as it
    /// locks and unlocks.
    Gate(GateState),
    /// Fetch outstanding server changes by probing the link or ending its retry wait.
    CatchUp,
    /// Bind the device's push token on the upstream connection.
    PushBinding(connetto_core::messages::PushBinding),
    /// Whether any tab is visible, reported to a push-enabled server.
    Presence(bool),
    /// Run a colleague's write on a standalone worker's replica and fan its
    /// effect out to the tabs (R121).
    Colleague(
        Colleague,
        ColleagueWrite,
        futures_channel::oneshot::Sender<Result<(), ClientError>>,
    ),
}

impl HubEvent {
    fn from_frame(id: TabId, frame: IncomingFrame) -> Self {
        match frame {
            IncomingFrame::Control(ControlMessage::CourierAuditRequest(request)) => {
                let deadline = SystemClock
                    .monotonic()
                    .saturating_add(Duration::from_millis(request.remaining_ms));
                Self::AuditRequest(id, request, deadline)
            }
            frame => Self::Frame(id, frame),
        }
    }
}

/// One outbound frame toward a tab. Dropping a tab's sender closes it: the
/// shovel answers the closed channel by closing the transport.
enum TabOut {
    Control(ControlMessage),
    Bulk(BulkMessage),
    /// One content-protocol reply toward a tab, with the blob a `Local`
    /// resolution carries. Only transports attached with an internal lane
    /// can receive these.
    Internal(Vec<u8>, Option<web_sys::Blob>),
}

/// A fault while handling one tab's frame: either close that tab, or a
/// hub-fatal error.
enum TabFault {
    /// Close the offending tab, telling it why.
    Close(String),
    /// Close the tab with a typed refusal it can act on.
    Refuse(FatalErrorReason),
    /// The hub itself failed.
    Hub(RelayError),
}

impl From<RelayError> for TabFault {
    fn from(err: RelayError) -> Self {
        Self::Hub(err)
    }
}

/// Per-tab state held by the core.
struct TabState {
    out: UnboundedSender<TabOut>,
    handshaken: bool,
    audit_closed: bool,
    subs: Vec<TabSub>,
    /// Sequence number announced by a `MutationHeader`, awaiting its bulk
    /// patchset frame.
    pending_write: Option<u64>,
    /// The key of the tab's durable mutation watermark, derived from the client
    /// id its handshake named. Absent until the handshake, never a stand-in value.
    client_id: Option<rosetta_uuid::Uuid>,
    /// Highest tab sequence applied to the worker replica for this client
    /// id, from the hub meta schema at handshake and advanced per apply. A
    /// replayed sequence at or below it is re-acknowledged, never
    /// re-applied.
    applied_watermark: Option<u64>,
    /// Highest tab sequence applied to the local tier for this client id,
    /// the tier side sibling of `applied_watermark`.
    local_watermark: Option<u64>,
    /// Delivery credits remaining for this tab's bulk frames. A bulk send
    /// decrements it, an `AckCredits` frame replenishes it. Starts at
    /// `INITIAL_CREDITS`, mirroring the server's per-session window.
    credits: u32,
    /// Frames queued toward this tab, drained in FIFO order as credits return.
    pending: VecDeque<TabDeliverable>,
    /// Content blobs this tab has staged and not yet paired with a mutation,
    /// oldest first.
    staged: VecDeque<StagedContent>,
}

/// One staged blob awaiting the mutation that names it. The mutation pairs
/// by the declared identity, and content nothing paired by the time it goes
/// stale is dropped.
struct StagedContent {
    file_id: FileId,
    mime: connetto_file_core::MimeClass,
    blob: web_sys::Blob,
    /// The monotonic reading at arrival.
    taken: Duration,
}

/// One item waiting on a tab's outbound queue.
///
/// Mirrors the server's `Deliverable`: whether a frame is rationed and whether
/// it is ordered against the data are two separate questions.
/// [`Rows`](Self::Rows) costs a credit, `SnapshotEnd` costs nothing but must
/// still travel behind the rows it completes.
///
/// The set is closed on purpose. A control frame that must **not** be held
/// behind data, a `Pong` above all, has no variant here and cannot be queued
/// by accident.
enum TabDeliverable {
    /// A bulk frame. Costs one credit.
    Rows(BulkMessage),
    /// The frame closing a snapshot. Ordered, never charged.
    SnapshotComplete(SnapshotEnd),
    WritesSettled(WritesSettled),
    /// The answer to the tab's reset, behind the fresh rows it announces.
    ResetAnswered(TabResetAnswer),
}

impl TabDeliverable {
    /// Whether sending this spends one of the tab's delivery credits.
    const fn costs_credit(&self) -> bool {
        matches!(self, Self::Rows(_))
    }
}

/// A failure inside the tab-mutation apply transaction.
#[derive(Debug)]
enum TabApplyError {
    /// The changeset failed to apply: rejected back to the tab.
    Apply(String),
    /// The replica or watermark storage failed: hub-fatal.
    Db(diesel::result::Error),
    /// Recording what the apply changed failed: hub-fatal.
    Session(String),
}

/// A reference the mutation leaves broken, which fails its replay or its
/// commit, refuses the mutation, not the hub.
impl From<diesel::result::Error> for TabApplyError {
    fn from(err: diesel::result::Error) -> Self {
        match err {
            diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::ForeignKeyViolation,
                info,
            ) => Self::Apply(info.message().to_owned()),
            err => Self::Db(err),
        }
    }
}

impl From<ClientError> for TabApplyError {
    fn from(err: ClientError) -> Self {
        match err {
            ClientError::Db(err) => Self::from(err),
            refusal => Self::Apply(refusal.to_string()),
        }
    }
}

/// DDL for the hub's durable per-tab mutation watermark, attached apart from
/// `main` and the shared store so the worker's capture never uploads it.
const HUB_META_DDL: &str = "CREATE TABLE IF NOT EXISTS connetto_hub._tab_mutations \
    (client_id BLOB NOT NULL PRIMARY KEY, last_seq BIGINT NOT NULL)";

/// DDL for the local tier's durable per-tab mutation watermark. It lives
/// in the tier database itself so it advances in the same transaction as
/// the apply, as the server's writer frontier advances with its settle.
///
/// Qualified, because `CREATE TABLE` with a bare name would land in `main`.
/// Every later read and write of it is unqualified and typed, since a bare
/// name resolves across attached databases and `local_tier_tables` keeps
/// connetto's own tables out of the set a caller can name.
const LOCAL_META_DDL: &str = "CREATE TABLE IF NOT EXISTS connetto_local._connetto_tab_mutations \
    (client_id BLOB NOT NULL PRIMARY KEY, last_seq BIGINT NOT NULL)";

/// Typed schema for the local tier watermark table, which lives in the
/// ATTACHED `connetto_local` database. The declaration names no schema and
/// does not need to: a bare table name resolves across attached databases,
/// and the replica never holds a table of this name. The hub meta watermark
/// cannot do the same, because `connetto_hub._tab_mutations` collides with
/// nothing but is created under a schema `diesel::table!` will not model, so
/// those queries stay `sql_query`.
mod local_schema {
    diesel::table! {
        /// Per-tab durable write counter, the browser mirror of the server's
        /// mutation watermark.
        _connetto_tab_mutations (client_id) {
            /// Which tab the counter belongs to.
            client_id -> rosetta_uuid::sql_types::Uuid,
            /// The highest sequence that tab has durably uploaded.
            last_seq -> diesel::sql_types::BigInt,
        }
    }
}

/// One registered tab subscription and the tables its query reads.
struct TabSub {
    sub_id: String,
    tables: HashSet<String>,
    /// Whether its snapshot was read over unsettled writes, the only way a
    /// tab comes to hold another tab's provisional rows.
    unsettled: bool,
}

/// One aggregate subscription multiplexed onto the worker connection.
///
/// The worker replica holds only authorized rows, so a global aggregate
/// cannot be computed from it: the hub registers a private upstream
/// subscription on the worker connection and demultiplexes each pushed
/// [`AggregateColumns`] and [`AggregateUpdate`] back to the owning tab under
/// its own sub id. The spec is retained so [`hub_recover`] re-declares the
/// upstream after a resume.
struct AggRoute {
    tab: TabId,
    tab_sub: String,
    spec: SubscriptionSpec,
}

/// The blank twin database used for generic snapshots.
#[derive(Default)]
struct BlankState {
    /// Whether the blank database is attached to the worker connection yet.
    attached: bool,
    /// Tables whose empty twin already exists in the blank schema.
    tables: HashSet<String>,
}

/// The attach name of the device-private tier on the worker connection. It is
/// the client's own `ATTACH` alias, and the hub reads and writes those tables
/// through the worker connection rather than opening the file a second time:
/// the browser's storage pool gives two connections to one file a single
/// underlying handle and two page caches, which is not a thing SQLite can be
/// asked to survive.
const LOCAL_SCHEMA: &str = "connetto_local";

/// The name of a connection's own database, which is where the synced replica
/// lives. Named so a snapshot reads the same way for either tier.
const MAIN_SCHEMA: &str = "main";

/// The attach name of the device-wide shared store on the worker connection.
/// Its rows belong to every identity of the device, so a snapshot of them is
/// served from this attached schema rather than from the identity's own
/// replica, which holds only the layout's readers onto them.
const SHARED_SCHEMA: &str = "connetto_shared";

/// The schema the hub's own durable state is attached under.
const HUB_SCHEMA: &str = "connetto_hub";

struct WriteRoute {
    tab: TabId,
    tab_sequence: u64,
    acknowledged: bool,
    settled: bool,
}

/// Core state threaded through the hub loop.
#[derive(Default)]
struct HubState {
    tabs: HashMap<TabId, TabState>,
    audits: AuditRequests,
    /// Routes remain until both the acknowledgement and the end of the
    /// settlement arrive.
    seq_map: BTreeMap<(WriterRef, u64), WriteRoute>,
    /// Tables whose dropped provisional rows a tab may still hold.
    dropped_tables: HashSet<String>,
    blank: BlankState,
    /// Lowercased names of the device-private tables the worker connection has
    /// attached, empty when this run serves no tier. Writes to them commit on
    /// the worker connection and can never reach the server, because the
    /// outbox records no table of the tier.
    local_tables: HashSet<String>,
    /// Whether the hub can currently reach the server, so a tab arriving later
    /// is told the current answer rather than having to wait for the next
    /// change, which may never come.
    sync_status: SyncStatus,
    /// The keyed application tables of a standalone worker's replica, whose
    /// writes the hub captures and fans out as their terminal authority,
    /// `None` for a worker with a server (R121).
    standalone_tables: Option<Vec<String>>,
    /// The stream a standalone worker's script reads each committed write
    /// from, `None` for a worker with a server (R121).
    changes: Option<tokio::sync::broadcast::Sender<StandaloneChange>>,
    /// The worker's gate state, as the hub's gate controller last said it, so
    /// a tab arriving while the gate is locked starts refusing. `None` until
    /// the gate has been installed and said a state.
    gate: Option<GateState>,
    /// Aggregate subscriptions multiplexed onto the worker connection,
    /// keyed by the private upstream sub id the hub registered
    /// (`agg-{tab}-{sub}`). Each entry demuxes the worker's
    /// [`AggregateColumns`] and [`AggregateUpdate`] back to the owning tab.
    agg_routes: HashMap<String, AggRoute>,
    /// Tables backing each row upstream subscription, keyed by the worker's
    /// upstream sub id, from the reconnect specs. Used to fan an upstream
    /// [`ClientEvent::FullResync`] out to the tab subscriptions reading those
    /// tables.
    resync_tables: HashMap<String, HashSet<String>>,
    /// Worker upstream subs currently between an upstream `FullResync` and the
    /// fresh snapshot's end, each with the reason it arrived with. Their
    /// `SnapshotEnd` triggers the tab re-snapshot, which carries that reason on
    /// rather than restating one cause as another.
    resyncing: HashMap<String, FullResyncReason>,
    /// Upstream subscriptions the server has refused, keyed by the worker's
    /// upstream sub id, each with how. A tab reading a table every upstream
    /// for it has been refused gets the server's answer instead of a snapshot
    /// that never arrives.
    refused_upstreams: HashMap<String, Refused>,

    /// Resolves waiting on a server ticket answer, each with the tab and
    /// request to answer and the `performance.now` instant its wait ends.
    pending_resolve: Vec<PendingHubResolve>,

    /// Fetches waiting on a server ticket answer, each with the tab and
    /// request to answer and the `performance.now` instant its wait ends.
    pending_fetch: Vec<PendingHubFetch>,

    /// Files a fetch request already restored, keyed by the tab and request
    /// it arrived for, so the answer can list them beside the tickets still
    /// in flight.
    fetch_arrived: HashMap<(TabId, u64), Vec<FileId>>,

    /// The worker's armed resend of writes the server deferred, with the
    /// monotonic reading it falls due at, so arriving frames never restart it.
    resend: Option<(ResendTimer, Duration)>,

    /// The worker's share-key generation the tabs were last told about.
    stated_generation: u64,
    /// The share-key timer the hub last woke on, so an unmoved deadline is not
    /// slept on again.
    fired_key_timer: Option<ShareKeyTimer>,
    /// The worker drain's owed dial, with the monotonic reading it falls due at,
    /// kept the same way as the resend (R31).
    drain: Option<(DrainTimer, Duration)>,
    /// The worker's major's sunset, in seconds since the Unix epoch, when the
    /// worker's acknowledgement named one (R107). A tab handshaking while the
    /// hub knows it learns it from its own ack, and a tab already handshaken
    /// hears the relay frame the first time the hub learns it.
    sunset: Option<u64>,
    /// The worker's unsynced work as the tabs were last told it, which a tab
    /// handshaking later hears at once.
    stated_unsynced: UnsyncedWork,
    /// The declaration conflicts the worker raised while the gate was locked,
    /// which the unlock states to every tab.
    held_conflicts: Vec<TabDeclarationConflict>,
    /// A wake owed a probe at the next cycle turn or answered by recovery.
    catch_up_owed: bool,
    push_error: Option<ClientError>,
}

/// One resolve whose ticket request is in flight, kept in the hub state so
/// the wait costs a slot rather than the event loop.
struct PendingHubResolve {
    tab: TabId,
    request_id: u64,
    ticket: PendingConnectionResolve,
    /// The monotonic reading by which the tab hears at the latest.
    deadline: Duration,
}

/// One fetched-file ticket still in flight for a `FetchPinned` request, kept
/// in the hub state so the wait costs a slot rather than the event loop.
struct PendingHubFetch {
    tab: TabId,
    request_id: u64,
    file_id: FileId,
    ticket: PendingConnectionResolve,
    /// The monotonic reading by which the request hears at the latest.
    deadline: Duration,
}

/// Handle for attaching tabs to a running hub. Cloneable, and every clone
/// plus every live shovel keeps the hub pump alive.
#[derive(Clone)]
pub struct RelayHub {
    events: UnboundedSender<HubEvent>,
    next_tab: Arc<AtomicU64>,
    /// The worker's gate controller, armed by [`crate::gate::install_worker_gate`].
    /// Its sink states each transition into the hub's event intake, which
    /// forwards it to the tabs.
    gate: Rc<GateController>,
    /// The stream of a standalone worker's committed writes, never sent on
    /// by a hub with a server (R121).
    changes: tokio::sync::broadcast::Sender<StandaloneChange>,
}

/// Upstream reconnect wiring for a hub: how to make fresh server
/// connections, how to wait between attempts, when to give up, and which
/// upstream subscriptions to re-declare after a resume.
pub struct HubReconnect<F, S> {
    /// Makes fresh transports toward the server.
    pub factory: F,
    /// Waits between attempts.
    pub sleeper: S,
    /// Backoff and retry budget.
    pub policy: ReconnectPolicy,
    /// The hub's own upstream subscriptions, re-declared after every
    /// resume so the server streams retained changes from the cursor.
    pub upstream: Vec<(String, SubscriptionSpec)>,
}

/// Factory type for hubs configured without reconnect. Never invoked.
struct NoFactory<U>(core::marker::PhantomData<fn() -> U>);

impl<U> TransportFactory for NoFactory<U>
where
    U: Transport + MaybeSend + 'static,
{
    type Transport = U;
    type Error = core::convert::Infallible;

    fn connect(
        &mut self,
    ) -> impl Future<Output = Result<Self::Transport, Self::Error>> + MaybeSend {
        core::future::pending()
    }
}

/// Sleeper type for hubs configured without reconnect. Never invoked.
struct NoSleep;

impl Sleeper for NoSleep {
    fn sleep(
        &mut self,
        _duration: core::time::Duration,
    ) -> impl Future<Output = ()> + MaybeSend + use<> {
        core::future::ready(())
    }
}

impl RelayHub {
    /// Build a hub around a connected, subscribed worker connection.
    ///
    /// `hub_meta` is the database attached for the hub's own durable state
    /// (the per-tab mutation watermarks): a sahpool-backed file name in the
    /// DB worker, derived per account at [`crate::storage::hub_meta_db_name`]
    /// so each identity's state opens under its own key, `:memory:` in tests.
    /// `local` is the device-local tier the
    /// hub serves alongside the worker replica, `None` when there are no
    /// local tables. Returns the handle, the pump future to spawn (it runs
    /// until the upstream session closes, the upstream fails, or every
    /// handle and shovel is gone), and the notice stream. Dropping the
    /// notice receiver is fine when the owner has no platform glue to run.
    ///
    /// # Errors
    ///
    /// [`RelayError::Replica`] when attaching the hub meta database fails.
    #[expect(
        clippy::type_complexity,
        reason = "the tuple is the constructor contract"
    )]
    pub fn new<U>(
        worker: ConnettoConnection<U>,
        hub_meta: &str,
    ) -> Result<
        (
            Self,
            impl Future<Output = Result<(), RelayError>> + use<U>,
            UnboundedReceiver<HubNotice>,
        ),
        RelayError,
    >
    where
        U: Transport + MaybeSend + 'static,
        U::Error: core::fmt::Display,
    {
        Self::build(
            worker,
            hub_meta,
            None::<HubReconnect<NoFactory<U>, NoSleep>>,
            None,
            None::<NoSleep>,
        )
    }

    /// Like [`new`](Self::new), but the hub survives upstream transport
    /// drops: it backs off per the policy, obtains a fresh connection,
    /// resumes the session with the highest applied cursor, and re-declares
    /// its upstream subscriptions. Tabs keep reading the replica during the
    /// outage and their queued frames are served after the resume. A
    /// refusal the hub's build can never attach under ends the hub instead,
    /// telling every attached tab the typed fatal it already tells a
    /// refused tab, and a live `ServerClosed` of that class skips the first
    /// redial.
    ///
    /// # Errors
    ///
    /// [`RelayError::Replica`] when attaching the hub meta database fails.
    #[expect(
        clippy::type_complexity,
        reason = "the tuple is the constructor contract"
    )]
    pub fn with_reconnect<U, F, S>(
        worker: ConnettoConnection<U>,
        hub_meta: &str,
        reconnect: HubReconnect<F, S>,
    ) -> Result<
        (
            Self,
            impl Future<Output = Result<(), RelayError>> + use<U, F, S>,
            UnboundedReceiver<HubNotice>,
        ),
        RelayError,
    >
    where
        U: Transport + MaybeSend + 'static,
        U::Error: core::fmt::Display,
        F: TransportFactory<Transport = U>,
        S: Sleeper,
    {
        Self::build(worker, hub_meta, Some(reconnect), None, None::<NoSleep>)
    }

    /// Builds a content-aware reconnecting hub whose transfers run under
    /// `content_http`, which carries the deployment's idle bound.
    ///
    /// # Errors
    ///
    /// [`RelayError::Content`] when content setup fails or [`RelayError::Replica`] when hub metadata cannot attach.
    #[expect(
        clippy::type_complexity,
        reason = "the tuple is the constructor contract"
    )]
    pub fn with_reconnect_and_content<U, F, S>(
        worker: ConnettoConnection<U>,
        hub_meta: &str,
        reconnect: HubReconnect<F, S>,
        content: ContentArchive<BrowserStore>,
        content_http: BrowserHttp,
    ) -> Result<
        (
            Self,
            impl Future<Output = Result<(), RelayError>> + use<U, F, S>,
            UnboundedReceiver<HubNotice>,
        ),
        RelayError,
    >
    where
        U: Transport + MaybeSend + 'static,
        U::Error: core::fmt::Display,
        F: TransportFactory<Transport = U>,
        S: Sleeper + Clone,
    {
        let content_sleeper = reconnect.sleeper.clone();
        Self::build(
            worker,
            hub_meta,
            Some(reconnect),
            Some(HubContent {
                archive: content,
                http: content_http,
            }),
            Some(content_sleeper),
        )
    }

    #[expect(
        clippy::type_complexity,
        reason = "the tuple is the constructor contract"
    )]
    pub(crate) fn with_reconnect_archive<U, F, S>(
        worker: ConnettoConnection<U>,
        hub_meta: &str,
        reconnect: HubReconnect<F, S>,
        content: Option<ContentArchive<BrowserStore>>,
        content_http: BrowserHttp,
    ) -> Result<
        (
            Self,
            impl Future<Output = Result<(), RelayError>> + use<U, F, S>,
            UnboundedReceiver<HubNotice>,
        ),
        RelayError,
    >
    where
        U: Transport + MaybeSend + 'static,
        U::Error: core::fmt::Display,
        F: TransportFactory<Transport = U>,
        S: Sleeper + Clone,
    {
        let content_sleeper = content.as_ref().map(|_| reconnect.sleeper.clone());
        let content = content.map(|archive| HubContent {
            archive,
            http: content_http,
        });
        Self::build(worker, hub_meta, Some(reconnect), content, content_sleeper)
    }

    /// Shared constructor body behind the two hub flavors: attach the hub
    /// meta database and ensure its schema, ensure the device-private tier's
    /// watermark table when this run has one, then assemble the channels.
    #[expect(
        clippy::type_complexity,
        reason = "the tuple is the constructor contract"
    )]
    fn build<U, F, S, CS>(
        mut worker: ConnettoConnection<U>,
        hub_meta: &str,
        reconnect: Option<HubReconnect<F, S>>,
        content: Option<HubContent>,
        content_sleeper: Option<CS>,
    ) -> Result<
        (
            Self,
            impl Future<Output = Result<(), RelayError>> + use<U, F, S, CS>,
            UnboundedReceiver<HubNotice>,
        ),
        RelayError,
    >
    where
        U: Transport + MaybeSend + 'static,
        U::Error: core::fmt::Display,
        F: TransportFactory<Transport = U>,
        S: Sleeper,
        CS: Sleeper,
    {
        let local_tables = prepare_hub_worker(
            &mut worker,
            hub_meta,
            content.as_ref().map(HubContent::archive),
        )?;
        let standalone_tables = if worker.is_standalone() {
            Some(worker.standalone_tables().map_err(RelayError::from)?)
        } else {
            None
        };
        let (events_tx, events_rx) = unbounded_channel();
        let (changes, _) = tokio::sync::broadcast::channel(STANDALONE_CHANGES);
        #[expect(
            clippy::arc_with_non_send_sync,
            reason = "the gate takes an `Arc` on every target, and a hub stays on one wasm thread"
        )]
        let gate = Rc::new(GateController::new(Arc::new(HubGateSink {
            events: events_tx.downgrade(),
        })));
        let (notices_tx, notices_rx) = unbounded_channel();
        let hub = Self {
            events: events_tx,
            next_tab: Arc::new(AtomicU64::new(0)),
            gate: Rc::clone(&gate),
            changes: changes.clone(),
        };
        Ok((
            hub,
            // The pump holds the whole connection, too large for a caller to
            // keep in its own future.
            Box::pin(async move {
                let mut worker = worker;
                worker.track_relay_notices();
                let state = initial_hub_state(
                    &mut worker,
                    reconnect.as_ref(),
                    local_tables,
                    standalone_tables,
                    changes,
                );
                HubRuntime {
                    worker,
                    state,
                    notices: notices_tx,
                    content,
                    events: events_rx,
                    retry: ContentRetry::default(),
                    walk: WalkState {
                        unswept: true,
                        ..WalkState::default()
                    },
                    gate,
                }
                .run(reconnect, content_sleeper)
                .await
            }),
            notices_rx,
        ))
    }

    /// Attach one tab transport and spawn its shovel task.
    pub fn attach<D>(&self, tab: D) -> TabId
    where
        D: Transport + 'static,
        D::Error: core::fmt::Display,
    {
        self.spawn_tab(tab, None, None)
    }

    /// Attach one message transport together with its internal lane, so the
    /// tab can stage content and ask resolution questions alongside its
    /// sync frames.
    pub fn attach_with_content<S>(&self, mut tab: MessageTransport<S>) -> TabId
    where
        S: MessageSink + Clone + 'static,
    {
        let internal_rx = tab.take_internal_inbox();
        let replier: Box<dyn InternalReplier> = Box::new(InternalLaneReplier(tab.internal_lane()));
        self.spawn_tab(tab, internal_rx, Some(replier))
    }

    /// The hub's gate controller, armed by
    /// [`crate::gate::install_worker_gate`].
    pub(crate) fn gate(&self) -> &Rc<GateController> {
        &self.gate
    }

    fn spawn_tab<D>(
        &self,
        tab: D,
        internal_rx: Option<futures_channel::mpsc::UnboundedReceiver<InternalInbound>>,
        replier: Option<Box<dyn InternalReplier>>,
    ) -> TabId
    where
        D: Transport + 'static,
        D::Error: core::fmt::Display,
    {
        // Relaxed: pure id allocation, nothing orders against it.
        let id = self.next_tab.fetch_add(1, Ordering::Relaxed);
        let (out_tx, out_rx) = unbounded_channel();
        // Queued before the shovel exists, so the core learns the tab
        // before its first frame can possibly arrive on the same channel.
        let _ = self.events.send(HubEvent::Attached(id, out_tx));
        wasm_bindgen_futures::spawn_local(shovel(
            id,
            tab,
            out_rx,
            internal_rx,
            replier,
            self.events.clone(),
        ));
        id
    }

    /// Disconnect one tab, as when its liveness lock reports it dead. The
    /// core drops the tab's state, which closes its transport politely.
    pub fn kill(&self, tab: TabId) {
        let _ = self.events.send(HubEvent::Kill(tab));
    }

    /// Probe the standing link or end its retry wait no sooner than a rate-limited refusal's floor.
    pub fn catch_up(&self) {
        let _ = self.events.send(HubEvent::CatchUp);
    }

    /// Bind the page's push token on the upstream connection.
    pub fn bind_push(&self, binding: connetto_core::messages::PushBinding) {
        let _ = self.events.send(HubEvent::PushBinding(binding));
    }

    /// Report whether any tab is visible.
    pub fn set_presence(&self, foreground: bool) {
        let _ = self.events.send(HubEvent::Presence(foreground));
    }

    /// Returns a snapshot of mutations and content files not yet acknowledged.
    ///
    /// # Errors
    ///
    /// [`HubGone`] when the core has ended, so no answer will come.
    pub async fn unsynced(&self) -> Result<PendingWork, HubGone> {
        self.ask(HubEvent::Unsynced).await
    }

    /// Take the worker's identity out of the shared store, as
    /// [`ConnettoConnection::leave_shared_store`](connetto_client::ConnettoConnection::leave_shared_store)
    /// does, undoing its unsent shared writes when `discard_unsent`.
    ///
    /// # Errors
    ///
    /// [`LeaveSharedRefused::Gone`] when the core has ended, and
    /// [`LeaveSharedRefused::Store`] when the shared store could not be read
    /// or written.
    pub async fn leave_shared_store(
        &self,
        discard_unsent: bool,
    ) -> Result<connetto_client::SharedDeparture, LeaveSharedRefused> {
        Ok(self
            .ask(|reply| HubEvent::LeaveShared(discard_unsent, reply))
            .await??)
    }

    /// Undo a closed account's queued shared writes and remove its presence.
    ///
    /// Changesets must be supplied newest first.
    ///
    /// # Errors
    ///
    /// [`LeaveSharedRefused`] when the hub is gone or the shared transaction fails.
    pub async fn forget_shared_identity(
        &self,
        identity: String,
        changesets: Vec<Vec<u8>>,
    ) -> Result<(), LeaveSharedRefused> {
        self.ask(|reply| HubEvent::ForgetShared(identity, changesets, reply))
            .await??;
        Ok(())
    }

    /// A zip archive of the worker's local data, scoped as requested.
    ///
    /// The worker connection is the only durable copy in this topology.
    ///
    /// # Errors
    ///
    /// [`ExportRefused::Gone`] when the core has ended.
    /// [`ExportRefused::Failed`] when the core answered and the export failed.
    pub async fn export_local_data(
        &self,
        scope: ExportScope,
    ) -> Result<web_sys::Blob, ExportRefused> {
        self.ask(|reply| HubEvent::Export(scope, reply))
            .await?
            .map_err(|err| ExportRefused::Failed(err.to_string()))
    }

    /// Apply an archive to the worker connection: device-private rows and
    /// queued writes. Every clash resolves in the file's favour.
    ///
    /// Returns the outcome and the number of rows where the file won over a
    /// locally held version.
    ///
    /// # Errors
    ///
    /// [`ImportRefused::Gone`] when the core has ended.
    /// [`ImportRefused::Failed`] when the plan or apply step is refused.
    pub async fn import_local_data(
        &self,
        archive: web_sys::Blob,
    ) -> Result<(ImportOutcome, usize), ImportRefused> {
        self.ask(|reply| HubEvent::Import(archive, reply))
            .await?
            .map_err(|err| ImportRefused::Failed(err.to_string()))
    }

    /// Acknowledge lost content files, so pending-work answers stop naming them.
    ///
    /// # Errors
    ///
    /// [`ForgetRefused::Gone`] when the core has ended.
    /// [`ForgetRefused::Failed`] when the replica write failed.
    pub async fn forget_retired_content(&self, files: Vec<FileId>) -> Result<(), ForgetRefused> {
        self.ask(|reply| HubEvent::ForgetRetired(files, reply))
            .await?
            .map_err(|err| ForgetRefused::Failed(err.to_string()))
    }

    /// Every refused outbox entry with its permanent refusal detail.
    ///
    /// Answered from the replica, so it is served while the connection is idle
    /// and interrupts an attach, the same class as [`forget_retired_content`](Self::forget_retired_content).
    ///
    /// # Errors
    ///
    /// [`RefusedContentRefused::Gone`] when the core has ended.
    /// [`RefusedContentRefused::Failed`] when the replica read failed.
    pub async fn refused_content(&self) -> Result<Vec<(FileId, String)>, RefusedContentRefused> {
        self.ask(HubEvent::RefusedContent)
            .await?
            .map_err(|err| RefusedContentRefused::Failed(err.to_string()))
    }

    /// Clears the refusal mark on one outbox entry so the next walk attempts it.
    ///
    /// Answered from the replica and wakes the outbox driver wherever the
    /// request was served, so neither a reconnect nor an import is needed.
    ///
    /// # Errors
    ///
    /// [`RetryRefusalRefused::Gone`] when the core has ended.
    /// [`RetryRefusalRefused::Failed`] when the replica write failed.
    pub async fn retry_refused(&self, file_id: FileId) -> Result<(), RetryRefusalRefused> {
        self.ask(|reply| HubEvent::RetryRefused(file_id, reply))
            .await?
            .map_err(|err| RetryRefusalRefused::Failed(err.to_string()))
    }

    /// Queue one request the core answers on its own channel, and wait for it.
    async fn ask<T>(
        &self,
        request: impl FnOnce(futures_channel::oneshot::Sender<T>) -> HubEvent,
    ) -> Result<T, HubGone> {
        let (reply, answer) = futures_channel::oneshot::channel();
        self.events.send(request(reply)).map_err(|_| HubGone)?;
        answer.await.map_err(|_| HubGone)
    }

    /// Follow a standalone worker's committed writes, each the visitor's,
    /// a colleague's or a reset (R121).
    pub(crate) fn standalone_changes(&self) -> tokio::sync::broadcast::Receiver<StandaloneChange> {
        self.changes.subscribe()
    }

    /// Run `write` as `colleague` on a standalone worker's replica in one
    /// hub turn, waiting at most `bound` for the turn to answer (R121).
    ///
    /// # Errors
    ///
    /// [`ColleagueRefused::Gone`] when the hub has ended,
    /// [`ColleagueRefused::Unanswered`] past `bound`, and
    /// [`ColleagueRefused::Failed`] with what the replica refused.
    pub(crate) async fn colleague(
        &self,
        colleague: Colleague,
        write: ColleagueWrite,
        bound: Duration,
    ) -> Result<(), ColleagueRefused> {
        let (reply, answer) = futures_channel::oneshot::channel();
        self.events
            .send(HubEvent::Colleague(colleague, write, reply))
            .map_err(|_| ColleagueRefused::Gone)?;
        let elapsed = core::pin::pin!(crate::workers::sleep(bound));
        match futures_util::future::select(answer, elapsed).await {
            futures_util::future::Either::Left((Ok(outcome), _)) => {
                outcome.map_err(ColleagueRefused::Failed)
            }
            futures_util::future::Either::Left((Err(_), _)) => Err(ColleagueRefused::Gone),
            futures_util::future::Either::Right(_) => Err(ColleagueRefused::Unanswered(bound)),
        }
    }
}

/// A hub's content wiring: the archive it walks and the transport its
/// transfers run under, which carries the deployment's idle bound.
struct HubContent {
    archive: ContentArchive<BrowserStore>,
    http: BrowserHttp,
}

impl HubContent {
    /// The archive every content read and write goes through.
    const fn archive(&self) -> &ContentArchive<BrowserStore> {
        &self.archive
    }
}

fn prepare_hub_worker<U: Transport>(
    worker: &mut ConnettoConnection<U>,
    hub_meta: &str,
    content: Option<&ContentArchive<BrowserStore>>,
) -> Result<HashSet<String>, RelayError> {
    if let Some(content) = content {
        content.install(worker)?;
    }
    // The tabs' connections ack the courier notices the worker relays, so
    // the worker holds each frame until a tab does (R78 decision 41 as
    // amended).
    worker.relay_courier_notices();
    // Hub metadata must share the replica codec and key salt.
    connetto_client::harden::attach_in_window(
        worker.conn(),
        hub_meta,
        HUB_SCHEMA,
        connetto_client::harden::AttachPermits::CreateAndWrite,
    )?;
    connetto_client::cipher::set_page_cache(worker.conn(), Some(HUB_SCHEMA))?;
    worker.conn().batch_execute(HUB_META_DDL)?;
    let local_tables = worker.local_tables().clone();
    if !local_tables.is_empty() {
        worker.conn().batch_execute(LOCAL_META_DDL)?;
    }
    Ok(local_tables)
}

/// The reply leg of an attached tab's internal lane, boxed shape for the
/// shovel so the lane's sink type stays private to the attach call.
trait InternalReplier {
    /// Post one internal message to the tab.
    ///
    /// # Errors
    ///
    /// [`MessageTransportError::Sink`] when the browser refuses the post.
    fn post(&self, json: &[u8], blob: Option<&web_sys::Blob>) -> Result<(), MessageTransportError>;
}

struct InternalLaneReplier<S: MessageSink>(InternalLane<S>);

impl<S: MessageSink> InternalReplier for InternalLaneReplier<S> {
    fn post(&self, json: &[u8], blob: Option<&web_sys::Blob>) -> Result<(), MessageTransportError> {
        self.0.post_internal(json, blob)
    }
}

/// The per-tab I/O task: owns the transport, feeds inbound frames and
/// internal messages to the core, writes outbound frames and internal
/// replies, and closes the transport when the core drops the tab.
async fn shovel<D>(
    id: TabId,
    mut tab: D,
    mut out_rx: UnboundedReceiver<TabOut>,
    mut internal_rx: Option<futures_channel::mpsc::UnboundedReceiver<InternalInbound>>,
    replier: Option<Box<dyn InternalReplier>>,
    events: UnboundedSender<HubEvent>,
) where
    D: Transport,
    D::Error: core::fmt::Display,
{
    loop {
        // Cancel safety: every leg parks on an mpsc backed receive, which
        // loses nothing when dropped, and sends on the transports this hub
        // runs over (loopback and message ports) complete in one poll, so a
        // losing branch is only ever dropped while parked.
        //
        // Biased on purpose: the content lane and the codec frames share one
        // message port, so a staged blob is posted before the mutation that
        // names it, and poll order here is the only thing that keeps that
        // order at the hub. A fair select could deliver the mutation first
        // and lose the pairing. The handshake needs no such guard: a tab
        // stages only after its ack round trip, which the hub already
        // answered.
        tokio::select! {
            biased;
            inbound = async {
                match internal_rx.as_mut() {
                    Some(rx) => rx.next().await,
                    None => std::future::pending::<Option<InternalInbound>>().await,
                }
            } => match inbound {
                Some(inbound) => match ContentFrame::from_json(&inbound.json) {
                    Some(frame) => {
                        if events
                            .send(HubEvent::Internal(id, frame, inbound.blob))
                            .is_err()
                        {
                            break;
                        }
                    }
                    None => {
                        tracing::warn!(tab = %id, "relay hub dropped an undecodable internal frame");
                    }
                },
                // The lane ended with its transport; parking on a closed
                // channel would spin until the frame leg catches up.
                None => break,
            },
            frame = tab.recv() => match frame {
                Ok(Some(frame)) => {
                    if events.send(HubEvent::from_frame(id, frame)).is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => break,
            },
            out = out_rx.recv() => match out {
                Some(TabOut::Control(message)) => {
                    if tab.send_control(message).await.is_err() {
                        break;
                    }
                }
                Some(TabOut::Bulk(message)) => {
                    if tab.send_bulk(message).await.is_err() {
                        break;
                    }
                }
                Some(TabOut::Internal(json, blob)) => {
                    // Only core replies reach this arm, and only tabs
                    // attached with a lane receive them.
                    if let Some(replier) = &replier {
                        let _ = replier.post(&json, blob.as_ref());
                    }
                }
                None => {
                    let _ = tab.close().await;
                    break;
                }
            },
        }
    }
    let _ = events.send(HubEvent::Gone(id));
}

fn initial_hub_state<U, F, S>(
    worker: &mut ConnettoConnection<U>,
    reconnect: Option<&HubReconnect<F, S>>,
    local_tables: HashSet<String>,
    standalone_tables: Option<Vec<String>>,
    changes: tokio::sync::broadcast::Sender<StandaloneChange>,
) -> HubState
where
    U: Transport,
{
    let sync_status = if standalone_tables.is_some() {
        SyncStatus::Standalone
    } else if worker.is_connected() {
        SyncStatus::Connected
    } else {
        SyncStatus::Offline
    };
    let mut state = HubState {
        local_tables,
        sync_status,
        changes: standalone_tables.is_some().then_some(changes),
        standalone_tables,
        stated_generation: worker.share_key_generation(),
        ..HubState::default()
    };
    if let Some(driver) = reconnect {
        for (sub_id, spec) in &driver.upstream {
            if spec.shape == SubscriptionShape::Rows
                && let Ok(tables) = worker.subscription_tables(spec)
            {
                state.resync_tables.insert(sub_id.clone(), tables);
            }
        }
        // The worker already recorded the upstream subscriptions the server
        // refused before the hub existed, so later tabs learn of them.
        for (sub_id, refused) in worker.refused_subscriptions() {
            if state.resync_tables.contains_key(sub_id) {
                state
                    .refused_upstreams
                    .insert(sub_id.clone(), refused.clone());
            }
        }
    }
    state
}

#[derive(Default)]
struct ContentRetry {
    policy: ReconnectPolicy,
    attempt: u32,
    delay: Option<core::time::Duration>,
    flush: ContentFlushState,
    /// The held-files drain walk's rotation and in-flight ticket (R31).
    held_flush: ContentFlushState,
}
impl ContentRetry {
    fn schedule(&mut self, queued: bool, progressed: bool) {
        match (queued, progressed) {
            (false, _) => self.attempt = 0,
            (true, true) => {
                self.attempt = 0;
                self.delay = Some(core::time::Duration::ZERO);
            }
            (true, false) => {
                self.attempt = self.attempt.saturating_add(1);
                self.delay = Some(self.policy.backoff(self.attempt));
            }
        }
    }
}

enum ContentWalk {
    Complete { queued: bool, progressed: bool },
    Interrupted(Option<HubEvent>),
    Prepare,
}

impl ContentWalk {
    async fn wait(
        state: &mut HubState,
        events: &mut UnboundedReceiver<HubEvent>,
        key_timer: Option<connetto_client::ShareKeyTimer>,
    ) -> Self {
        tokio::select! {
            event = events.recv() => Self::Interrupted(event),
            () = wait_share_keys(key_timer) => Self::Prepare,
            completion = state.audits.next() => {
                state.audits.complete(&state.tabs, completion);
                Self::Prepare
            }
        }
    }
}

/// Everything one hub task owns: the worker connection, tab state, the notice
/// channel, the optional content archive and the transport its transfers run
/// under, the event intake and the content retry schedule.
struct HubRuntime<U: Transport> {
    worker: ConnettoConnection<U>,
    state: HubState,
    notices: UnboundedSender<HubNotice>,
    content: Option<HubContent>,
    events: UnboundedReceiver<HubEvent>,
    /// The worker's gate controller, whose prompt future the cycle drives.
    gate: Rc<GateController>,
    retry: ContentRetry,
    walk: WalkState,
}

/// What the content integrity walk still owes this run.
#[derive(Default)]
struct WalkState {
    /// Outbox files still to be checked for readable bytes.
    unverified: VecDeque<connetto_file_client::FileId>,
    /// Position of the scan over the head file's chunks.
    scan: ChunkScan,
    /// Whether the orphan sweep owes a turn, set at the start and by every import.
    unswept: bool,
    /// Whether a failed sweep is waiting for the content retry timer.
    sweep_waiting: bool,
    /// Orphaned chunks the sweep has listed and not yet deleted.
    orphans: VecDeque<connetto_file_client::ChunkHash>,
    /// Whether a commit has queued work the outbox driver has not been told about.
    outbox_wake: bool,
}

impl WalkState {
    /// Restart the scan, orphan listing and outbox after an import can restore missing chunks.
    fn rewalk_after_import(&mut self) {
        self.scan = ChunkScan::default();
        self.unswept = true;
        self.sweep_waiting = false;
        self.orphans.clear();
        self.outbox_wake = true;
    }
}

/// Chunks read per integrity turn, small enough that a turn cannot hold the cycle.
const VERIFY_CHUNK_BUDGET: usize = 8;

/// Orphaned chunks deleted per turn, for the same reason.
const DISCARD_BUDGET: usize = 8;

/// Why one hub cycle woke.
enum Wake {
    /// The content retry timer elapsed.
    Content,
    /// A tab or application request arrived.
    Local(Option<HubEvent>),
    /// The worker connection completed a protocol step.
    Upstream(Result<Option<ClientEvent>, ClientError>),
    /// The content integrity walk has a file left to check.
    Verify,
    /// A content ticket wait, for a resolve or a fetch, ran out while the hub
    /// served everything else.
    Ticket,
    /// The worker's resend of the writes the server deferred fell due.
    Resend,
    /// The worker's keepalive deadline fell due.
    Keepalive(KeepaliveTimer),
    /// The worker's drain of an older major's held work owes its dial (R31).
    Drain,
    /// The worker's gate prompt resolved.
    Gate(Option<GateAskOutcome>),
    /// The worker's share-key work fell due.
    ShareKeys,
    /// An owned audit wait completed or was cancelled.
    Audit(AuditCompletion),
}

enum AuditTurn {
    Ready,
    Event(Option<HubEvent>),
}

/// Releases completed waits while keeping a blocked audit send interruptible.
async fn maintain_audits<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    events: &mut UnboundedReceiver<HubEvent>,
) -> Result<AuditTurn, ClientError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    state.audits.reap(&state.tabs);
    loop {
        tokio::select! {
            biased;
            result = worker.process_courier_audit() => {
                result?;
                return Ok(AuditTurn::Ready);
            }
            completion = state.audits.next() => {
                state.audits.complete(&state.tabs, completion);
            }
            event = events.recv() => return Ok(AuditTurn::Event(event)),
        }
    }
}

enum DrainStep {
    Finished(Result<(), ClientError>),
    Interrupted(Option<HubEvent>),
    Closed,
}

/// Audit work can release the worker borrowed by a drain handshake.
async fn wait_drain_attempt(
    attempt: impl Future<Output = Result<(), ClientError>>,
    state: &mut HubState,
    events: &mut UnboundedReceiver<HubEvent>,
    deferred: &mut VecDeque<HubEvent>,
) -> DrainStep {
    tokio::pin!(attempt);
    loop {
        tokio::select! {
            result = &mut attempt => return DrainStep::Finished(result),
            completion = state.audits.next() => {
                state.audits.complete(&state.tabs, completion);
                return DrainStep::Interrupted(None);
            }
            event = events.recv() => {
                let Some(event) = event else {
                    return DrainStep::Closed;
                };
                release_departed_audits(state, &event);
                if audit_bypasses_queue(state, &event) {
                    return DrainStep::Interrupted(Some(event));
                }
                let departed = matches!(&event, HubEvent::Gone(_) | HubEvent::Kill(_));
                deferred.push_back(event);
                if departed {
                    return DrainStep::Interrupted(None);
                }
            }
        }
    }
}

impl<U> HubRuntime<U>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    /// Serve hub events until the intake closes or the connection is beyond recovery.
    async fn run<F, S, CS>(
        mut self,
        mut reconnect: Option<HubReconnect<F, S>>,
        mut sleeper: Option<CS>,
    ) -> Result<(), RelayError>
    where
        U: MaybeSend + 'static,
        F: TransportFactory<Transport = U>,
        S: Sleeper,
        CS: Sleeper,
    {
        self.load_unverified();
        while self.cycle(reconnect.as_mut(), sleeper.as_mut()).await? {}
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one select arms every timer, the keepalive and share-key deadlines among them, beside the gate prompt"
    )]
    async fn cycle<F, S, CS>(
        &mut self,
        reconnect: Option<&mut HubReconnect<F, S>>,
        sleeper: Option<&mut CS>,
    ) -> Result<bool, RelayError>
    where
        U: MaybeSend + 'static,
        F: TransportFactory<Transport = U>,
        S: Sleeper,
        CS: Sleeper,
    {
        if let Some(error) = self.state.push_error.take() {
            return self.serve_upstream(reconnect, Err(error)).await;
        }
        match maintain_audits(&mut self.worker, &mut self.state, &mut self.events).await {
            Ok(AuditTurn::Ready) => {}
            Ok(AuditTurn::Event(event)) => return self.serve_local(event).await,
            Err(error) => return self.serve_upstream(reconnect, Err(error)).await,
        }
        if core::mem::take(&mut self.state.catch_up_owed) {
            return self.catch_up(reconnect).await;
        }
        if let Err(error) = self.worker.process_share_keys(!self.gate.is_locked()).await {
            return self.serve_upstream(reconnect, Err(error)).await;
        }
        if self.walk.outbox_wake {
            // An import commits restored writes and files wherever it was served, so the
            // driver is told here rather than by whichever path served it.
            self.walk.outbox_wake = false;
            self.wake_content()?;
        }
        let unverified = walk_owes(&self.walk);
        let delay = self.retry.delay;
        let content_wait = async {
            match (delay, sleeper) {
                (Some(delay), Some(sleeper)) => sleeper.sleep(delay).await,
                _ => core::future::pending().await,
            }
        };
        tokio::pin!(content_wait);
        // The resolve and fetch waits ride a timer here rather than parking a
        // handler: when one fires, the sweep answers only the waits that have
        // truly elapsed and the loop keeps serving everything else in between.
        let ticket_ms = earliest_wait_ms(
            self.state
                .pending_resolve
                .iter()
                .map(|resolve| resolve.deadline)
                .chain(self.state.pending_fetch.iter().map(|fetch| fetch.deadline)),
        );
        let ticket_wait = async {
            match ticket_ms {
                Some(ms) => sleep_ms(ms).await,
                None => core::future::pending().await,
            }
        };
        tokio::pin!(ticket_wait);
        let resend_ms = resend_deadline_ms(&mut self.state, &self.worker);
        let resend_wait = async {
            match resend_ms {
                Some(ms) => sleep_ms(ms).await,
                None => core::future::pending().await,
            }
        };
        tokio::pin!(resend_wait);
        // Key expiry and the swap's bounds run on the worker's own deadline,
        // which a pump parked on the socket never reaches by itself.
        let key_timer = self.worker.share_key_timer();
        let key_ms = fresh_key_wait_ms(key_timer, self.state.fired_key_timer);
        let key_wait = sleep_or_park(key_ms);
        tokio::pin!(key_wait);
        let keepalive_wait = keepalive_wake(self.worker.keepalive_timer());
        tokio::pin!(keepalive_wait);
        let drain_ms = drain_deadline_ms(&mut self.state, &self.worker);
        let drain_wait = async {
            match drain_ms {
                Some(ms) => sleep_ms(ms).await,
                None => core::future::pending().await,
            }
        };
        tokio::pin!(drain_wait);
        // The in-flight gate prompt, if any, driven alongside the other
        // wakes and handed back to the controller when another wake wins.
        let mut ask = self.gate.take_ask();
        // Each arm only names its wake reason, so a losing branch leaves
        // nothing half applied: every mpsc receive loses nothing when dropped.
        let wake = {
            let Self {
                worker,
                events,
                retry,
                state,
                ..
            } = self;
            let prompting = ask.is_some();
            let ask_wait = async {
                match ask.as_mut() {
                    Some(prompt) => prompt.await,
                    None => core::future::pending().await,
                }
            };
            tokio::pin!(ask_wait);
            tokio::select! {
                () = &mut content_wait => Wake::Content,
                event = events.recv() => Wake::Local(event),
                event = upstream_step(worker),
                    if !retry.flush.is_waiting() && !retry.held_flush.is_waiting() => Wake::Upstream(event),
                // Always ready, so the walk shares the cycle with every other source
                // rather than holding it or being starved by it.
                () = core::future::ready(()), if unverified => Wake::Verify,
                () = &mut ticket_wait, if ticket_ms.is_some() => Wake::Ticket,
                () = &mut resend_wait, if resend_ms.is_some() => Wake::Resend,
                timer = &mut keepalive_wait => Wake::Keepalive(timer),
                () = &mut drain_wait, if drain_ms.is_some() => Wake::Drain,
                outcome = &mut ask_wait, if prompting => Wake::Gate(Some(outcome)),
                () = &mut key_wait, if key_ms.is_some() => Wake::ShareKeys,
                completion = state.audits.next() => Wake::Audit(completion),
            }
        };
        // A losing wake keeps the prompt for the next cycle.
        if !matches!(wake, Wake::Gate(_))
            && let Some(ask) = ask.take()
        {
            self.gate.restore_ask(ask);
        }
        drain_relay_notices(&mut self.worker, &mut self.state)?;
        let served = match wake {
            Wake::Content => self.drive_content(reconnect).await,
            Wake::Local(event) => self.serve_local(event).await,
            Wake::Upstream(Ok(Some(event))) => self.serve_upstream(reconnect, Ok(event)).await,
            Wake::Upstream(Err(error)) => self.serve_upstream(reconnect, Err(error)).await,
            Wake::Upstream(Ok(None)) => {
                self.wake_content()?;
                Ok(true)
            }
            Wake::Gate(outcome) => {
                // The controller applies the outcome and states the
                // transition through its sink.
                self.gate.apply_outcome(&mut ask, outcome);
                Ok(true)
            }
            Wake::Verify => self.verify_turn().await,
            Wake::Ticket => {
                expire_resolves(&mut self.state);
                expire_fetches(&mut self.state);
                Ok(true)
            }
            Wake::Resend => self.dial_resend(reconnect).await,
            Wake::Drain => self.dial_drain(reconnect).await,
            Wake::Keepalive(timer) => self.fire_keepalive(reconnect, timer).await,
            Wake::ShareKeys => self.serve_share_keys(key_timer).await,
            Wake::Audit(completion) => {
                self.state.audits.complete(&self.state.tabs, completion);
                Ok(true)
            }
        };
        // Any wake may have moved the keys, an expiry inside a pump step
        // included, so the tabs hear about it once here.
        if matches!(served, Ok(true)) {
            restate_identity(&mut self.worker, &mut self.state)?;
            restate_unsynced(&mut self.worker, &mut self.state);
        }
        served
    }

    /// Resends the deferred writes the timer has made due, answering a
    /// failed send as an upstream failure.
    async fn dial_resend<F, S>(
        &mut self,
        reconnect: Option<&mut HubReconnect<F, S>>,
    ) -> Result<bool, RelayError>
    where
        U: MaybeSend + 'static,
        F: TransportFactory<Transport = U>,
        S: Sleeper,
    {
        let Some((timer, _)) = self.state.resend.take() else {
            return Ok(true);
        };
        match self.worker.resend_deferred(timer).await {
            Ok(()) => Ok(true),
            // A failed send is the upstream failing, answered like any other.
            Err(err) => self.serve_upstream(reconnect, Err(err)).await,
        }
    }

    /// Dials the drain wire its dial has fallen due, attaching the held
    /// major over the fresh transport (R31).
    async fn dial_drain<F, S>(
        &mut self,
        reconnect: Option<&mut HubReconnect<F, S>>,
    ) -> Result<bool, RelayError>
    where
        U: MaybeSend + 'static,
        F: TransportFactory<Transport = U>,
        S: Sleeper,
    {
        let Some((timer, _)) = self.state.drain.take() else {
            return Ok(true);
        };
        // With no factory there is nothing to dial with, so the held
        // work waits for a hub that has one.
        let Some(driver) = reconnect else {
            return Ok(true);
        };
        let mut deferred = VecDeque::new();
        let result = {
            let worker = &mut self.worker;
            let attempt = async {
                let transport = driver
                    .factory
                    .connect()
                    .await
                    .map_err(|error| ClientError::Transport(error.to_string()))?;
                worker.attach_drain(timer, transport).await
            };
            wait_drain_attempt(attempt, &mut self.state, &mut self.events, &mut deferred).await
        };
        match result {
            DrainStep::Finished(Ok(())) => {}
            DrainStep::Finished(Err(error)) => {
                tracing::warn!(%error, "drain attempt failed");
                self.worker.drain_dial_failed(timer);
            }
            DrainStep::Interrupted(event) => {
                self.worker.cancel_drain_dial(timer);
                if let Some(event) = event {
                    self.serve(event).await?;
                }
            }
            DrainStep::Closed => {
                self.worker.cancel_drain_dial(timer);
                return Ok(false);
            }
        }
        while let Some(event) = deferred.pop_front() {
            self.serve(event).await?;
        }
        // The drain wire is now up, so the content walk may owe a turn (R31).
        self.wake_content()?;
        Ok(true)
    }

    /// Fire the worker's keepalive deadline, recovering as from any loss when
    /// an unanswered probe dropped the transport.
    async fn fire_keepalive<F, S>(
        &mut self,
        reconnect: Option<&mut HubReconnect<F, S>>,
        timer: KeepaliveTimer,
    ) -> Result<bool, RelayError>
    where
        U: MaybeSend + 'static,
        F: TransportFactory<Transport = U>,
        S: Sleeper,
    {
        match self.worker.keepalive_fire(timer).await {
            Ok(()) if self.worker.is_connected() => Ok(true),
            Ok(()) => {
                self.serve_upstream(reconnect, Err(ClientError::NotConnected))
                    .await
            }
            Err(err) => self.serve_upstream(reconnect, Err(err)).await,
        }
    }

    /// Probe the standing link and recover when the probe cannot be sent, a
    /// standalone hub having no link to probe.
    async fn catch_up<F, S>(
        &mut self,
        reconnect: Option<&mut HubReconnect<F, S>>,
    ) -> Result<bool, RelayError>
    where
        U: MaybeSend + 'static,
        F: TransportFactory<Transport = U>,
        S: Sleeper,
    {
        if self.worker.is_standalone() {
            return Ok(true);
        }
        match self.worker.probe_now().await {
            Ok(()) if self.worker.is_connected() => Ok(true),
            Ok(()) => {
                self.serve_upstream(reconnect, Err(ClientError::NotConnected))
                    .await
            }
            Err(error) => self.serve_upstream(reconnect, Err(error)).await,
        }
    }

    /// Run the worker's due share-key work, deferring secret writes while locked.
    async fn serve_share_keys(&mut self, fired: Option<ShareKeyTimer>) -> Result<bool, RelayError> {
        self.state.fired_key_timer = fired;
        self.worker
            .process_share_keys(!hub_locked(&self.state))
            .await?;
        Ok(true)
    }

    async fn serve(&mut self, event: HubEvent) -> Result<(), RelayError> {
        handle_hub_event(
            &mut self.worker,
            &mut self.state,
            &self.notices,
            self.content.as_ref().map(HubContent::archive),
            &mut self.walk,
            event,
        )
        .await
    }

    async fn serve_local(&mut self, event: Option<HubEvent>) -> Result<bool, RelayError> {
        let Some(event) = event else {
            return Ok(false);
        };
        self.serve(event).await?;
        Ok(true)
    }

    async fn serve_upstream<F, S>(
        &mut self,
        reconnect: Option<&mut HubReconnect<F, S>>,
        event: Result<ClientEvent, ClientError>,
    ) -> Result<bool, RelayError>
    where
        U: MaybeSend + 'static,
        F: TransportFactory<Transport = U>,
        S: Sleeper,
    {
        match event {
            // A live close of the terminal class names the refusal a redial
            // would only repeat, so the hub ends over its tabs here.
            Ok(ClientEvent::ServerClosed { reason }) if reason.is_build_mismatch() => {
                refuse_tabs(&self.state, &reason);
                Ok(false)
            }
            Ok(ClientEvent::Closed | ClientEvent::ServerClosed { .. })
            | Err(ClientError::Transport(_) | ClientError::NotConnected) => {
                self.retry.delay = None;
                let Some(driver) = reconnect else {
                    return Ok(false);
                };
                // The drop queued its `Offline` on the worker, and the tabs must hear it
                // before a redial that can hang for as long as the server stays frozen.
                loop {
                    let event = self.worker.pump_one_or(core::future::ready(())).await;
                    drain_relay_notices(&mut self.worker, &mut self.state)?;
                    let Ok(Some(event)) = event else {
                        break;
                    };
                    handle_worker_event(&mut self.worker, &mut self.state, event)?;
                }
                if !self.recover(driver).await? {
                    return Ok(false);
                }
                self.wake_content()?;
                Ok(true)
            }
            Ok(event) => {
                let wake_content = matches!(
                    &event,
                    ClientEvent::Reconnected
                        | ClientEvent::SyncStatus(SyncStatus::Connected)
                        | ClientEvent::MutationApplied { .. }
                );
                // A `lost` flip arrives as an ordinary row change.
                let rows_changed = matches!(
                    &event,
                    ClientEvent::LivePatch { .. }
                        | ClientEvent::SnapshotEnd { .. }
                        | ClientEvent::FullResync { .. }
                );
                let settled_fetches = route_fetch_tickets(&mut self.state, &event);
                handle_worker_event(&mut self.worker, &mut self.state, event)?;
                if !settled_fetches.is_empty() {
                    self.settle_fetches(settled_fetches).await;
                }
                if rows_changed && let Some(content) = &self.content {
                    let archive = content.archive();
                    if archive.heals_lost() {
                        match archive.queue_lost(&mut self.worker) {
                            Ok(queued) if !queued.is_empty() => self.wake_content()?,
                            Ok(_) => {}
                            Err(err) => {
                                tracing::warn!(error = %err, "queueing lost content failed");
                            }
                        }
                    }
                }
                if wake_content {
                    self.wake_content()?;
                }
                Ok(true)
            }
            Err(err) => Err(err.into()),
        }
    }

    async fn recover<F, S>(&mut self, driver: &mut HubReconnect<F, S>) -> Result<bool, RelayError>
    where
        U: MaybeSend + 'static,
        F: TransportFactory<Transport = U>,
        S: Sleeper,
    {
        // The redial answers a wake still owed.
        self.state.catch_up_owed = false;
        let mut deferred = VecDeque::new();
        let mut context = RecoveryContext {
            worker: &mut self.worker,
            state: &mut self.state,
            notices: &self.notices,
            content: self.content.as_ref().map(HubContent::archive),
            events: &mut self.events,
            deferred: &mut deferred,
            walk: &mut self.walk,
            gate: &self.gate,
            min_wait: None,
            woken: false,
        };
        hub_recover(&mut context, driver).await
    }

    /// Walk the content outbox once, then reschedule the driver from what the walk left.
    async fn drive_content<F, S>(
        &mut self,
        reconnect: Option<&mut HubReconnect<F, S>>,
    ) -> Result<bool, RelayError>
    where
        U: MaybeSend + 'static,
        F: TransportFactory<Transport = U>,
        S: Sleeper,
    {
        self.retry.delay = None;
        self.walk.sweep_waiting = false;
        if self.content.is_none() {
            return Ok(true);
        }
        let (mut queued, mut progressed) = match self.flush_content().await? {
            ContentWalk::Complete { queued, progressed } => (queued, progressed),
            ContentWalk::Interrupted(Some(event)) => {
                self.serve(event).await?;
                self.retry.schedule(true, true);
                return Ok(true);
            }
            ContentWalk::Interrupted(None) => return Ok(false),
            ContentWalk::Prepare => {
                self.retry.schedule(true, true);
                return Ok(true);
            }
        };
        let held_interruption = match self.drive_held_content().await? {
            Some(ContentWalk::Complete {
                queued: held_queued,
                progressed: held_progressed,
            }) => {
                queued |= held_queued;
                progressed |= held_progressed;
                None
            }
            Some(ContentWalk::Interrupted(Some(event))) => {
                self.serve(event).await?;
                queued = true;
                None
            }
            Some(ContentWalk::Interrupted(None)) => Some(false),
            Some(ContentWalk::Prepare) => Some(true),
            None => None,
        };
        if progressed {
            // An uploaded file is no longer unsent, so retention can release it.
            self.walk.unswept = true;
            self.walk.sweep_waiting = false;
        }
        if let Some(keep_running) = held_interruption {
            if keep_running {
                self.retry.schedule(true, true);
            }
            return Ok(keep_running);
        }
        if !self.worker.is_connected() {
            let Some(driver) = reconnect else {
                return Ok(false);
            };
            if !self.recover(driver).await? {
                return Ok(false);
            }
            self.retry.schedule(queued, true);
            return Ok(true);
        }
        self.retry.schedule(queued, progressed);
        Ok(true)
    }

    /// Runs settled fetch tickets past the downloads they name, answering
    /// every request whose last ticket has settled.
    async fn settle_fetches(
        &mut self,
        settled: Vec<(TabId, u64, FileId, Result<String, ContentError>)>,
    ) {
        let Self {
            worker,
            state,
            content,
            ..
        } = self;
        for (tab, request_id, file_id, result) in settled {
            if let Some(content) = content.as_ref() {
                if let Ok(url) = result {
                    fetch_settle_one(worker, content, state, tab, request_id, file_id, &url).await;
                } else {
                    tracing::warn!(tab = %tab, request_id, "the pinned file's ticket did not reach a grant");
                }
            }
            finish_fetch_if_last(state, tab, request_id);
        }
    }

    /// One outbox attempt, serving local events across its HTTP transfer.
    async fn flush_content(&mut self) -> Result<ContentWalk, RelayError> {
        let Self {
            worker,
            state,
            notices,
            content,
            events,
            retry,
            gate,
            walk,
        } = self;
        let Some(content) = content.as_ref() else {
            return Ok(ContentWalk::Complete {
                queued: false,
                progressed: false,
            });
        };
        let key_timer = worker.share_key_timer();
        let mut interrupted = None;
        let cancel = async {
            interrupted = Some(ContentWalk::wait(state, events, key_timer).await);
        };
        let (start, observed) = content
            .archive()
            .begin_flush_next_or(worker, &mut retry.flush, cancel)
            .await;
        for event in observed {
            handle_worker_event(worker, state, event)?;
        }
        let flush = match start {
            Ok(ContentFlushStart::Complete(ContentFlush::Interrupted)) => {
                return Ok(interrupted.unwrap_or(ContentWalk::Prepare));
            }
            Ok(ContentFlushStart::Complete(flush)) => flush,
            Ok(ContentFlushStart::Upload(upload)) => {
                finish_content_upload(
                    worker, state, notices, content, events, walk, gate, &upload, None,
                )
                .await?
            }
            Err(err) => {
                tracing::warn!(error = %err, "content outbox walk failed");
                ContentFlush::Deferred
            }
        };
        Ok(ContentWalk::Complete {
            queued: content.archive().sendable_files(worker)? > 0,
            progressed: flush == ContentFlush::Progressed,
        })
    }

    /// Attempt the next held file without dropping its pending ticket.
    async fn drive_held_content(&mut self) -> Result<Option<ContentWalk>, RelayError> {
        let major = if self.retry.held_flush.is_waiting() {
            self.worker.draining_major()
        } else {
            self.worker.held_files_ready()
        };
        let Some(major) = major else {
            // Unsettled held writes keep the content walk scheduled.
            return Ok(self.worker.draining_major().map(|_| ContentWalk::Complete {
                queued: true,
                progressed: false,
            }));
        };
        let Self {
            worker,
            state,
            notices,
            content,
            events,
            retry,
            gate,
            walk,
        } = self;
        let Some(content) = content.as_ref() else {
            return Ok(None);
        };
        let key_timer = worker.share_key_timer();
        let mut interrupted = None;
        let cancel = async {
            interrupted = Some(ContentWalk::wait(state, events, key_timer).await);
        };
        let (start, observed) = content
            .archive()
            .begin_held_flush_next_or(worker, &mut retry.held_flush, major, cancel)
            .await;
        for event in observed {
            handle_worker_event(worker, state, event)?;
        }
        let flush = match start {
            Ok(ContentFlushStart::Complete(ContentFlush::Interrupted)) => {
                return Ok(Some(interrupted.unwrap_or(ContentWalk::Prepare)));
            }
            Ok(ContentFlushStart::Complete(flush)) => flush,
            Ok(ContentFlushStart::Upload(upload)) => {
                finish_content_upload(
                    worker,
                    state,
                    notices,
                    content,
                    events,
                    walk,
                    gate,
                    &upload,
                    Some(major),
                )
                .await?
            }
            Err(err) => {
                tracing::warn!(error = %err, "held content drain failed");
                ContentFlush::Deferred
            }
        };
        let queued = content.archive().held_files_pending(worker, major)?;
        Ok(Some(ContentWalk::Complete {
            queued,
            progressed: flush == ContentFlush::Progressed,
        }))
    }

    /// Queue the outbox for the integrity walk, which runs one file per turn.
    fn load_unverified(&mut self) {
        let Some(content) = self.content.as_ref() else {
            return;
        };
        match content.archive().unsent_files(&mut self.worker) {
            Ok(files) => self.walk.unverified = files.into(),
            Err(err) => tracing::warn!(error = %err, "content integrity pass failed"),
        }
    }

    /// Take one turn of the content integrity walk.
    ///
    /// The turn is bounded, and a failure asks for the upload retry's own backoff rather
    /// than the next cycle, so a store that keeps failing is not walked in a loop.
    async fn verify_turn(&mut self) -> Result<bool, RelayError> {
        let Self {
            worker,
            content,
            walk,
            retry,
            ..
        } = self;
        if walk_turn(worker, content.as_ref().map(HubContent::archive), walk).await
            == WalkTurn::Deferred
        {
            retry.schedule(true, false);
            return Ok(true);
        }
        if walk_owes(&self.walk) {
            return Ok(true);
        }
        self.wake_content()?;
        Ok(true)
    }

    fn wake_content(&mut self) -> Result<(), RelayError> {
        let content = self.content.as_ref().map(HubContent::archive);
        let sendable = content_sendable_files(&mut self.worker, content)? > 0;
        // A held file the drain wire has made ready also drives the walk (R31).
        let held_ready = self.worker.held_files_ready().is_some();
        if sendable || held_ready {
            self.retry.schedule(true, true);
        }
        Ok(())
    }
}

/// Whether the content integrity walk still owes this run a turn.
fn walk_owes(walk: &WalkState) -> bool {
    !walk.unverified.is_empty() || !walk.orphans.is_empty() || (walk.unswept && !walk.sweep_waiting)
}

/// What one walk turn left behind.
#[derive(PartialEq, Eq)]
enum WalkTurn {
    /// The turn ran, and the walk may owe more.
    Taken,
    /// The store failed, so the rest waits for the retry timer.
    Deferred,
}

/// One bounded turn of the integrity walk: eight chunks of the head file, or the sweep
/// listing, or eight of the listed deletions.
///
/// Driven from the connected cycle and from the recovery waits that leave the connection
/// idle, because the walk reads only the replica and the chunk store.
async fn walk_turn<U>(
    worker: &mut ConnettoConnection<U>,
    content: Option<&ContentArchive<BrowserStore>>,
    walk: &mut WalkState,
) -> WalkTurn
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let Some(content) = content else {
        walk.unverified.clear();
        walk.orphans.clear();
        walk.unswept = false;
        return WalkTurn::Taken;
    };
    if !walk.orphans.is_empty() {
        return discard_turn(worker, content, walk).await;
    }
    let Some(&file_id) = walk.unverified.front() else {
        // The files are settled, so the bytes none of them name can go.
        if list_orphans(worker, content, walk).await {
            walk.unswept = false;
            return WalkTurn::Taken;
        }
        walk.sweep_waiting = true;
        return WalkTurn::Deferred;
    };
    match content
        .scan_unsent_file(worker, file_id, walk.scan, VERIFY_CHUNK_BUDGET)
        .await
    {
        Ok(ScanStep::More(scan)) => {
            walk.scan = scan;
            return WalkTurn::Taken;
        }
        // The identity is durable in the replica until acknowledged, so a pending-work
        // query reports it rather than this line.
        Ok(ScanStep::Retired) => {
            tracing::warn!(%file_id, "content integrity pass retired unreadable file");
        }
        Ok(ScanStep::Intact) => {}
        Err(err) => tracing::warn!(error = %err, "content integrity pass failed"),
    }
    walk.unverified.pop_front();
    walk.scan = ChunkScan::default();
    WalkTurn::Taken
}

/// Drop the manifests nothing covers, then list the chunks that leaves behind along with
/// those an interrupted import or stage left, reporting whether the listing succeeded.
async fn list_orphans<U>(
    worker: &mut ConnettoConnection<U>,
    content: &ContentArchive<BrowserStore>,
    walk: &mut WalkState,
) -> bool
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    match content.evict_uncovered(worker) {
        Ok(0) => {}
        Ok(evicted) => tracing::info!(evicted, "evicted uncovered content manifests"),
        Err(err) => tracing::warn!(error = %err, "evicting uncovered manifests failed"),
    }
    match content.orphan_chunks(worker).await {
        Ok(orphans) => {
            if !orphans.is_empty() {
                tracing::info!(
                    orphans = orphans.len(),
                    "reclaiming orphaned content chunks"
                );
            }
            walk.orphans = orphans.into();
            true
        }
        Err(err) => {
            tracing::warn!(error = %err, "listing orphaned chunks failed");
            false
        }
    }
}

/// Delete a bounded number of the listed orphans.
async fn discard_turn<U>(
    worker: &mut ConnettoConnection<U>,
    content: &ContentArchive<BrowserStore>,
    walk: &mut WalkState,
) -> WalkTurn
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    for _ in 0..DISCARD_BUDGET {
        let Some(hash) = walk.orphans.pop_front() else {
            break;
        };
        if let Err(err) = content.discard_chunk(worker, &hash).await {
            tracing::warn!(error = %err, "discarding an orphaned chunk failed");
            walk.orphans.clear();
            walk.sweep_waiting = true;
            walk.unswept = true;
            return WalkTurn::Deferred;
        }
    }
    WalkTurn::Taken
}

/// One granted upload, run to completion while local and authorization work keep progressing.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the signed transfer retains its borrowed hub state across every control turn"
)]
async fn finish_content_upload<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    notices: &UnboundedSender<HubNotice>,
    content: &HubContent,
    events: &mut UnboundedReceiver<HubEvent>,
    walk: &mut WalkState,
    gate: &GateController,
    upload: &ContentUpload<BrowserStore>,
    held_major: Option<Major>,
) -> Result<ContentFlush, RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let transfer = upload.transfer(&content.http);
    tokio::pin!(transfer);
    let mut serving = true;
    let mut background = true;
    let mut event_error = None;
    // A started upload is never cancelled: a failing local event only stops
    // the service loop, and the transfer plus its bookkeeping still finish.
    let result = loop {
        let audit_event = if background {
            match maintain_audits(worker, state, events).await {
                Ok(AuditTurn::Ready) => None,
                Ok(AuditTurn::Event(event)) => Some(event),
                Err(ClientError::Transport(_) | ClientError::NotConnected) => {
                    worker.disconnect();
                    None
                }
                Err(error) => {
                    event_error = Some(error.into());
                    serving = false;
                    background = false;
                    None
                }
            }
        } else {
            None
        };
        if background {
            match worker.process_share_keys(!gate.is_locked()).await {
                Ok(_) => {}
                Err(ClientError::Transport(_) | ClientError::NotConnected) => worker.disconnect(),
                Err(error) => {
                    event_error = Some(error.into());
                    serving = false;
                    background = false;
                }
            }
        }
        let timer = background.then(|| worker.share_key_timer()).flatten();
        let connected = background && worker.is_connected();
        let mut ask = if background { gate.take_ask() } else { None };
        let prompting = ask.is_some();
        let step = if let Some(event) = audit_event {
            TransferStep::Event(event)
        } else {
            let ask_wait = async {
                match ask.as_mut() {
                    Some(prompt) => prompt.await,
                    None => core::future::pending().await,
                }
            };
            tokio::pin!(ask_wait);
            tokio::select! {
                step = transfer_step(&mut transfer, events, serving) => step,
                () = wait_share_keys(timer), if background => TransferStep::Key,
                event = worker.pump_relay_step(), if connected => TransferStep::Upstream(event),
                outcome = &mut ask_wait, if prompting => TransferStep::Gate(Some(outcome)),
                completion = state.audits.next() => TransferStep::Audit(completion),
            }
        };
        let dropped = drain_relay_notices(worker, state);
        if !matches!(step, TransferStep::Gate(_))
            && let Some(ask) = ask.take()
        {
            gate.restore_ask(ask);
        }
        dropped?;
        match step {
            TransferStep::Done(result) => break result,
            TransferStep::Event(None) => {
                serving = false;
                background = false;
            }
            TransferStep::Event(Some(event)) => {
                if let Err(error) =
                    handle_hub_event(worker, state, notices, Some(content.archive()), walk, event)
                        .await
                {
                    event_error = Some(error);
                    serving = false;
                    background = false;
                }
            }
            TransferStep::Key | TransferStep::Upstream(Ok(None)) => {}
            TransferStep::Audit(completion) => state.audits.complete(&state.tabs, completion),
            TransferStep::Gate(outcome) => {
                gate.apply_outcome(&mut ask, outcome);
            }
            TransferStep::Upstream(
                Ok(Some(ClientEvent::Closed | ClientEvent::ServerClosed { .. }))
                | Err(ClientError::Transport(_) | ClientError::NotConnected),
            ) => worker.disconnect(),
            TransferStep::Upstream(Ok(Some(event))) => {
                match serve_worker_event(worker, state, Some(content), event) {
                    Ok(wake) => walk.outbox_wake |= wake,
                    Err(error) => {
                        event_error = Some(error);
                        serving = false;
                        background = false;
                    }
                }
            }
            TransferStep::Upstream(Err(error)) => {
                event_error = Some(error.into());
                serving = false;
                background = false;
            }
        }
    };
    let archive = content.archive();
    let flush = match held_major {
        Some(major) => {
            archive
                .finish_held_upload(worker, upload, major, result)
                .await?
        }
        None => archive.finish_upload(worker, upload, result).await?,
    };
    match event_error {
        Some(error) => Err(error),
        None => Ok(flush),
    }
}

/// An upload's next completion, local request or background wake.
enum TransferStep {
    Done(Result<(), ContentError>),
    Event(Option<HubEvent>),
    Key,
    Upstream(Result<Option<ClientEvent>, ClientError>),
    Gate(Option<GateAskOutcome>),
    Audit(AuditCompletion),
}

/// Serves a queued local event before the transfer, or the transfer alone once local
/// events are no longer being served.
///
/// The select is biased to the event queue, so completion is reported only when no event
/// is waiting, and an import that restores a chunk is applied before a loss is finalized.
async fn transfer_step(
    transfer: &mut core::pin::Pin<&mut impl Future<Output = Result<(), ContentError>>>,
    events: &mut UnboundedReceiver<HubEvent>,
    serving: bool,
) -> TransferStep {
    if !serving {
        return TransferStep::Done(transfer.as_mut().await);
    }
    tokio::select! {
        biased;
        event = events.recv() => TransferStep::Event(event),
        result = transfer.as_mut() => TransferStep::Done(result),
    }
}

/// Content files this device still owes the server, zero when content is disabled.
fn content_pending_files<U>(
    worker: &mut ConnettoConnection<U>,
    content: Option<&ContentArchive<BrowserStore>>,
) -> Result<u64, RelayError>
where
    U: Transport,
{
    match content {
        Some(content) => Ok(content.pending_files(worker)?),
        None => Ok(0),
    }
}

/// Sendable content files (outbox entries without a refusal mark), zero when content is disabled.
///
/// The outbox driver schedules from this count so a refused file never wakes
/// the driver. Pending work reports every outbox row through `content_pending_files`.
fn content_sendable_files<U>(
    worker: &mut ConnettoConnection<U>,
    content: Option<&ContentArchive<BrowserStore>>,
) -> Result<u64, RelayError>
where
    U: Transport,
{
    match content {
        Some(content) => Ok(content.sendable_files(worker)?),
        None => Ok(0),
    }
}

/// Files whose unsent bytes were lost and remain unacknowledged, none when
/// content is disabled.
fn retired_content<U>(
    worker: &mut ConnettoConnection<U>,
    content: Option<&ContentArchive<BrowserStore>>,
) -> Result<Vec<FileId>, RelayError>
where
    U: Transport,
{
    match content {
        Some(content) => Ok(content.retired_content(worker)?),
        None => Ok(Vec::new()),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "The event dispatcher keeps every hub request in one exhaustive match."
)]
async fn handle_hub_event<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    notices: &UnboundedSender<HubNotice>,
    content: Option<&ContentArchive<BrowserStore>>,
    walk: &mut WalkState,
    event: HubEvent,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    match event {
        HubEvent::Attached(id, out) => attach_tab(state, id, out),
        HubEvent::Frame(id, frame) => {
            handle_tab_frame(worker, state, notices, content, walk, id, frame).await?;
        }
        HubEvent::AuditRequest(id, request, deadline) => {
            state.audits.reap(&state.tabs);
            let outcome = match state.tabs.get(&id) {
                Some(tab) if tab.audit_closed => Ok(()),
                Some(tab) if tab.handshaken => {
                    state
                        .audits
                        .request(worker, id, &tab.out, request, deadline);
                    Ok(())
                }
                Some(_) => Err(TabFault::Close("audit request before handshake".to_owned())),
                None => Ok(()),
            };
            finish_tab_frame(state, id, outcome)?;
        }
        HubEvent::Internal(id, frame, blob) => {
            handle_tab_internal(worker, state, content, walk, id, frame, blob).await?;
        }
        HubEvent::Unsynced(reply) => {
            let pending = PendingWork {
                unsynced: worker.unsynced(),
                content_files: content_pending_files(worker, content)?,
                retired_files: retired_content(worker, content)?
                    .iter()
                    .map(FileId::to_string)
                    .collect(),
                held_files: worker.held_files_total()?,
            };
            let _ = reply.send(pending);
        }
        HubEvent::LeaveShared(discard_unsent, reply) => {
            let outcome = worker.leave_shared_store(discard_unsent);
            if outcome.is_ok() {
                state.audits.end(&state.tabs);
            }
            let _ = reply.send(outcome);
        }
        HubEvent::ForgetShared(identity, changesets, reply) => {
            let changesets = changesets.iter().map(Vec::as_slice);
            let _ = reply.send(worker.forget_shared_identity(&identity, changesets));
        }
        HubEvent::ForgetRetired(files, reply) => {
            let answer = match content {
                Some(content) => content
                    .forget_retired_content(worker, &files)
                    .map_err(ArchiveServiceError::from),
                None => Ok(()),
            };
            let _ = reply.send(answer);
        }
        HubEvent::Export(scope, reply) => {
            // The export holds the zip writer across awaits, so it is boxed to keep
            // that state out of the pump future every embedder awaits.
            let _ = reply.send(Box::pin(export_archive(worker, content, scope)).await);
        }
        HubEvent::Import(blob, reply) => {
            let _ = reply.send(import_archive(worker, content, blob).await);
            walk.rewalk_after_import();
        }
        HubEvent::RefusedContent(reply) => {
            let answer = match content {
                Some(content) => content
                    .refused_content(worker)
                    .map_err(ArchiveServiceError::from),
                None => Ok(Vec::new()),
            };
            let _ = reply.send(answer);
        }
        HubEvent::RetryRefused(file_id, reply) => {
            let answer = match content {
                Some(content) => content
                    .retry_refused(worker, file_id)
                    .map_err(ArchiveServiceError::from),
                None => Ok(()),
            };
            let succeeded = answer.is_ok();
            let _ = reply.send(answer);
            // Wake the outbox driver wherever this request was served, so
            // neither a reconnect nor an import is needed to attempt the entry.
            if succeeded {
                walk.outbox_wake = true;
            }
        }
        HubEvent::Gone(id) | HubEvent::Kill(id) => remove_tab(worker, state, id).await,
        // The worker's gate state is recorded and pushed the same way the
        // hub's own sync status is.
        HubEvent::Gate(gate) => {
            let was_locked = hub_locked(state);
            forward_gate_state(state, gate);
            // Secret writes deferred while locked land before anything else.
            if gate == GateState::Unlocked {
                worker.process_share_keys(true).await?;
                restate_identity(worker, state)?;
            }
            if was_locked && !hub_locked(state) {
                restate_declarations(worker, state)?;
            }
        }
        // The cycle probes at its next turn, where a lost link can recover.
        HubEvent::CatchUp => state.catch_up_owed = true,
        HubEvent::PushBinding(binding) => {
            connetto_client::push::set_alerts(binding.alerts);
            connetto_client::push::set_token(binding.token);
            if let Err(error) = worker.send_push_binding().await {
                state.push_error = Some(error);
            }
        }
        HubEvent::Presence(foreground) => {
            if let Err(error) = worker.set_presence(foreground).await {
                state.push_error = Some(error);
            }
        }
        HubEvent::Colleague(colleague, write, reply) => {
            let outcome = serve_colleague(worker, state, &colleague, write)?;
            let _ = reply.send(outcome);
        }
    }
    Ok(())
}

fn attach_tab(state: &mut HubState, id: TabId, out: UnboundedSender<TabOut>) {
    state.tabs.insert(
        id,
        TabState {
            out,
            handshaken: false,
            audit_closed: false,
            subs: Vec::new(),
            pending_write: None,
            client_id: None,
            applied_watermark: None,
            local_watermark: None,
            credits: INITIAL_CREDITS,
            pending: VecDeque::new(),
            staged: VecDeque::new(),
        },
    );
}

async fn export_archive<U>(
    worker: &mut ConnettoConnection<U>,
    content: Option<&ContentArchive<BrowserStore>>,
    scope: ExportScope,
) -> Result<web_sys::Blob, ArchiveServiceError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    if let Some(content) = content {
        let bytes = content.unsent_content_bytes(worker)?;
        if bytes > connetto_client::MAX_ATTACHMENTS_BYTES {
            return Err(ArchiveServiceError::ContentTooLarge {
                bytes,
                ceiling: connetto_client::MAX_ATTACHMENTS_BYTES,
            });
        }
        let sink = content
            .export_local_data(worker, scope, crate::workers::BlobSink::new())
            .await?;
        Ok(sink.into_blob()?)
    } else {
        let sink = worker.export_local_data(scope, crate::workers::BlobSink::new())?;
        Ok(sink.into_blob()?)
    }
}

async fn import_archive<U>(
    worker: &mut ConnettoConnection<U>,
    content: Option<&ContentArchive<BrowserStore>>,
    blob: web_sys::Blob,
) -> Result<(ImportOutcome, usize), ArchiveServiceError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let source = crate::workers::BlobSource::new(blob)?;
    let mut reader = std::io::BufReader::new(source);
    if let Some(content) = content {
        content
            .import_local_data(worker, &mut reader)
            .await
            .map_err(ArchiveServiceError::from)
    } else {
        let plan = worker.import_local_data(&mut reader)?;
        let collisions = plan.collisions().len();
        let outcome = worker.apply_import(&plan, &ImportChoices::keeping_the_file())?;
        // The import is committed, so a failed replay is left to the outbox driver.
        let _ = worker.replay_pending().await;
        Ok((outcome, collisions))
    }
}

async fn remove_tab<U>(worker: &mut ConnettoConnection<U>, state: &mut HubState, id: TabId)
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    state.audits.remove_tab(id);
    state.audits.reap(&state.tabs);
    state.tabs.remove(&id);
    state.seq_map.retain(|_, route| route.tab != id);
    state.pending_resolve.retain(|resolve| resolve.tab != id);
    state.pending_fetch.retain(|fetch| fetch.tab != id);
    state.fetch_arrived.retain(|(tab, _), _| *tab != id);
    let upstreams: Vec<String> = state
        .agg_routes
        .iter()
        .filter(|(_, route)| route.tab == id)
        .map(|(upstream_id, _)| upstream_id.clone())
        .collect();
    for upstream_id in upstreams {
        state.agg_routes.remove(&upstream_id);
        let _ = worker.unsubscribe(&upstream_id).await;
    }
}

/// Reconnects upstream while continuing to serve replica-only commands.
enum RecoveryAttempt {
    Connected,
    Failed,
    Interrupted(HubEvent),
    ShareKeys(Option<ShareKeyTimer>),
    Closed,
    /// The attach drew a refusal the hub's build can never attach under.
    Mismatched(ClientError),
}

enum RecoveryCycle {
    Connected,
    Failed,
    Closed,
    /// The attach drew a refusal the hub's build can never attach under, and
    /// the hub told its tabs why before ending.
    Mismatched(ClientError),
}

enum ConnectAttempt<U> {
    Connected(U),
    Failed,
    Closed,
}

struct RecoveryContext<'a, U>
where
    U: Transport,
{
    worker: &'a mut ConnettoConnection<U>,
    state: &'a mut HubState,
    notices: &'a UnboundedSender<HubNotice>,
    content: Option<&'a ContentArchive<BrowserStore>>,
    events: &'a mut UnboundedReceiver<HubEvent>,
    deferred: &'a mut VecDeque<HubEvent>,
    walk: &'a mut WalkState,
    gate: &'a GateController,
    /// The wait floor a rate-limited refusal stated, kept across attempts so
    /// the next backoff floors on it.
    min_wait: Option<core::time::Duration>,
    /// A wake retained until the attempt connects or the next wait reaches its floor.
    woken: bool,
}

/// Send every attached tab the typed fatal that ends the hub, so a tab
/// reads the reason rather than a channel that merely vanishes.
fn refuse_tabs(state: &HubState, reason: &FatalErrorReason) {
    for (id, tab) in &state.tabs {
        tracing::warn!(tab = %id, reason = ?reason, "relay hub ended over its tabs");
        let _ = tab.out.send(TabOut::Control(ControlMessage::FatalError(
            FatalError::new(reason.clone()),
        )));
    }
}

/// The wire reason a terminal refusal names for the tabs. The refusal the
/// hub drew is a client-side classification, and the tabs read wire
/// reasons, so the classification maps back onto the wire. A stale schema
/// has no wire name, so the tabs redial a fresh hub whose ack carries the
/// version the tab's own client checks.
fn hub_mismatch_reason(err: &ClientError) -> FatalErrorReason {
    match err {
        ClientError::UpdateRequired { client, server } => FatalErrorReason::MajorMismatch {
            server: *server,
            client: *client,
        },
        ClientError::ServerBehind { client, server } => FatalErrorReason::MajorMismatch {
            server: *server,
            client: Some(*client),
        },
        ClientError::Refused { reason } => reason.clone(),
        // A stale schema and anything outside the terminal class redial,
        // because a fresh hub's ack carries the answer the tab's own client checks.
        _ => FatalErrorReason::ServerShuttingDown,
    }
}

/// The wait floor a refusal carries, so the hub waits once for the
/// server's stated window instead of probing it.
fn retry_after(err: &ClientError) -> Option<core::time::Duration> {
    match err {
        ClientError::Refused {
            reason: FatalErrorReason::RateLimited { retry_after_ms },
        } => Some(core::time::Duration::from_millis(*retry_after_ms)),
        _ => None,
    }
}

async fn hub_recover<U, F, S>(
    context: &mut RecoveryContext<'_, U>,
    driver: &mut HubReconnect<F, S>,
) -> Result<bool, RelayError>
where
    U: Transport + MaybeSend + 'static,
    U::Error: core::fmt::Display,
    F: TransportFactory<Transport = U>,
    S: Sleeper,
{
    let mut backoff = driver.policy.initial_backoff();
    let mut attempt: u32 = 0;

    loop {
        attempt = attempt.saturating_add(1);
        if driver
            .policy
            .max_attempts()
            .is_some_and(|max| attempt > max)
        {
            return Ok(false);
        }
        tracing::warn!(attempt, "relay hub upstream reconnecting");
        // A rate-limited refusal from a past attempt states how long the server will take, so the next wait floors on it.
        let floor = context.min_wait.take();
        let wait = floor.map_or(backoff, |floor| backoff.max(floor));
        if !wait_recovery_backoff(context, &mut driver.sleeper, wait, floor).await? {
            return Ok(false);
        }
        backoff = backoff.saturating_mul(2).min(driver.policy.max_backoff());
        match finish_recovery(context, &mut driver.factory, &driver.upstream).await? {
            RecoveryCycle::Connected => return Ok(true),
            RecoveryCycle::Failed => {}
            RecoveryCycle::Closed => return Ok(false),
            RecoveryCycle::Mismatched(err) => {
                refuse_tabs(context.state, &hub_mismatch_reason(&err));
                return Ok(false);
            }
        }
    }
}

async fn finish_recovery<U, F>(
    context: &mut RecoveryContext<'_, U>,
    factory: &mut F,
    upstream: &[(String, SubscriptionSpec)],
) -> Result<RecoveryCycle, RelayError>
where
    U: Transport + MaybeSend + 'static,
    U::Error: core::fmt::Display,
    F: TransportFactory<Transport = U>,
{
    let mut attempt = recovery_attempt(context, factory, upstream).await?;
    loop {
        match attempt {
            RecoveryAttempt::Connected => {
                context.woken = false;
                handle_deferred_events(context).await?;
                return Ok(RecoveryCycle::Connected);
            }
            RecoveryAttempt::Failed => {
                context.worker.disconnect();
                return Ok(RecoveryCycle::Failed);
            }
            RecoveryAttempt::Mismatched(err) => {
                context.worker.disconnect();
                return Ok(RecoveryCycle::Mismatched(err));
            }
            RecoveryAttempt::Interrupted(event) => {
                if !context.worker.is_connected() {
                    context.worker.disconnect();
                }
                handle_hub_event(
                    context.worker,
                    context.state,
                    context.notices,
                    context.content,
                    context.walk,
                    event,
                )
                .await?;
                attempt = if context.worker.is_connected() {
                    resume_during_recovery(context, None, upstream).await
                } else {
                    recovery_attempt(context, factory, upstream).await?
                };
            }
            RecoveryAttempt::ShareKeys(timer) => {
                idle_share_key_turn(context, timer).await?;
                attempt = if context.worker.is_connected() {
                    resume_during_recovery(context, None, upstream).await
                } else {
                    RecoveryAttempt::Failed
                };
            }
            RecoveryAttempt::Closed => return Ok(RecoveryCycle::Closed),
        }
    }
}

/// Serve idle work while sleeping until the backoff ends or a wake reaches the refusal's floor.
async fn wait_recovery_backoff<U, S>(
    context: &mut RecoveryContext<'_, U>,
    sleeper: &mut S,
    backoff: core::time::Duration,
    floor: Option<core::time::Duration>,
) -> Result<bool, RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
    S: Sleeper,
{
    let wakeable = floor.is_none_or(|floor| floor < backoff);
    let mut woken = core::mem::take(&mut context.woken) && wakeable;
    if woken && floor.is_none() {
        return Ok(true);
    }
    let floor_sleep = floor.filter(|_| wakeable).map(|floor| sleeper.sleep(floor));
    let mut floor_passed = floor_sleep.is_none();
    let floor_wait = async move {
        if let Some(floor_sleep) = floor_sleep {
            floor_sleep.await;
        }
    };
    tokio::pin!(floor_wait);
    let sleep = sleeper.sleep(backoff);
    tokio::pin!(sleep);
    loop {
        context.state.audits.reap(&context.state.tabs);
        context.worker.process_courier_audit().await?;
        let owes = walk_owes(context.walk);
        // Keys expire offline too, and the tabs hear it from here.
        let key_timer = context.worker.share_key_timer();
        let key_wait = sleep_or_park(fresh_key_wait_ms(key_timer, context.state.fired_key_timer));
        let wake = {
            let events = &mut *context.events;
            tokio::select! {
                () = &mut sleep => return Ok(true),
                () = &mut floor_wait, if !floor_passed => {
                    floor_passed = true;
                    if woken {
                        return Ok(true);
                    }
                    continue;
                }
                event = events.recv() => IdleWake::Event(event),
                // The walk reads only the replica and the chunk store, so the sleep is
                // where it belongs rather than a pause until the server returns.
                () = core::future::ready(()), if owes => IdleWake::Walk,
                () = key_wait => IdleWake::ShareKeys,
                completion = context.state.audits.next() => IdleWake::Audit(completion),
            }
        };
        match wake {
            IdleWake::Event(Some(HubEvent::CatchUp)) if wakeable => {
                if floor_passed {
                    return Ok(true);
                }
                woken = true;
            }
            IdleWake::Event(Some(HubEvent::CatchUp)) => {}
            IdleWake::Event(Some(event)) => handle_recovery_event(context, event).await?,
            IdleWake::Event(None) => return Ok(false),
            IdleWake::Walk => {
                walk_recovery_turn(context).await;
            }
            IdleWake::ShareKeys => idle_share_key_turn(context, key_timer).await?,
            IdleWake::Audit(completion) => {
                context
                    .state
                    .audits
                    .complete(&context.state.tabs, completion);
            }
        }
    }
}

/// Why one idle recovery wait woke.
enum IdleWake {
    /// A request arrived, or the intake closed.
    Event(Option<HubEvent>),
    /// The content integrity walk owes a turn.
    Walk,
    /// The worker's share-key work fell due.
    ShareKeys,
    Audit(AuditCompletion),
}

/// One walk turn while the connection is idle.
///
/// A deferred turn waits for the connected cycle's retry timer, which is the schedule the
/// walk already uses, so a failing store is not walked in a loop here either.
async fn walk_recovery_turn<U>(context: &mut RecoveryContext<'_, U>)
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let _ = walk_turn(context.worker, context.content, context.walk).await;
}

/// Processes due share-key work without bypassing the gate.
async fn idle_share_key_turn<U>(
    context: &mut RecoveryContext<'_, U>,
    fired: Option<ShareKeyTimer>,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    context.state.fired_key_timer = fired;
    match context
        .worker
        .process_share_keys(!context.gate.is_locked())
        .await
    {
        Ok(_) => {}
        Err(ClientError::Transport(_) | ClientError::NotConnected) => {
            context.worker.disconnect();
        }
        Err(error) => return Err(error.into()),
    }
    restate_identity(context.worker, context.state)
}

async fn recovery_attempt<U, F>(
    context: &mut RecoveryContext<'_, U>,
    factory: &mut F,
    upstream: &[(String, SubscriptionSpec)],
) -> Result<RecoveryAttempt, RelayError>
where
    U: Transport + MaybeSend + 'static,
    U::Error: core::fmt::Display,
    F: TransportFactory<Transport = U>,
{
    match connect_during_recovery(context, factory).await? {
        ConnectAttempt::Connected(transport) => {
            Ok(resume_during_recovery(context, Some(transport), upstream).await)
        }
        ConnectAttempt::Failed => Ok(RecoveryAttempt::Failed),
        ConnectAttempt::Closed => Ok(RecoveryAttempt::Closed),
    }
}

async fn connect_during_recovery<U, F>(
    context: &mut RecoveryContext<'_, U>,
    factory: &mut F,
) -> Result<ConnectAttempt<U>, RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
    F: TransportFactory<Transport = U>,
{
    let connect = factory.connect();
    tokio::pin!(connect);
    loop {
        context.state.audits.reap(&context.state.tabs);
        context.worker.process_courier_audit().await?;
        let owes = walk_owes(context.walk);
        let key_timer = context.worker.share_key_timer();
        let key_wait = sleep_or_park(fresh_key_wait_ms(key_timer, context.state.fired_key_timer));
        let wake = {
            let events = &mut *context.events;
            tokio::select! {
                result = &mut connect => {
                    return Ok(match result {
                        Ok(transport) => ConnectAttempt::Connected(transport),
                        Err(_) => ConnectAttempt::Failed,
                    });
                }
                event = events.recv() => IdleWake::Event(event),
                () = core::future::ready(()), if owes => IdleWake::Walk,
                () = key_wait => IdleWake::ShareKeys,
                completion = context.state.audits.next() => IdleWake::Audit(completion),
            }
        };
        match wake {
            IdleWake::Event(Some(event)) => handle_recovery_event(context, event).await?,
            IdleWake::Event(None) => return Ok(ConnectAttempt::Closed),
            IdleWake::Walk => {
                walk_recovery_turn(context).await;
            }
            IdleWake::ShareKeys => idle_share_key_turn(context, key_timer).await?,
            IdleWake::Audit(completion) => {
                context
                    .state
                    .audits
                    .complete(&context.state.tabs, completion);
            }
        }
    }
}

async fn resume_during_recovery<U>(
    context: &mut RecoveryContext<'_, U>,
    transport: Option<U>,
    upstream: &[(String, SubscriptionSpec)],
) -> RecoveryAttempt
where
    U: Transport + MaybeSend + 'static,
    U::Error: core::fmt::Display,
{
    let key_timer = context.worker.share_key_timer();
    let key_wait = sleep_or_park(fresh_key_wait_ms(key_timer, context.state.fired_key_timer));
    let subscriptions = recovery_subscriptions(context.state, upstream);
    let worker = &mut *context.worker;
    let state = &mut *context.state;
    let events = &mut *context.events;
    let deferred = &mut *context.deferred;
    let recovery = async {
        match transport {
            Some(transport) => worker.attach(transport).await?,
            None => worker.resume_attach().await?,
        }
        restore_recovery_subscriptions(worker, &subscriptions).await
    };
    tokio::pin!(recovery);
    tokio::pin!(key_wait);
    loop {
        tokio::select! {
            result = &mut recovery => {
                return match result {
                    Ok(()) => RecoveryAttempt::Connected,
                    Err(err) if err.is_build_mismatch() => RecoveryAttempt::Mismatched(err),
                    Err(err) => {
                        context.min_wait = retry_after(&err);
                        RecoveryAttempt::Failed
                    }
                };
            }
            () = &mut key_wait => return RecoveryAttempt::ShareKeys(key_timer),
            completion = state.audits.next() => {
                state.audits.complete(&state.tabs, completion);
            }
            event = events.recv() => match event {
                Some(HubEvent::CatchUp) => context.woken = true,
                Some(event) => {
                    if let Some(local) = attach_during_recovery(state, deferred, event) {
                        return RecoveryAttempt::Interrupted(local);
                    }
                }
                None => return RecoveryAttempt::Closed,
            },
        }
    }
}

/// Registers a tab where it arrives, because that writes hub state and touches neither the
/// connection the attach owns nor the replica.
///
/// The tab's own announce gives up after fifteen seconds, so holding it for the length of
/// a reconnect fails a healthy tab. Everything else follows the attach column of chapter 09's worker hub table.
fn attach_during_recovery(
    state: &mut HubState,
    deferred: &mut VecDeque<HubEvent>,
    event: HubEvent,
) -> Option<HubEvent> {
    release_departed_audits(state, &event);
    if audit_bypasses_queue(state, &event) {
        return Some(event);
    }
    if deferred.is_empty()
        && let HubEvent::Attached(id, out) = event
    {
        attach_tab(state, id, out);
        return None;
    }
    schedule_recovery_event(deferred, event, recovery_interrupts_attach)
}

/// Audit ownership ends independently of deferred application teardown.
fn release_departed_audits(state: &mut HubState, event: &HubEvent) {
    if let HubEvent::Gone(id) | HubEvent::Kill(id) = event {
        if let Some(tab) = state.tabs.get_mut(id) {
            tab.audit_closed = true;
        }
        state.audits.remove_tab(*id);
        state.audits.reap(&state.tabs);
    }
}

/// An audit control cannot overtake its own tab's handshake.
fn audit_bypasses_queue(state: &HubState, event: &HubEvent) -> bool {
    let (HubEvent::AuditRequest(id, _, _)
    | HubEvent::Frame(id, IncomingFrame::Control(ControlMessage::CourierAuditCancel(_)))) = event
    else {
        return false;
    };
    state
        .tabs
        .get(id)
        .is_some_and(|tab| tab.handshaken && !tab.audit_closed)
}

/// Every subscription the replay puts back, taken before the attach starts so the attach
/// borrows no hub state and a tab can be registered while it runs.
fn recovery_subscriptions(
    state: &HubState,
    upstream: &[(String, SubscriptionSpec)],
) -> Vec<(String, SubscriptionSpec)> {
    upstream
        .iter()
        .map(|(sub_id, spec)| (sub_id.clone(), spec.clone()))
        .chain(
            state
                .agg_routes
                .iter()
                .map(|(upstream_id, route)| (upstream_id.clone(), route.spec.clone())),
        )
        .collect()
}

async fn restore_recovery_subscriptions<U>(
    worker: &mut ConnettoConnection<U>,
    subscriptions: &[(String, SubscriptionSpec)],
) -> Result<(), ClientError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    for (sub_id, spec) in subscriptions {
        worker.subscribe_spec(sub_id, spec.clone()).await?;
    }
    Ok(())
}

async fn handle_recovery_event<U>(
    context: &mut RecoveryContext<'_, U>,
    event: HubEvent,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    if matches!(event, HubEvent::CatchUp) {
        context.woken = true;
        return Ok(());
    }
    release_departed_audits(context.state, &event);
    let local = if audit_bypasses_queue(context.state, &event) {
        event
    } else {
        let Some(local) = schedule_recovery_event(context.deferred, event, recovery_serves_idle)
        else {
            return Ok(());
        };
        local
    };
    handle_hub_event(
        context.worker,
        context.state,
        context.notices,
        context.content,
        context.walk,
        local,
    )
    .await
}

/// Queues `event` unless it is served where it arrives, which chapter 09's worker hub table decides
/// per situation through `served`.
///
/// One order rule covers every served cell: anything older already queued keeps its place,
/// so a kill can never overtake a frame of the tab it kills.
fn schedule_recovery_event(
    deferred: &mut VecDeque<HubEvent>,
    event: HubEvent,
    served: fn(&HubEvent) -> bool,
) -> Option<HubEvent> {
    if deferred.is_empty() && served(&event) {
        Some(event)
    } else {
        deferred.push_back(event);
        None
    }
}

/// What the recovery loop serves while the connection sits idle, in the retry sleep and
/// during the connect.
///
/// Tab work that the replica or the hub can answer stays live offline, so a tab can boot,
/// subscribe, mutate and ask content questions before the worker reaches the server.
fn recovery_serves_idle(event: &HubEvent) -> bool {
    matches!(
        event,
        HubEvent::Attached(_, _)
            | HubEvent::PushBinding(_)
            | HubEvent::Presence(_)
            | HubEvent::Gone(_)
            | HubEvent::Kill(_)
            | HubEvent::Unsynced(_)
            | HubEvent::LeaveShared(_, _)
            | HubEvent::Export(_, _)
            | HubEvent::Import(_, _)
            | HubEvent::ForgetRetired(_, _)
            | HubEvent::RefusedContent(_)
            | HubEvent::RetryRefused(_, _)
            | HubEvent::Frame(_, _)
            | HubEvent::AuditRequest(_, _, _)
            | HubEvent::Internal(_, _, _)
    )
}

/// What interrupts an attach or a subscription replay rather than waiting for it.
///
/// Every request answered from the replica, because a caller waits on each. A departure
/// and a kill unsubscribe through the connection the attach owns and nothing waits on
/// them, so they keep their place in the queue instead.
fn recovery_interrupts_attach(event: &HubEvent) -> bool {
    matches!(
        event,
        HubEvent::Unsynced(_)
            | HubEvent::PushBinding(_)
            | HubEvent::Presence(_)
            | HubEvent::LeaveShared(_, _)
            | HubEvent::Frame(
                _,
                IncomingFrame::Control(
                    ControlMessage::TabShareKeyChange(_)
                        | ControlMessage::TabStorageUse(_)
                        | ControlMessage::TabDismissRefusal(_)
                        | ControlMessage::TabReset(_)
                        | ControlMessage::TabDeclare(_)
                        | ControlMessage::TabRelease(_)
                )
            )
            | HubEvent::Export(_, _)
            | HubEvent::Import(_, _)
            | HubEvent::ForgetRetired(_, _)
            | HubEvent::RefusedContent(_)
            | HubEvent::RetryRefused(_, _)
            | HubEvent::Internal(
                _,
                ContentFrame::Resolve { .. }
                    | ContentFrame::Pin { .. }
                    | ContentFrame::Unpin { .. }
                    | ContentFrame::ListPins { .. }
                    | ContentFrame::RefusedContent { .. }
                    | ContentFrame::RetryRefused { .. }
                    | ContentFrame::RetiredContent { .. }
                    | ContentFrame::ForgetRetiredContent { .. }
                    | ContentFrame::Tidy { .. },
                _
            )
    )
}

async fn handle_deferred_events<U>(context: &mut RecoveryContext<'_, U>) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    while let Some(event) = context.deferred.pop_front() {
        handle_hub_event(
            context.worker,
            context.state,
            context.notices,
            context.content,
            context.walk,
            event,
        )
        .await?;
    }
    Ok(())
}

/// Handle one frame from a tab, downgrading tab-level faults to closing
/// that tab so one misbehaving client never poisons its siblings.
async fn handle_tab_frame<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    notices: &UnboundedSender<HubNotice>,
    content: Option<&ContentArchive<BrowserStore>>,
    walk: &mut WalkState,
    id: TabId,
    frame: IncomingFrame,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let outcome = match frame {
        IncomingFrame::Control(message) => {
            handle_tab_control(worker, state, notices, id, message).await
        }
        IncomingFrame::Bulk(bulk) => handle_tab_bulk(worker, state, content, walk, id, bulk).await,
    };
    finish_tab_frame(state, id, outcome)
}

fn finish_tab_frame(
    state: &mut HubState,
    id: TabId,
    outcome: Result<(), TabFault>,
) -> Result<(), RelayError> {
    let reason = match outcome {
        Ok(()) => return Ok(()),
        Err(TabFault::Hub(err)) => return Err(err),
        Err(TabFault::Close(detail)) => FatalErrorReason::ProtocolViolation { detail },
        Err(TabFault::Refuse(reason)) => reason,
    };
    tracing::warn!(tab = %id, reason = ?reason, "relay hub closed a tab");
    state.audits.remove_tab(id);
    state.audits.reap(&state.tabs);
    if let Some(tab) = state.tabs.remove(&id) {
        // The shovel delivers this before it sees the dropped sender and closes the tab.
        let _ = tab.out.send(TabOut::Control(ControlMessage::FatalError(
            FatalError::new(reason),
        )));
    }
    state.seq_map.retain(|_, route| route.tab != id);
    state.pending_resolve.retain(|resolve| resolve.tab != id);
    state.pending_fetch.retain(|fetch| fetch.tab != id);
    state.fetch_arrived.retain(|(tab, _), _| *tab != id);
    Ok(())
}

/// Multiplex a tab aggregate subscription onto the worker connection.
///
/// The replica holds only this device's authorized rows and cannot answer a
/// global aggregate, so the hub registers a private upstream subscription
/// (`agg-{tab}-{sub}`) and records the route so [`handle_worker_event`]
/// demuxes the server's pushes back to this tab. No row snapshot is served.
async fn register_tab_aggregate<U>(
    worker: &mut ConnettoConnection<U>,
    agg_routes: &mut HashMap<String, AggRoute>,
    tab: &mut TabState,
    id: TabId,
    subscribe: Subscribe,
) -> Result<(), TabFault>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let upstream_id = format!("agg-{id}-{}", subscribe.sub_id);
    match worker
        .subscribe_spec(&upstream_id, subscribe.spec.clone())
        .await
    {
        Ok(()) => {}
        Err(ClientError::NotGranted { table, kind }) => {
            refuse_ungranted(tab, id, &subscribe.sub_id, table, kind);
            return Ok(());
        }
        Err(err) => return Err(RelayError::from(err).into()),
    }
    // While the worker is offline the server sends no bootstrap, so a tab would
    // otherwise show nothing until the worker connects. Answer the watch from
    // the resting table the worker keeps, replaying the frames the server
    // would have sent, the columns and then each rested row under its key.
    // The worker's next connect delivers the authoritative answer and
    // overwrites it (R83 decision 7).
    if !worker.is_connected()
        && let Some(rested) = worker
            .rested_answer(&subscribe.spec.query, &subscribe.spec.binds)
            .map_err(RelayError::from)?
    {
        let _ = tab
            .out
            .send(TabOut::Control(ControlMessage::AggregateColumns(
                AggregateColumns {
                    sub_id: subscribe.sub_id.clone(),
                    columns: rested.columns,
                },
            )));
        for (key, row) in rested.rows {
            let _ = tab
                .out
                .send(TabOut::Control(ControlMessage::AggregateUpdate(
                    AggregateUpdate {
                        sub_id: subscribe.sub_id.clone(),
                        change: AggregateChange::Upsert { key, row },
                    },
                )));
        }
    }
    agg_routes.insert(
        upstream_id,
        AggRoute {
            tab: id,
            tab_sub: subscribe.sub_id,
            spec: subscribe.spec,
        },
    );
    Ok(())
}

/// Tear down a tab's multiplexed aggregate upstream by its tab sub id, if this
/// sub was an aggregate. A row unsubscribe finds no route and is a no-op.
async fn drop_tab_aggregate<U>(
    worker: &mut ConnettoConnection<U>,
    agg_routes: &mut HashMap<String, AggRoute>,
    id: TabId,
    tab_sub: &str,
) -> Result<(), TabFault>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let upstream = agg_routes
        .iter()
        .find(|(_, route)| route.tab == id && route.tab_sub == tab_sub)
        .map(|(upstream_id, _)| upstream_id.clone());
    if let Some(upstream_id) = upstream {
        agg_routes.remove(&upstream_id);
        worker
            .unsubscribe(&upstream_id)
            .await
            .map_err(RelayError::from)?;
    }
    Ok(())
}

/// Serve one tab row or aggregate subscription, or scope its failure.
///
/// A query the hub cannot parse or serve draws a `NonFatalError` correlated to
/// its sub id, leaving the tab and its siblings alive, mirroring the direct
/// server. An aggregate registers a private upstream sub. A row subscription is
/// answered from the worker replica and its tables recorded for later routing.
#[expect(
    clippy::too_many_arguments,
    reason = "the subscription needs the worker, the routes, the blank state, the local tables and the refused tables, none of which belongs on another's struct"
)]
async fn handle_tab_subscribe<U>(
    worker: &mut ConnettoConnection<U>,
    agg_routes: &mut HashMap<String, AggRoute>,
    blank: &mut BlankState,
    local_tables: &HashSet<String>,
    refused_tables: &HashMap<String, Refused>,
    tab: &mut TabState,
    id: TabId,
    subscribe: Subscribe,
) -> Result<(), TabFault>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    if subscribe.spec.shape != SubscriptionShape::Rows {
        return register_tab_aggregate(worker, agg_routes, tab, id, subscribe).await;
    }
    let tables = match worker.subscription_tables(&subscribe.spec) {
        Ok(tables) => tables,
        Err(ClientError::NotGranted { table, kind }) => {
            refuse_ungranted(tab, id, &subscribe.sub_id, table, kind);
            return Ok(());
        }
        Err(err) => {
            tracing::warn!(tab = %id, sub_id = %subscribe.sub_id, error = %err, "tab subscription refused");
            send_tab_nonfatal(tab, &subscribe.sub_id, SUBSCRIPTION_REFUSED);
            return Ok(());
        }
    };
    // The server itself refuses any subscription reading a table it cannot
    // serve, so the hub answers what the server answered and no snapshot,
    // rather than an empty one.
    if let Some(refused) = tables.iter().find_map(|table| refused_tables.get(table)) {
        tracing::warn!(tab = %id, sub_id = %subscribe.sub_id, "tab subscription reads a fully refused upstream");
        send_tab_refusal(tab, &subscribe.sub_id, refused);
        return Ok(());
    }
    let unsettled = match serve_snapshot(
        worker,
        blank,
        local_tables,
        tab,
        &subscribe.sub_id,
        &tables,
    ) {
        Ok(unsettled) => unsettled,
        Err(err) => {
            tracing::warn!(tab = %id, sub_id = %subscribe.sub_id, error = %err, "tab snapshot failed");
            send_tab_nonfatal(tab, &subscribe.sub_id, SUBSCRIPTION_REFUSED);
            return Ok(());
        }
    };
    tab.subs.retain(|sub| sub.sub_id != subscribe.sub_id);
    tab.subs.push(TabSub {
        sub_id: subscribe.sub_id,
        tables,
        unsettled,
    });
    Ok(())
}

/// The tables whose covering upstream subscriptions the server has all
/// refused, so the hub can never serve them a snapshot, each with the refusal
/// of its covering upstream first by sub id that a tab reading it is answered.
fn fully_refused_tables(state: &HubState) -> HashMap<String, Refused> {
    let mut coverers: HashMap<&str, Vec<&str>> = HashMap::new();
    for (sub_id, tables) in &state.resync_tables {
        for table in tables {
            coverers
                .entry(table.as_str())
                .or_default()
                .push(sub_id.as_str());
        }
    }
    coverers
        .into_iter()
        .filter_map(|(table, subs)| {
            let mut refusals = subs
                .into_iter()
                .map(|sub_id| Some((sub_id, state.refused_upstreams.get(sub_id)?)))
                .collect::<Option<Vec<_>>>()?;
            refusals.sort_unstable_by_key(|(sub_id, _)| *sub_id);
            let (_, refused) = refusals.first()?;
            Some((table.to_owned(), (*refused).clone()))
        })
        .collect()
}

/// Handle one control frame from a tab.
#[expect(
    clippy::too_many_lines,
    reason = "one straight match over the tab's control frames"
)]
async fn handle_tab_control<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    notices: &UnboundedSender<HubNotice>,
    id: TabId,
    message: ControlMessage,
) -> Result<(), TabFault>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let refused_tables = fully_refused_tables(state);
    let locked = hub_locked(state);
    let Some(tab) = state.tabs.get_mut(&id) else {
        return Ok(());
    };
    match message {
        ControlMessage::Handshake(handshake) => {
            if tab.handshaken {
                return Err(TabFault::Close("second handshake".to_owned()));
            }
            // A tab from another build of the application would read the
            // worker's replica through a schema it was not built for, so it is
            // refused exactly as the server refuses the worker (R31).
            if let Some(worker_major) = worker.schema_major()
                && handshake.schema_major != Some(worker_major)
            {
                return Err(TabFault::Refuse(FatalErrorReason::MajorMismatch {
                    server: worker_major,
                    client: handshake.schema_major,
                }));
            }
            let client_uuid = tab_key(&handshake.client_id);
            tab.handshaken = true;
            tab.client_id = Some(client_uuid);
            tab.applied_watermark = tab_watermark(worker, client_uuid)?;
            tab.local_watermark = if state.local_tables.is_empty() {
                None
            } else {
                local_tab_watermark(worker, client_uuid)?
            };
            // The frontier is the tab's own durable watermark. A fresh tab
            // presents no number and the protocol answers a fresh number at 0.
            let (number, frontier) = match handshake.writer {
                WriterRequest::Issue { .. } => (tab_writer_number(client_uuid), 0),
                WriterRequest::Number { number, .. } => (
                    number,
                    match (tab.applied_watermark, tab.local_watermark) {
                        (Some(synced), Some(local)) => synced.max(local),
                        (synced, local) => synced.or(local).unwrap_or(0),
                    },
                ),
                WriterRequest::Device => {
                    return Err(TabFault::Close(
                        "a tab never writes as a device key".to_owned(),
                    ));
                }
            };
            // The hub owns the one upstream run, so a tab has neither a
            // handle of its own nor anything to resume on.
            let _ = tab.out.send(TabOut::Control(ControlMessage::HandshakeAck(
                HandshakeAck {
                    connection_id: format!("relay-{}", handshake.client_id),
                    session_token: "relay".to_owned(),
                    resume_token: "relay".to_owned(),
                    current_cursor: relay_cursor(worker),
                    schema_version: worker.schema_version().cloned(),
                    // The worker's major's sunset, when the hub learned it, so
                    // the tab's client raises the event from its own ack and
                    // prompts its application to update (R107).
                    sunset_at_secs: state.sunset,
                    courier: false,
                    push: false,
                    durable: false,
                    initial_credits: INITIAL_CREDITS,
                    writer: Some(WriterGrant {
                        number,
                        frontier,
                    }),
                },
            )));
            // Right after its own ack, so a tab knows from its first moment
            // whether what it is about to read is current. Waiting for the next
            // change would leave a tab that attached during an outage showing
            // stale rows with nothing saying so.
            let _ = tab.out.send(TabOut::Control(ControlMessage::SyncStatus(
                state.sync_status,
            )));
            // The tab's mirror runs the worker's translated schema, whose
            // views filter on who is signed in, and the tab holds no
            // credential, so it answers them as the worker does.
            let identity = worker.relay_identity().map_err(RelayError::from)?;
            let _ = tab
                .out
                .send(TabOut::Control(ControlMessage::TabIdentity(identity)));
            // A tab that arrives while the gate is locked learns it at the
            // same moment, so it starts refusing.
            if let Some(gate) = state.gate {
                let _ = tab
                    .out
                    .send(TabOut::Control(ControlMessage::GateState(gate)));
            }
            // The worker's unsynced work, which the tab's mirror holds no
            // outbox to read, unless the gate hides the application's data.
            if !locked {
                let _ = tab.out.send(TabOut::Control(ControlMessage::TabUnsynced(
                    state.stated_unsynced.clone(),
                )));
            }
            // The courier notices no tab has acked yet, the ones the boot
            // received before the hub existed among them (R78 decision 41 as
            // amended).
            for notice in worker.held_courier_notices() {
                let _ = tab
                    .out
                    .send(TabOut::Control(ControlMessage::CourierNotice(
                        notice.clone(),
                    )));
            }
            // Every stored declaration and the cause it holds, which the
            // worker keeps and the tab lists and reports, unless the gate
            // hides the application's data.
            if !locked {
                for declaration in worker.declaration_causes().map_err(RelayError::from)? {
                    let _ = tab
                        .out
                        .send(TabOut::Control(ControlMessage::TabDeclaration(declaration)));
                }
            }
            let _ = notices.send(HubNotice::Handshake {
                tab: id,
                client_id: handshake.client_id,
            });
            Ok(())
        }
        ControlMessage::Subscribe(subscribe) if tab.handshaken => {
            handle_tab_subscribe(
                worker,
                &mut state.agg_routes,
                &mut state.blank,
                &state.local_tables,
                &refused_tables,
                tab,
                id,
                subscribe,
            )
            .await
        }
        ControlMessage::Unsubscribe(unsubscribe) if tab.handshaken => {
            tab.subs.retain(|sub| sub.sub_id != unsubscribe.sub_id);
            drop_tab_aggregate(worker, &mut state.agg_routes, id, &unsubscribe.sub_id).await
        }
        ControlMessage::Ping(ping) if tab.handshaken => {
            let _ = tab.out.send(TabOut::Control(ControlMessage::Pong(Pong {
                nonce: ping.nonce,
            })));
            Ok(())
        }
        ControlMessage::MutationHeader(header) if tab.handshaken => {
            if tab.pending_write.replace(header.client_seq).is_some() {
                return Err(TabFault::Close(
                    "mutation header while another mutation is in flight".to_owned(),
                ));
            }
            Ok(())
        }
        ControlMessage::AckCredits(ack) if tab.handshaken => {
            tab.credits = tab.credits.saturating_add(ack.credits);
            flush_tab_bulk(tab);
            Ok(())
        }
        ControlMessage::TabShareKeyChange(request) if tab.handshaken => {
            serve_tab_share_key_change(worker, state, id, request).await?;
            Ok(())
        }
        ControlMessage::TabStorageUse(request) if tab.handshaken => {
            serve_tab_storage_use(worker, state, id, request);
            Ok(())
        }
        ControlMessage::TabDismissRefusal(request) if tab.handshaken => {
            serve_tab_dismiss_refusal(worker, state, id, request);
            Ok(())
        }
        ControlMessage::TabReset(request) if tab.handshaken => {
            serve_tab_reset(worker, state, id, request)?;
            Ok(())
        }
        ControlMessage::TabDeclare(request) if tab.handshaken => {
            serve_tab_declaration(worker, state, id, TabDeclaring::Declare(request)).await;
            Ok(())
        }
        ControlMessage::TabRelease(request) if tab.handshaken => {
            serve_tab_declaration(worker, state, id, TabDeclaring::Release(request)).await;
            Ok(())
        }
        // A tab's receipt of a relayed courier notice frame, the first of
        // which the worker acks upstream, a later one naming a frame the
        // worker no longer holds and sending nothing (R78 decision 41 as
        // amended). A failed ack leaves the worker's own pump to find the
        // dropped transport, and the rows come again at the next handshake.
        ControlMessage::CourierNoticeAck(ack) if tab.handshaken => {
            if let Err(err) = worker.ack_courier_notice(&ack.notice_id).await {
                tracing::warn!(error = %err, "acking a courier notice upstream failed");
            }
            Ok(())
        }
        ControlMessage::CourierAuditCancel(cancel) if tab.handshaken => {
            state.audits.cancel(id, &cancel.request_id);
            state.audits.reap(&state.tabs);
            Ok(())
        }
        ControlMessage::BindDevice(_) | ControlMessage::RetireWriter(_) => {
            Err(TabFault::Close(
                "a tab never binds or retires a writer, the worker's connection is the profile's one writer".to_owned(),
            ))
        }
        other => Err(TabFault::Close(format!(
            "unsupported tab frame in this increment: {other:?}"
        ))),
    }
}

/// Handle one bulk frame from a tab: the patchset of an announced
/// mutation. The changeset is decoded, classified by the tables it
/// touches, and dispatched to its tier. A mutation spanning both tiers is
/// rejected: applying it would tear on an upstream rejection, because the
/// rollback inverts the tab's whole changeset while the local half stays
/// committed everywhere else.
async fn handle_tab_bulk<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    content: Option<&ContentArchive<BrowserStore>>,
    walk: &mut WalkState,
    id: TabId,
    bulk: BulkMessage,
) -> Result<(), TabFault>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let patch = match bulk {
        BulkMessage::MutationPatch(patch) => patch,
        other => {
            return Err(TabFault::Close(format!(
                "unexpected bulk frame from the tab: {other:?}"
            )));
        }
    };
    let (tab_seq, out) = {
        let Some(tab) = state.tabs.get_mut(&id) else {
            return Ok(());
        };
        let Some(tab_seq) = tab.pending_write.take() else {
            return Err(TabFault::Close(
                "mutation patchset without a preceding header".to_owned(),
            ));
        };
        if patch.client_seq != tab_seq {
            return Err(TabFault::Close(format!(
                "mutation patchset seq {} does not match header seq {tab_seq}",
                patch.client_seq
            )));
        }
        (tab_seq, tab.out.clone())
    };
    let Ok(changeset) = zstd::decode_all(patch.patchset_zstd.as_slice()) else {
        return Err(TabFault::Close("undecodable mutation patchset".to_owned()));
    };
    let Ok(tables) = changeset_tables(&changeset) else {
        return Err(TabFault::Close("unparsable mutation changeset".to_owned()));
    };
    let local_hit = tables.intersection(&state.local_tables).count();
    if local_hit > 0 && local_hit < tables.len() {
        let _ = out.send(TabOut::Control(ControlMessage::MutationReject(
            MutationReject {
                client_seq: tab_seq,
                reason: MutationRejectReason::Other {
                    detail: "a mutation must not span the synced and local tiers, \
                             commit each tier in its own transaction"
                        .to_owned(),
                },
            },
        )));
        return Ok(());
    }
    if local_hit > 0 {
        return handle_local_mutation(worker, state, id, tab_seq, &changeset);
    }
    // Content rides a mutation that names it: a changeset carrying a staged
    // file's identity commits the manifest, the upload queue entry and the
    // rows together. A changeset naming nothing staged is an ordinary
    // mutation, and staged content it never names ages out.
    let staged = take_staged(state, id, &changeset);
    handle_synced_mutation(
        worker, state, id, tab_seq, &changeset, staged, content, walk,
    )
    .await
}

/// Apply one pure local tier mutation and fan out what it changed.
///
/// The changeset commits into the attached device-private tables together
/// with the tab's durable watermark, in one transaction on the worker
/// connection. The hub is the terminal authority for this tier (there is no
/// upstream leg), so its own durable apply is the acknowledgement. Nothing
/// here can ride an upload: the outbox records no table of the tier.
///
/// The worker is the tier's one enforcer of references, since a tab mirror
/// holds only what its subscriptions cover and carries none (R92). They are
/// checked at the commit, so the order a tab touched its tables in cannot
/// refuse a valid write, and a violation still standing there rejects the
/// whole mutation back to its author.
///
/// What the worker changed, cascades included, fans out to every tab with a
/// subscription reading a table it touched, the originator included: its
/// re-apply is idempotent under the client's conflict policy and converges
/// every mirror on the hub's serialization order.
fn handle_local_mutation<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    id: TabId,
    tab_seq: u64,
    changeset: &[u8],
) -> Result<(), TabFault>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let (client_id, out, watermark) = {
        let Some(tab) = state.tabs.get(&id) else {
            return Ok(());
        };
        // A mutation frame is only accepted after the handshake, which is what
        // sets the id, so no id means a tab that cannot be keyed.
        let Some(client_id) = tab.client_id else {
            return Ok(());
        };
        (client_id, tab.out.clone(), tab.local_watermark)
    };
    if watermark.is_some_and(|watermark| tab_seq <= watermark) {
        // Already applied to the tier by an earlier delivery. The hub is
        // the authority, so a plain re-acknowledgement is complete here.
        let _ = out.send(TabOut::Control(ControlMessage::MutationApplied(
            MutationApplied {
                client_seq: tab_seq,
            },
        )));
        return Ok(());
    }
    let Ok(seq) = i64::try_from(tab_seq) else {
        return Err(TabFault::Close("sequence overflows storage".to_owned()));
    };
    if state.local_tables.is_empty() {
        return Ok(());
    }
    let applied = worker.conn().transaction::<_, TabApplyError, _>(|conn| {
        conn.batch_execute("PRAGMA defer_foreign_keys = ON")?;
        let effect = {
            let session_err =
                |err: diesel_sqlite_session::SessionError| TabApplyError::Session(err.to_string());
            let mut record = conn.create_session_on(LOCAL_SCHEMA).map_err(session_err)?;
            for table in &state.local_tables {
                record.attach_by_name(table).map_err(session_err)?;
            }
            replay_aborting(conn, changeset, &|_| LOCAL_SCHEMA)?;
            // Taken before the watermark write, which lives in the same schema.
            record.changeset().map_err(session_err)?
        };
        {
            use local_schema::_connetto_tab_mutations::dsl as wm;
            // MAX(a, b) as a 2-arg scalar is not in diesel's aggregate DSL;
            // raw fragment used only for that one update expression.
            diesel::insert_into(wm::_connetto_tab_mutations)
                .values((wm::client_id.eq(client_id), wm::last_seq.eq(seq)))
                .on_conflict(wm::client_id)
                .do_update()
                .set(
                    wm::last_seq.eq(diesel::dsl::sql::<diesel::sql_types::BigInt>(
                        "MAX(last_seq, excluded.last_seq)",
                    )),
                )
                .execute(conn)?;
        }
        Ok(effect)
    });
    let effect = match applied {
        Ok(effect) => effect,
        Err(TabApplyError::Apply(detail)) => {
            reject_mutation(&out, tab_seq, format!("local tier apply failed: {detail}"));
            return Ok(());
        }
        Err(TabApplyError::Db(err)) => return Err(RelayError::from(err).into()),
        Err(TabApplyError::Session(detail)) => return Err(RelayError::Session(detail).into()),
    };
    if let Some(tab) = state.tabs.get_mut(&id) {
        tab.local_watermark = Some(tab_seq);
    }
    let _ = out.send(TabOut::Control(ControlMessage::MutationApplied(
        MutationApplied {
            client_seq: tab_seq,
        },
    )));
    if effect.is_empty() {
        return Ok(());
    }
    let tables = changeset_tables(&effect)?;
    let payload = zstd::encode_all(effect.as_slice(), ZSTD_LEVEL).map_err(RelayError::from)?;
    // The worker's own cursor stamps the fan-out. Read here rather than passed
    // in, because this tier has no upstream leg that could advance it.
    let cursor = relay_cursor(worker);
    for tab in state.tabs.values_mut() {
        let Some(sub) = tab.subs.iter().find(|sub| !sub.tables.is_disjoint(&tables)) else {
            continue;
        };
        let msg = BulkMessage::LivePatch(LivePatch::new(
            sub.sub_id.clone(),
            cursor.clone(),
            payload.clone(),
        ));
        enqueue_tab_frame(tab, TabDeliverable::Rows(msg));
    }
    Ok(())
}

/// Apply one synced tier mutation to the worker replica.
///
/// The changeset is applied outside the write exemption (so the worker's
/// outbox records it and the following push uploads it), and the
/// tab's durable watermark advances in the same transaction. A replayed
/// sequence at or below the watermark is re-acknowledged, never
/// re-applied. The end-to-end acknowledgement the tab retires its pending
/// record on arrives separately, when the SERVER confirms the forwarded
/// mutation. An apply failure rejects the mutation back to the tab and
/// leaves the replica untouched, since the abort policy rolls the whole
/// apply back.
///
/// When the changeset paired with staged content, every named file is chunked
/// into the encrypted store and their manifests and upload entries commit in
/// the same transaction as the rows, each declared identity checked against
/// what its bytes actually hash to. A chunking, identity or apply failure on
/// any file rejects the mutation with nothing committed.
#[expect(
    clippy::too_many_arguments,
    reason = "the mutation needs its tab, its content archive and the walk to wake, none of which belongs on another's struct"
)]
async fn handle_synced_mutation<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    id: TabId,
    tab_seq: u64,
    changeset: &[u8],
    staged: Vec<StagedContent>,
    content: Option<&ContentArchive<BrowserStore>>,
    walk: &mut WalkState,
) -> Result<(), TabFault>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let (client_id, out, watermark) = {
        let Some(tab) = state.tabs.get(&id) else {
            return Ok(());
        };
        let Some(client_id) = tab.client_id else {
            return Ok(());
        };
        (client_id, tab.out.clone(), tab.applied_watermark)
    };
    if watermark.is_some_and(|watermark| tab_seq <= watermark) {
        // The worker owns the durable replay after the tab's copy is retired.
        let _ = out.send(TabOut::Control(ControlMessage::MutationApplied(
            MutationApplied {
                client_seq: tab_seq,
            },
        )));
        return Ok(());
    }
    if state.standalone_tables.is_some() {
        if !staged.is_empty() {
            reject_mutation(
                &out,
                tab_seq,
                "a standalone replica keeps no files".to_owned(),
            );
            return Ok(());
        }
        return handle_standalone_mutation(worker, state, id, client_id, &out, tab_seq, changeset);
    }
    // The tab sent logical names, and a split table's view refuses the replay.
    let map = worker.policy_tables().clone();
    let changeset = rename_to_physical(changeset, &map)?;
    let shared = worker.shared_tables().clone();
    let Ok(seq) = i64::try_from(tab_seq) else {
        return Err(TabFault::Close("sequence overflows storage".to_owned()));
    };
    if staged.is_empty() {
        let commit_checks = worker.commit_checks();
        let applied = worker.conn().transaction::<_, TabApplyError, _>(|conn| {
            // One replay keeps the tab's first-write order across both schemas.
            replay_aborting(conn, &changeset, &|table| replica_schema(&shared, table))?;
            commit_checks
                .run(conn)
                .map_err(|err| TabApplyError::Apply(err.to_string()))?;
            record_tab_watermark(conn, client_id, seq)?;
            Ok(())
        });
        match applied {
            Ok(()) => {}
            Err(TabApplyError::Apply(detail)) => {
                reject_mutation(
                    &out,
                    tab_seq,
                    format!("worker replica apply failed: {detail}"),
                );
                return Ok(());
            }
            Err(TabApplyError::Db(err)) => return Err(RelayError::from(err).into()),
            Err(TabApplyError::Session(detail)) => {
                return Err(RelayError::Session(detail).into());
            }
        }
    } else {
        match commit_staged_mutation(worker, content, staged, &changeset, &shared, client_id, seq)
            .await
        {
            Ok(()) => {
                // The commit left an outbox entry the driver has not been
                // told about, and no upstream event may arrive to tell it.
                walk.outbox_wake = true;
            }
            Err(detail) => {
                reject_mutation(&out, tab_seq, detail);
                return Ok(());
            }
        }
    }
    if let Some(tab) = state.tabs.get_mut(&id) {
        tab.applied_watermark = Some(tab_seq);
    }
    let writer = worker.mutation_writer();
    if let Some(worker_seq) = worker.push().await.map_err(RelayError::from)? {
        state.seq_map.insert(
            (writer, worker_seq),
            WriteRoute {
                tab: id,
                tab_sequence: tab_seq,
                acknowledged: false,
                settled: false,
            },
        );
    }
    Ok(())
}

/// Commit a tab's synced mutation on a standalone replica, acknowledging it
/// at once and fanning out its effect, triggers included, under logical
/// names (R121).
fn handle_standalone_mutation<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    id: TabId,
    client_id: rosetta_uuid::Uuid,
    out: &UnboundedSender<TabOut>,
    tab_seq: u64,
    changeset: &[u8],
) -> Result<(), TabFault>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let Some(tables) = &state.standalone_tables else {
        return Ok(());
    };
    let map = worker.policy_tables().clone();
    let physical = rename_to_physical(changeset, &map)?;
    let Ok(seq) = i64::try_from(tab_seq) else {
        return Err(TabFault::Close("sequence overflows storage".to_owned()));
    };
    let commit_checks = worker.commit_checks();
    let applied = worker.conn().transaction::<_, TabApplyError, _>(|conn| {
        let effect = {
            let session_err =
                |err: diesel_sqlite_session::SessionError| TabApplyError::Session(err.to_string());
            let mut record = conn.create_session().map_err(session_err)?;
            for table in tables {
                record.attach_by_name(table).map_err(session_err)?;
            }
            replay_aborting(conn, &physical, &|_| MAIN_SCHEMA)?;
            commit_checks
                .run(conn)
                .map_err(|err| TabApplyError::Apply(err.to_string()))?;
            record.changeset().map_err(session_err)?
        };
        record_tab_watermark(conn, client_id, seq)?;
        Ok(effect)
    });
    let effect = match applied {
        Ok(effect) => effect,
        Err(TabApplyError::Apply(detail)) => {
            reject_mutation(
                out,
                tab_seq,
                format!("worker replica apply failed: {detail}"),
            );
            return Ok(());
        }
        Err(TabApplyError::Db(err)) => return Err(RelayError::from(err).into()),
        Err(TabApplyError::Session(detail)) => return Err(RelayError::Session(detail).into()),
    };
    if let Some(tab) = state.tabs.get_mut(&id) {
        tab.applied_watermark = Some(tab_seq);
    }
    let _ = out.send(TabOut::Control(ControlMessage::MutationApplied(
        MutationApplied {
            client_seq: tab_seq,
        },
    )));
    let effect = if effect.is_empty() {
        None
    } else {
        live_effect(&rename_to_logical(&effect, &map)?)?
    };
    fan_out_effect(worker, state, effect.as_ref(), Some((id, tab_seq)));
    if let Some(effect) = &effect {
        announce_change(state, &effect.tables, ChangeAuthor::Visitor);
    }
    Ok(())
}

/// A committed write's logical changeset, the tables it touched and the
/// payload a `LivePatch` carries.
struct LiveEffect {
    tables: HashSet<String>,
    payload: Vec<u8>,
}

/// The live effect of `logical`, absent when it changed no row.
///
/// # Errors
///
/// [`RelayError`] when the changeset does not parse or compress.
fn live_effect(logical: &[u8]) -> Result<Option<LiveEffect>, RelayError> {
    if logical.is_empty() {
        return Ok(None);
    }
    let tables = changeset_tables(logical)?;
    let payload = zstd::encode_all(logical, ZSTD_LEVEL)?;
    Ok(Some(LiveEffect { tables, payload }))
}

/// Send `effect` to every tab with a subscription on a table it touched,
/// and settle the writing tab's mutation behind it when `settled` names one.
fn fan_out_effect<U>(
    worker: &ConnettoConnection<U>,
    state: &mut HubState,
    effect: Option<&LiveEffect>,
    settled: Option<(TabId, u64)>,
) where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let cursor = relay_cursor(worker);
    for (identifier, tab) in &mut state.tabs {
        let message = effect.and_then(|effect| {
            let sub = tab
                .subs
                .iter()
                .find(|sub| !sub.tables.is_disjoint(&effect.tables))?;
            Some(BulkMessage::LivePatch(LivePatch::new(
                sub.sub_id.clone(),
                cursor.clone(),
                effect.payload.clone(),
            )))
        });
        let settled = settled
            .filter(|(writer, _)| writer == identifier)
            .map(|(_, tab_seq)| tab_seq);
        if let Some(message) = message {
            if let Some(tab_seq) = settled {
                enqueue_tab_settlement(tab, tab_seq, SettlementKind::Ahead);
            }
            enqueue_tab_frame(tab, TabDeliverable::Rows(message));
        }
        if let Some(tab_seq) = settled {
            enqueue_tab_settlement(tab, tab_seq, SettlementKind::End);
        }
    }
}

/// Name a committed write on a standalone worker's change stream.
fn announce_change(state: &HubState, tables: &HashSet<String>, author: ChangeAuthor) {
    let Some(changes) = &state.changes else {
        return;
    };
    let mut tables: Vec<String> = tables.iter().cloned().collect();
    tables.sort_unstable();
    // A send with no reader drops the item, which no script missed.
    let _ = changes.send(StandaloneChange { tables, author });
}

/// Run a colleague's write on a standalone worker's replica, fan its effect
/// out to every tab reading a touched table and name it on the change
/// stream. The inner error is the replica's refusal, answered to the caller.
///
/// # Errors
///
/// [`RelayError`] when the committed effect does not parse or compress.
fn serve_colleague<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    colleague: &Colleague,
    write: ColleagueWrite,
) -> Result<Result<(), ClientError>, RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let logical = match worker.write_as_recorded(colleague, write) {
        Ok(((), logical)) => logical,
        Err(error) => return Ok(Err(error)),
    };
    if let Some(effect) = live_effect(&logical)? {
        fan_out_effect(worker, state, Some(&effect), None);
        announce_change(state, &effect.tables, ChangeAuthor::Colleague);
    }
    Ok(Ok(()))
}

/// Put a standalone worker's replica back to its snapshot, send every tab
/// subscription `FullResyncRequired` and a fresh snapshot, name the reset
/// on the change stream, then answer the asking tab.
///
/// # Errors
///
/// [`RelayError`] when a fresh snapshot cannot be served.
fn serve_tab_reset<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    id: TabId,
    request: TabReset,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let outcome = match state.standalone_tables.clone() {
        None => TabResetOutcome::NotStandalone,
        Some(physical) => match worker.reset_to_snapshot() {
            Ok(()) => {
                let map = worker.policy_tables();
                let tables: HashSet<String> = physical
                    .iter()
                    .map(|table| map.logical(table).unwrap_or(table).to_lowercase())
                    .collect();
                resnapshot_tabs(worker, state, |_| true, &FullResyncReason::SnapshotReset)?;
                announce_change(state, &tables, ChangeAuthor::Reset);
                TabResetOutcome::Reset
            }
            Err(error) => TabResetOutcome::Refused(error.to_string()),
        },
    };
    if let Some(tab) = state.tabs.get_mut(&id) {
        enqueue_tab_frame(
            tab,
            TabDeliverable::ResetAnswered(TabResetAnswer {
                request_id: request.request_id,
                outcome,
            }),
        );
    }
    Ok(())
}

/// Chunk the staged blobs and commit their manifests, outbox entries, the
/// watermark and the row change in one transaction.
///
/// The error is the refusal detail for the tab, never a hub fault.
async fn commit_staged_mutation<U>(
    worker: &mut ConnettoConnection<U>,
    content: Option<&ContentArchive<BrowserStore>>,
    staged: Vec<StagedContent>,
    changeset: &[u8],
    shared: &HashSet<String>,
    client_id: rosetta_uuid::Uuid,
    seq: i64,
) -> Result<(), String>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let Some(content) = content else {
        return Err("this worker holds no content archive".to_owned());
    };
    let mut manifests = Vec::with_capacity(staged.len());
    // Chunking runs outside the transaction so a large blob never holds the
    // write lock, and bytes chunked for a commit that never lands are orphans
    // the next sweep collects, as with the native client's staging.
    for staged in staged {
        let Ok(reader) = BlobSource::new(staged.blob) else {
            return Err("staged content could not be opened for reading".to_owned());
        };
        let manifest = content
            .chunk_file(reader, staged.mime)
            .await
            .map_err(|err| format!("staged content could not be chunked: {err}"))?;
        let worker_id = manifest.file_id();
        let declared = staged.file_id;
        if worker_id != declared {
            return Err(format!(
                "staged bytes hash to {worker_id}, the mutation names {declared}"
            ));
        }
        manifests.push(manifest);
    }
    let commit_checks = worker.commit_checks();
    content
        .commit_staged_batch(worker, &manifests, |conn| {
            replay_aborting(conn, changeset, &|table| replica_schema(shared, table)).map_err(
                |err| StageCommitError::Row(format!("worker replica apply failed: {err}")),
            )?;
            commit_checks.run(conn).map_err(|err| {
                StageCommitError::Row(format!("worker replica apply failed: {err}"))
            })?;
            record_tab_watermark(conn, client_id, seq)?;
            Ok(())
        })
        .map_err(|err| match err {
            StageCommitError::Row(detail) => detail,
            StageCommitError::Bookkeeping(err) => {
                format!("the worker could not record the staged file: {err}")
            }
        })
}

/// Answer a mutation with a refusal the tab can surface.
fn reject_mutation(out: &UnboundedSender<TabOut>, tab_seq: u64, detail: String) {
    let _ = out.send(TabOut::Control(ControlMessage::MutationReject(
        MutationReject {
            client_seq: tab_seq,
            reason: MutationRejectReason::Other { detail },
        },
    )));
}

/// Advance one tab's durable mutation watermark inside the transaction that
/// applied its mutation.
///
/// `sql_query` is kept because `connetto_hub`._`tab_mutations` is in an ATTACHED
/// schema that diesel's table! macro does not model for SQLite.
fn record_tab_watermark(
    conn: &mut SqliteConnection,
    client_id: rosetta_uuid::Uuid,
    seq: i64,
) -> Result<(), diesel::result::Error> {
    diesel::sql_query(
        "INSERT INTO connetto_hub._tab_mutations (client_id, last_seq) VALUES (?, ?) \
         ON CONFLICT (client_id) DO UPDATE SET \
         last_seq = MAX(last_seq, excluded.last_seq)",
    )
    .bind::<rosetta_uuid::diesel_impls::Uuid, _>(client_id)
    .bind::<diesel::sql_types::BigInt, _>(seq)
    .execute(conn)?;
    Ok(())
}

/// Take the staged blobs a synced changeset names, one per named identity and
/// oldest first, dropping entries that went stale waiting for a mutation.
fn take_staged(state: &mut HubState, id: TabId, changeset: &[u8]) -> Vec<StagedContent> {
    let Some(tab) = state.tabs.get_mut(&id) else {
        return Vec::new();
    };
    if tab.staged.is_empty() {
        return Vec::new();
    }
    let now = SystemClock.monotonic();
    tab.staged
        .retain(|staged| now.saturating_sub(staged.taken) < STALE_CONTENT);
    let named = changeset_blob_values(changeset);
    if named.is_empty() {
        return Vec::new();
    }
    let mut selected = Vec::new();
    for _ in 0..tab.staged.len() {
        let Some(staged) = tab.staged.pop_front() else {
            break;
        };
        if named.contains(&staged.file_id)
            && !selected
                .iter()
                .any(|taken: &StagedContent| taken.file_id == staged.file_id)
        {
            selected.push(staged);
        } else {
            tab.staged.push_back(staged);
        }
    }
    selected
}

/// The file identities a changeset could be naming: every 32-byte blob value
/// it writes, which is where staged content declares itself. Old images are
/// never scanned: a row's previous identity names content the hub holds
/// already, not content this mutation uploaded.
///
/// Only changesets are scanned. A tab's own capture produces changesets, and
/// a patchset from a foreign tab is applied without content either way.
fn changeset_blob_values(bytes: &[u8]) -> Vec<FileId> {
    fn named(value: &Value<String, Vec<u8>>) -> Option<FileId> {
        let Value::Blob(blob) = value else {
            return None;
        };
        <[u8; 32]>::try_from(blob.as_slice())
            .ok()
            .map(FileId::from_bytes)
    }
    let Ok(parsed) = ParsedDiffSet::parse(bytes) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    if let ParsedDiffSet::Changeset(diff) = parsed {
        for op in diff.iter() {
            match op {
                ChangesetOp::Insert { values, .. } => {
                    found.extend(values.iter().filter_map(named));
                }
                ChangesetOp::Update { values, .. } => {
                    found.extend(values.iter().filter_map(|pair| named(pair.1.as_ref()?)));
                }
                ChangesetOp::Delete { .. } => {}
            }
        }
    }
    found
}

/// cannot hold the hub. Both serve wherever they arrive, like `Attached`:
/// they write hub state or read the replica, never the server on the
/// critical path a resolve cannot wait out.
async fn handle_tab_internal<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    content: Option<&ContentArchive<BrowserStore>>,
    walk: &mut WalkState,
    id: TabId,
    frame: ContentFrame,
    blob: Option<web_sys::Blob>,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    if !state.tabs.get(&id).is_some_and(|tab| tab.handshaken) {
        return Ok(());
    }
    match frame {
        ContentFrame::Stage { file_id, mime } => {
            let Some(tab) = state.tabs.get_mut(&id) else {
                return Ok(());
            };
            let Some(blob) = blob else {
                tracing::warn!(tab = %id, "a stage message carried no blob");
                return Ok(());
            };
            let now = SystemClock.monotonic();
            tab.staged
                .retain(|staged| now.saturating_sub(staged.taken) < STALE_CONTENT);
            if tab.staged.len() >= MAX_STAGED_CONTENT {
                tracing::warn!(
                    tab = %id,
                    "the tab already holds the maximum unpaired stages, refusing another; \
                     content it announces from here on will not ride its mutation"
                );
                return Ok(());
            }
            tab.staged.push_back(StagedContent {
                file_id: FileId::from_bytes(file_id),
                mime: mime_from_code(mime),
                blob,
                taken: now,
            });
            Ok(())
        }
        ContentFrame::Resolve {
            request_id,
            file_id,
        } => {
            resolve_frame(worker, state, content, id, request_id, file_id).await;
            Ok(())
        }
        pin @ (ContentFrame::Pin { .. }
        | ContentFrame::Unpin { .. }
        | ContentFrame::ListPins { .. }) => {
            serve_pin_frame(worker, state, content, id, pin);
            Ok(())
        }
        queue @ (ContentFrame::RefusedContent { .. }
        | ContentFrame::RetryRefused { .. }
        | ContentFrame::RetiredContent { .. }
        | ContentFrame::ForgetRetiredContent { .. }) => {
            serve_queue_frame(worker, state, content, walk, id, queue);
            Ok(())
        }
        ContentFrame::FetchPinned { request_id } => {
            fetch_pinned_frame(worker, state, content, id, request_id).await;
            Ok(())
        }
        ContentFrame::Tidy { request_id } => {
            serve_tidy_frame(worker, state, content, id, request_id).await;
            Ok(())
        }
        ContentFrame::ResolveReply { .. }
        | ContentFrame::PinReply { .. }
        | ContentFrame::QueueReply { .. }
        | ContentFrame::FetchPinnedReply { .. }
        | ContentFrame::TidyReply { .. } => Ok(()),
    }
}

/// Answers a tab's resolve with the local check, a ticket it sends out or
/// an unavailable, the way the tab's own lane settles a resolve.
async fn resolve_frame<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    content: Option<&ContentArchive<BrowserStore>>,
    id: TabId,
    request_id: u64,
    file_id: [u8; 32],
) where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let start = match content {
        Some(content) => {
            match content
                .start_resolve_connection(worker, FileId::from_bytes(file_id))
                .await
            {
                Ok(start) => Some(start),
                Err(err) => {
                    tracing::warn!(
                        tab = %id,
                        ?err,
                        "the resolve's ticket request could not go out"
                    );
                    None
                }
            }
        }
        None => None,
    };
    match start {
        Some(ResolveStart::Waiting(ticket)) => {
            state.pending_resolve.push(PendingHubResolve {
                tab: id,
                request_id,
                ticket,
                deadline: SystemClock.monotonic() + RESOLVE_WAIT,
            });
        }
        Some(ResolveStart::Answered(Resolved::Remote { url })) => {
            answer_resolve(state, id, request_id, WireResolve::Remote { url }, None);
        }
        Some(ResolveStart::Answered(Resolved::Local { bytes, .. })) => {
            answer_resolve(state, id, request_id, WireResolve::Local, Some(bytes));
        }
        Some(ResolveStart::Answered(Resolved::Unavailable)) | None => {
            answer_resolve(state, id, request_id, WireResolve::Unavailable, None);
        }
    }
}

/// Answers a tab's pin, unpin or pin listing from the replica.
fn serve_pin_frame<U: Transport>(
    worker: &mut ConnettoConnection<U>,
    state: &HubState,
    content: Option<&ContentArchive<BrowserStore>>,
    tab: TabId,
    frame: ContentFrame,
) {
    let (request_id, answer) = match frame {
        ContentFrame::Pin {
            request_id,
            name,
            query,
            file_id_column,
        } => (
            request_id,
            with_archive(content, |archive| {
                archive.pin_content(worker, &name, &query, &file_id_column)
            })
            .map_or_else(WirePins::Refused, |()| WirePins::Done),
        ),
        ContentFrame::Unpin { request_id, name } => (
            request_id,
            with_archive(content, |archive| archive.unpin_content(worker, &name))
                .map_or_else(WirePins::Refused, |()| WirePins::Done),
        ),
        ContentFrame::ListPins { request_id } => (
            request_id,
            with_archive(content, |archive| archive.content_pins(worker))
                .map_or_else(WirePins::Refused, WirePins::Pins),
        ),
        ContentFrame::Stage { .. }
        | ContentFrame::Resolve { .. }
        | ContentFrame::ResolveReply { .. }
        | ContentFrame::PinReply { .. }
        | ContentFrame::RefusedContent { .. }
        | ContentFrame::RetryRefused { .. }
        | ContentFrame::RetiredContent { .. }
        | ContentFrame::ForgetRetiredContent { .. }
        | ContentFrame::QueueReply { .. }
        | ContentFrame::FetchPinned { .. }
        | ContentFrame::Tidy { .. }
        | ContentFrame::FetchPinnedReply { .. }
        | ContentFrame::TidyReply { .. } => return,
    };
    answer_pins(state, tab, request_id, answer);
}

/// Answers a tab's queue read or action from the replica.
fn serve_queue_frame<U: Transport>(
    worker: &mut ConnettoConnection<U>,
    state: &HubState,
    content: Option<&ContentArchive<BrowserStore>>,
    walk: &mut WalkState,
    tab: TabId,
    frame: ContentFrame,
) {
    let (request_id, answer) = match frame {
        ContentFrame::RefusedContent { request_id } => (
            request_id,
            with_archive(content, |archive| archive.refused_content(worker)).map_or_else(
                WireQueue::Refused,
                |refusals| {
                    WireQueue::Refusals(
                        refusals
                            .into_iter()
                            .map(|(file_id, detail)| (*file_id.as_bytes(), detail))
                            .collect(),
                    )
                },
            ),
        ),
        ContentFrame::RetryRefused {
            request_id,
            file_id,
        } => {
            let cleared = with_archive(content, |archive| {
                archive.retry_refused(worker, FileId::from_bytes(file_id))
            });
            if cleared.is_ok() {
                // Wake the outbox driver wherever this request was served, so
                // neither a reconnect nor an import is needed to attempt the entry.
                walk.outbox_wake = true;
            }
            (
                request_id,
                cleared.map_or_else(WireQueue::Refused, |()| WireQueue::Done),
            )
        }
        ContentFrame::RetiredContent { request_id } => (
            request_id,
            with_archive(content, |archive| archive.retired_content(worker)).map_or_else(
                WireQueue::Refused,
                |retired| {
                    WireQueue::Retired(
                        retired
                            .into_iter()
                            .map(|file_id| *file_id.as_bytes())
                            .collect(),
                    )
                },
            ),
        ),
        ContentFrame::ForgetRetiredContent {
            request_id,
            file_ids,
        } => {
            let files: Vec<FileId> = file_ids
                .iter()
                .map(|file_id| FileId::from_bytes(*file_id))
                .collect();
            (
                request_id,
                with_archive(content, |archive| {
                    archive.forget_retired_content(worker, &files)
                })
                .map_or_else(WireQueue::Refused, |()| WireQueue::Done),
            )
        }
        ContentFrame::Stage { .. }
        | ContentFrame::Resolve { .. }
        | ContentFrame::ResolveReply { .. }
        | ContentFrame::Pin { .. }
        | ContentFrame::Unpin { .. }
        | ContentFrame::ListPins { .. }
        | ContentFrame::PinReply { .. }
        | ContentFrame::QueueReply { .. }
        | ContentFrame::FetchPinned { .. }
        | ContentFrame::Tidy { .. }
        | ContentFrame::FetchPinnedReply { .. }
        | ContentFrame::TidyReply { .. } => return,
    };
    answer_queue(state, tab, request_id, answer);
}

/// Runs `run` against the archive, refusing with the reason when content is
/// disabled or the record cannot be served.
fn with_archive<T>(
    content: Option<&ContentArchive<BrowserStore>>,
    run: impl FnOnce(&ContentArchive<BrowserStore>) -> Result<T, ContentError>,
) -> Result<T, String> {
    match content {
        Some(archive) => run(archive).map_err(|err| err.to_string()),
        None => Err("content is not enabled on this worker".to_owned()),
    }
}

/// Answers a tab's pin frame on its content lane.
fn answer_pins(state: &HubState, tab: TabId, request_id: u64, answer: WirePins) {
    if let Some(entry) = state.tabs.get(&tab) {
        let reply = ContentFrame::PinReply { request_id, answer };
        let _ = entry.out.send(TabOut::Internal(reply.to_json(), None));
    }
}

/// Answers a tab's queue frame on its content lane.
fn answer_queue(state: &HubState, tab: TabId, request_id: u64, answer: WireQueue) {
    if let Some(entry) = state.tabs.get(&tab) {
        let reply = ContentFrame::QueueReply { request_id, answer };
        let _ = entry.out.send(TabOut::Internal(reply.to_json(), None));
    }
}

/// Answers a tab's resolve on its content lane. A `Local` answer attaches its
/// bytes as the reply's blob; a tab that has detached loses the answer with
/// the lane.
fn answer_resolve(
    state: &mut HubState,
    tab: TabId,
    request_id: u64,
    answer: WireResolve,
    bytes: Option<Vec<u8>>,
) {
    let reply = ContentFrame::ResolveReply { request_id, answer };
    let blob = bytes.and_then(|bytes| {
        let parts = js_sys::Array::of1(&js_sys::Uint8Array::from(bytes.as_slice()));
        match web_sys::Blob::new_with_u8_array_sequence(&parts) {
            Ok(blob) => Some(blob),
            Err(err) => {
                tracing::warn!(
                    tab = %tab,
                    error = ?err,
                    "the browser refused a resolve reply blob"
                );
                None
            }
        }
    });
    if let Some(entry) = state.tabs.get(&tab) {
        let _ = entry.out.send(TabOut::Internal(reply.to_json(), blob));
    }
}

/// Fetches every pinned file whose bytes are missing locally, the way the
/// native client's fetch pass does. A ticket still in flight holds the
/// answer until the grant settles; files the server cannot serve are absent
/// from the list.
async fn fetch_pinned_frame<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    content: Option<&ContentArchive<BrowserStore>>,
    tab: TabId,
    request_id: u64,
) where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let Some(content) = content else {
        answer_fetch(
            state,
            tab,
            &ContentFrame::FetchPinnedReply {
                request_id,
                answer: WireFetch::Refused("content is not enabled on this worker".to_owned()),
            },
        );
        return;
    };
    let archive = content;
    let pinned = match archive.pinned_files(worker) {
        Ok(pinned) => pinned,
        Err(err) => {
            answer_fetch(
                state,
                tab,
                &ContentFrame::FetchPinnedReply {
                    request_id,
                    answer: WireFetch::Refused(err.to_string()),
                },
            );
            return;
        }
    };
    let mut arrived = Vec::new();
    for file_id in pinned {
        let local = match archive.resolve_local(worker, file_id).await {
            Ok(local) => local,
            Err(err) => {
                answer_fetch(
                    state,
                    tab,
                    &ContentFrame::FetchPinnedReply {
                        request_id,
                        answer: WireFetch::Refused(err.to_string()),
                    },
                );
                return;
            }
        };
        if local.is_some() {
            continue;
        }
        match archive.start_resolve_connection(worker, file_id).await {
            Ok(ResolveStart::Waiting(ticket)) => {
                state.pending_fetch.push(PendingHubFetch {
                    tab,
                    request_id,
                    file_id,
                    ticket,
                    deadline: SystemClock.monotonic() + RESOLVE_WAIT,
                });
            }
            Ok(ResolveStart::Answered(Resolved::Local { .. })) => arrived.push(file_id),
            // A remote grant cannot arrive here: the start answers `Local`
            // or `Unavailable` from the local check before it ever sends a
            // ticket, and a sent ticket leaves a `Waiting` handle instead.
            Ok(ResolveStart::Answered(Resolved::Unavailable | Resolved::Remote { .. })) => {}
            Err(err) => {
                tracing::warn!(
                    tab = %tab,
                    file_id = %file_id,
                    ?err,
                    "the pinned file's ticket request could not go out"
                );
            }
        }
    }
    if state
        .pending_fetch
        .iter()
        .any(|fetch| fetch.tab == tab && fetch.request_id == request_id)
    {
        if !arrived.is_empty() {
            state
                .fetch_arrived
                .entry((tab, request_id))
                .or_default()
                .extend(arrived);
        }
    } else {
        let arrived: Vec<[u8; 32]> = arrived.iter().map(|file_id| *file_id.as_bytes()).collect();
        answer_fetch(
            state,
            tab,
            &ContentFrame::FetchPinnedReply {
                request_id,
                answer: WireFetch::Arrived(arrived),
            },
        );
    }
}

/// Frees the local bytes no pin keeps: the record eviction first, then the
/// chunks the eviction left unreferenced.
async fn serve_tidy_frame<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    content: Option<&ContentArchive<BrowserStore>>,
    tab: TabId,
    request_id: u64,
) where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let Some(content) = content else {
        answer_fetch(
            state,
            tab,
            &ContentFrame::TidyReply {
                request_id,
                answer: WireFetch::Refused("content is not enabled on this worker".to_owned()),
            },
        );
        return;
    };
    let archive = content;
    let evicted = match archive.evict_uncovered(worker) {
        Ok(evicted) => evicted,
        Err(err) => {
            answer_fetch(
                state,
                tab,
                &ContentFrame::TidyReply {
                    request_id,
                    answer: WireFetch::Refused(err.to_string()),
                },
            );
            return;
        }
    };
    match archive.reclaim_orphans(worker).await {
        Ok(_) => answer_fetch(
            state,
            tab,
            &ContentFrame::TidyReply {
                request_id,
                answer: WireFetch::Tidied(evicted),
            },
        ),
        Err(err) => answer_fetch(
            state,
            tab,
            &ContentFrame::TidyReply {
                request_id,
                answer: WireFetch::Refused(err.to_string()),
            },
        ),
    }
}

/// Downloads one granted read, re-chunks it into the store and records its
/// manifest, the restore a fetch pass applies per file.
async fn fetch_settle_one<U>(
    worker: &mut ConnettoConnection<U>,
    content: &HubContent,
    state: &mut HubState,
    tab: TabId,
    request_id: u64,
    file_id: FileId,
    url: &str,
) -> bool
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let bytes = match content.http.get(url, None).await {
        Ok(reply) if reply.status == 200 => reply.body,
        Ok(reply) => {
            tracing::warn!(
                tab = %tab,
                file_id = %file_id,
                status = reply.status,
                "the pinned file's read did not serve its bytes"
            );
            return false;
        }
        Err(err) => {
            tracing::warn!(tab = %tab, file_id = %file_id, ?err, "the pinned file's download failed");
            return false;
        }
    };
    let manifest = match content
        .archive()
        .chunk_file(std::io::Cursor::new(&bytes), MimeClass::Generic)
        .await
    {
        Ok(manifest) => manifest,
        Err(err) => {
            tracing::warn!(
                tab = %tab,
                file_id = %file_id,
                ?err,
                "the fetched bytes could not be re-chunked"
            );
            return false;
        }
    };
    if manifest.file_id() != file_id {
        tracing::warn!(
            tab = %tab,
            expected = %file_id,
            actual = %manifest.file_id(),
            "the fetched bytes are not the pinned file"
        );
        return false;
    }
    if let Err(err) = content.archive().record_fetched(worker, &manifest) {
        tracing::warn!(
            tab = %tab,
            file_id = %file_id,
            ?err,
            "the fetched manifest could not be recorded"
        );
        return false;
    }
    state
        .fetch_arrived
        .entry((tab, request_id))
        .or_default()
        .push(file_id);
    true
}

/// Answers a tab's fetch or tidy frame on its content lane.
fn answer_fetch(state: &HubState, tab: TabId, reply: &ContentFrame) {
    if let Some(entry) = state.tabs.get(&tab) {
        let _ = entry.out.send(TabOut::Internal(reply.to_json(), None));
    }
}

/// Runs one upstream event past the resolves waiting on tickets, answering
/// every tab whose wait it settles. The event goes on to the ordinary
/// handling: a grant is news the rest of the hub ignores, a refusal detail
/// names a request no tab write knows, and a closed link is news every
/// handler needs.
fn route_resolves(state: &mut HubState, event: &ClientEvent) {
    if state.pending_resolve.is_empty() {
        return;
    }
    let mut settled = Vec::new();
    let mut waiting = Vec::new();
    for resolve in std::mem::take(&mut state.pending_resolve) {
        match resolve.ticket.route(event) {
            ResolveRoute::Settled(result) => {
                settled.push((resolve.tab, resolve.request_id, result));
            }
            ResolveRoute::Other => waiting.push(resolve),
        }
    }
    state.pending_resolve = waiting;
    for (tab, request_id, result) in settled {
        let answer = match result {
            Ok(url) => WireResolve::Remote { url },
            Err(err) => {
                tracing::warn!(tab = %tab, ?err, "the content ticket request did not reach a grant");
                WireResolve::Unavailable
            }
        };
        answer_resolve(state, tab, request_id, answer, None);
    }
}

/// Runs one upstream event past the fetches waiting on tickets, settling
/// each wait the grant answers for the caller to download.
fn route_fetch_tickets(
    state: &mut HubState,
    event: &ClientEvent,
) -> Vec<(TabId, u64, FileId, Result<String, ContentError>)> {
    let mut settled = Vec::new();
    if state.pending_fetch.is_empty() {
        return settled;
    }
    let mut waiting = Vec::new();
    for fetch in std::mem::take(&mut state.pending_fetch) {
        match fetch.ticket.route(event) {
            ResolveRoute::Settled(result) => {
                settled.push((fetch.tab, fetch.request_id, fetch.file_id, result));
            }
            ResolveRoute::Other => waiting.push(fetch),
        }
    }
    state.pending_fetch = waiting;
    settled
}

/// Milliseconds until the earliest of the monotonic `deadlines` falls due,
/// `None` when there are none. Never zero, so a cycle never busy-spins on an
/// elapsed deadline the sweep has not yet collected.
fn earliest_wait_ms(deadlines: impl Iterator<Item = Duration>) -> Option<i32> {
    let now = SystemClock.monotonic();
    deadlines.map(|deadline| wait_ms(deadline, now)).min()
}

/// Resolve with the worker's keepalive deadline once it falls due, never when
/// no socket stands. The wait is at least one millisecond, so a due deadline
/// still yields to the other wakes.
async fn keepalive_wake(timer: Option<KeepaliveTimer>) -> KeepaliveTimer {
    let Some(timer) = timer else {
        return core::future::pending().await;
    };
    sleep_ms(i32::try_from(timer.wait().as_millis().max(1)).unwrap_or(i32::MAX)).await;
    timer
}

/// Milliseconds until the worker's armed resend falls due, `None` when none is
/// armed. A newly armed resend takes its deadline from now, and one already
/// armed keeps the deadline it had.
fn resend_deadline_ms<U>(state: &mut HubState, worker: &ConnettoConnection<U>) -> Option<i32>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let armed = worker.resend_timer();
    if armed != state.resend.map(|(timer, _)| timer) {
        state.resend = armed.map(|timer| (timer, SystemClock.monotonic() + timer.wait()));
    }
    let (_, deadline) = state.resend?;
    Some(wait_ms(deadline, SystemClock.monotonic()))
}

/// The whole milliseconds from `now` to `deadline`, rounded up and at least 1,
/// so a timer armed on it never fires before the deadline and never spins on
/// one already past. A wait beyond `i32::MAX` milliseconds is capped there.
fn wait_ms(deadline: Duration, now: Duration) -> i32 {
    let millis = deadline
        .saturating_sub(now)
        .as_micros()
        .div_ceil(1_000)
        .max(1);
    i32::try_from(millis).unwrap_or(i32::MAX)
}

/// Milliseconds until the worker's drain owes its dial, `None` when none is
/// owed, with a deadline kept the same way as the resend's (R31).
fn drain_deadline_ms<U>(state: &mut HubState, worker: &ConnettoConnection<U>) -> Option<i32>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let armed = worker.drain_timer();
    if armed != state.drain.map(|(timer, _)| timer) {
        state.drain = armed.map(|timer| (timer, SystemClock.monotonic() + timer.wait()));
    }
    let (_, deadline) = state.drain?;
    Some(wait_ms(deadline, SystemClock.monotonic()))
}

/// Milliseconds until the worker's share-key work falls due, rounded up, or
/// `None` when nothing is armed or the armed deadline passed and already woke
/// the hub without moving. A wake before the deadline keeps waiting on it.
fn fresh_key_wait_ms(armed: Option<ShareKeyTimer>, fired: Option<ShareKeyTimer>) -> Option<i32> {
    let timer = armed?;
    let wait = timer.wait();
    if Some(timer) == fired && wait.is_zero() {
        return None;
    }
    let millis = wait.as_micros().div_ceil(1_000).max(1);
    Some(i32::try_from(millis).unwrap_or(i32::MAX))
}

/// Sleep `ms` milliseconds, or park forever when there is nothing to wait for.
async fn sleep_or_park(ms: Option<i32>) {
    match ms {
        Some(ms) => sleep_ms(ms).await,
        None => core::future::pending().await,
    }
}
async fn wait_share_keys(timer: Option<connetto_client::ShareKeyTimer>) {
    let Some(timer) = timer else {
        return core::future::pending().await;
    };
    let ms = timer
        .wait()
        .as_nanos()
        .div_ceil(1_000_000)
        .clamp(1, u128::from(i32::MAX.unsigned_abs()));
    sleep_ms(i32::try_from(ms).expect("the key wait is clamped to signed milliseconds")).await;
}

/// Whether the gate refuses application changes, as the tabs were told.
fn hub_locked(state: &HubState) -> bool {
    matches!(
        state.gate,
        Some(GateState::Locked | GateState::UnlockDismissed)
    )
}

/// State the worker's identity to every handshaken tab once its share keys
/// moved, so each mirror answers its views as the worker's replica does.
fn restate_identity<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let generation = worker.share_key_generation();
    if generation == state.stated_generation {
        return Ok(());
    }
    let identity = worker.relay_identity()?;
    for tab in state.tabs.values().filter(|tab| tab.handshaken) {
        let _ = tab.out.send(TabOut::Control(ControlMessage::TabIdentity(
            identity.clone(),
        )));
    }
    state.stated_generation = generation;
    Ok(())
}

/// Commit a tab's share-key change on the worker, state the moved identity to
/// every tab, then answer the asking tab (R95 decision 17).
async fn serve_tab_share_key_change<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    id: TabId,
    request: TabShareKeyChange,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let outcome = if hub_locked(state) {
        TabShareKeyOutcome::Locked
    } else {
        match worker.apply_relay_share_key_change(&request.change).await {
            Ok(_) => {
                restate_identity(worker, state)?;
                TabShareKeyOutcome::Changed
            }
            Err(ClientError::Locked) => TabShareKeyOutcome::Locked,
            Err(ClientError::Auth(detail)) => TabShareKeyOutcome::StoreRefused(detail),
            Err(other) => TabShareKeyOutcome::ReplicaRefused(other.to_string()),
        }
    };
    if let Some(tab) = state.tabs.get(&id) {
        let _ = tab
            .out
            .send(TabOut::Control(ControlMessage::TabShareKeyAnswer(
                TabShareKeyAnswer {
                    request_id: request.request_id,
                    outcome,
                },
            )));
    }
    Ok(())
}

/// A tab's change to a stored declaration.
enum TabDeclaring {
    Declare(TabDeclare),
    Release(TabRelease),
}

/// Store or release a tab's declaration in the worker's replica, which
/// holds its subscriptions after the tab closes, and answer the tab. The
/// worker's next event states the cause to every tab.
async fn serve_tab_declaration<U>(
    worker: &mut ConnettoConnection<U>,
    state: &HubState,
    id: TabId,
    request: TabDeclaring,
) where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let answer = match request {
        TabDeclaring::Declare(request) if hub_locked(state) => TabDeclareAnswer {
            request_id: request.request_id,
            outcome: TabDeclareOutcome::Locked,
        },
        TabDeclaring::Release(request) if hub_locked(state) => TabDeclareAnswer {
            request_id: request.request_id,
            outcome: TabDeclareOutcome::Locked,
        },
        TabDeclaring::Declare(request) => worker.declare_for_tab(request).await,
        TabDeclaring::Release(request) => worker.release_for_tab(request).await,
    };
    if let Some(tab) = state.tabs.get(&id) {
        let _ = tab
            .out
            .send(TabOut::Control(ControlMessage::TabDeclareAnswer(answer)));
    }
}

/// Answer a tab's storage read from the worker's connection, which holds the
/// replica and the shared store the tab's mirror does not.
fn serve_tab_storage_use<U>(
    worker: &mut ConnettoConnection<U>,
    state: &HubState,
    id: TabId,
    request: TabStorageUse,
) where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let outcome = if hub_locked(state) {
        TabStorageOutcome::Locked
    } else {
        match worker.storage_use() {
            Ok(used) => TabStorageOutcome::Use(used),
            Err(ClientError::Locked) => TabStorageOutcome::Locked,
            Err(other) => TabStorageOutcome::Refused(other.to_string()),
        }
    };
    if let Some(tab) = state.tabs.get(&id) {
        let _ = tab
            .out
            .send(TabOut::Control(ControlMessage::TabStorageAnswer(
                TabStorageAnswer {
                    request_id: request.request_id,
                    outcome,
                },
            )));
    }
}

/// Dismiss a tab's refused write on the worker, which holds the refusals,
/// and answer the tab. The next restate tells every tab the snapshot moved.
fn serve_tab_dismiss_refusal<U>(
    worker: &mut ConnettoConnection<U>,
    state: &HubState,
    id: TabId,
    request: TabDismissRefusal,
) where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let outcome = if hub_locked(state) {
        TabDismissOutcome::Locked
    } else {
        match worker.dismiss_refusal(&request.writer, request.seq) {
            Ok(()) => TabDismissOutcome::Dismissed,
            Err(ClientError::Locked) => TabDismissOutcome::Locked,
            Err(other) => TabDismissOutcome::Refused(other.to_string()),
        }
    };
    if let Some(tab) = state.tabs.get(&id) {
        let _ = tab
            .out
            .send(TabOut::Control(ControlMessage::TabDismissAnswer(
                TabDismissAnswer {
                    request_id: request.request_id,
                    outcome,
                },
            )));
    }
}

/// Tell every handshaken tab the worker's unsynced work when it moved, while
/// the gate lets the application's data show. A locked gate keeps the mark,
/// so the cycle that unlocks states it.
fn restate_unsynced<U>(worker: &mut ConnettoConnection<U>, state: &mut HubState)
where
    U: Transport,
{
    if hub_locked(state) || !worker.take_unsynced_moved() {
        return;
    }
    let work = match worker.unsynced_work() {
        Ok(work) => work,
        Err(err) => {
            tracing::warn!(error = %err, "reading the worker's unsynced work failed");
            return;
        }
    };
    if work == state.stated_unsynced {
        return;
    }
    for tab in state.tabs.values().filter(|tab| tab.handshaken) {
        let _ = tab
            .out
            .send(TabOut::Control(ControlMessage::TabUnsynced(work.clone())));
    }
    state.stated_unsynced = work;
}

/// Answers `Unavailable` to every resolve whose wait ran out.
fn expire_resolves(state: &mut HubState) {
    if state.pending_resolve.is_empty() {
        return;
    }
    let now = SystemClock.monotonic();
    let mut settled = Vec::new();
    let mut waiting = Vec::new();
    for resolve in std::mem::take(&mut state.pending_resolve) {
        if now >= resolve.deadline {
            settled.push((resolve.tab, resolve.request_id));
        } else {
            waiting.push(resolve);
        }
    }
    state.pending_resolve = waiting;
    for (tab, request_id) in settled {
        tracing::warn!(tab = %tab, request_id, "the content ticket did not answer in time");
        answer_resolve(state, tab, request_id, WireResolve::Unavailable, None);
    }
}

/// Answers the arrivals to every fetch request whose wait ran out.
fn expire_fetches(state: &mut HubState) {
    if state.pending_fetch.is_empty() {
        return;
    }
    let now = SystemClock.monotonic();
    let mut settled = Vec::new();
    let mut waiting = Vec::new();
    for fetch in std::mem::take(&mut state.pending_fetch) {
        if now >= fetch.deadline {
            settled.push((fetch.tab, fetch.request_id));
        } else {
            waiting.push(fetch);
        }
    }
    state.pending_fetch = waiting;
    for (tab, request_id) in settled {
        tracing::warn!(tab = %tab, request_id, "the pinned file's ticket did not answer in time");
        finish_fetch_if_last(state, tab, request_id);
    }
}

/// Answers a fetch request once no ticket the hub holds for it is left.
fn finish_fetch_if_last(state: &mut HubState, tab: TabId, request_id: u64) {
    if state
        .pending_fetch
        .iter()
        .any(|fetch| fetch.tab == tab && fetch.request_id == request_id)
    {
        return;
    }
    let arrived = state
        .fetch_arrived
        .remove(&(tab, request_id))
        .unwrap_or_default()
        .into_iter()
        .map(|file_id| *file_id.as_bytes())
        .collect();
    answer_fetch(
        state,
        tab,
        &ContentFrame::FetchPinnedReply {
            request_id,
            answer: WireFetch::Arrived(arrived),
        },
    );
}

/// Rewrite a tab's logical-named changeset onto the physical backing tables,
/// returning the bytes unchanged when no table was split.
fn rename_to_physical(changeset: &[u8], map: &PolicyTables) -> Result<Vec<u8>, RelayError> {
    if map.is_empty() {
        return Ok(changeset.to_vec());
    }
    let mut parsed = ParsedDiffSet::parse(changeset)
        .map_err(|err| RelayError::Patch(format!("renaming a tab mutation: {err:?}")))?;
    if parsed.rename_tables(&mut |table: &str| map.physical(table).map(str::to_owned)) == 0 {
        return Ok(changeset.to_vec());
    }
    Ok(parsed.into())
}

/// Rewrite a changeset of the physical backing tables onto the logical names
/// a tab's mirror reads, returning the bytes unchanged when no table was
/// split.
fn rename_to_logical(changeset: &[u8], map: &PolicyTables) -> Result<Vec<u8>, RelayError> {
    if map.is_empty() {
        return Ok(changeset.to_vec());
    }
    let mut parsed = ParsedDiffSet::parse(changeset)
        .map_err(|err| RelayError::Patch(format!("renaming a standalone write: {err:?}")))?;
    if parsed.rename_tables(&mut |table: &str| map.logical(table).map(str::to_owned)) == 0 {
        return Ok(changeset.to_vec());
    }
    Ok(parsed.into())
}

/// The worker's next step, a standalone replica parking once its notices
/// are drained.
async fn upstream_step<U>(
    worker: &mut ConnettoConnection<U>,
) -> Result<Option<ClientEvent>, ClientError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    if worker.is_standalone() {
        return worker.pump_one_or(core::future::pending()).await;
    }
    worker.pump_relay_step().await
}

/// Demux one worker aggregate frame to the tab that owns its multiplexed
/// subscription, rebuilding it under the tab's own id with `frame`.
fn forward_aggregate(state: &HubState, sub_id: &str, frame: impl FnOnce(String) -> ControlMessage) {
    let Some(route) = state.agg_routes.get(sub_id) else {
        return;
    };
    if let Some(tab) = state.tabs.get(&route.tab) {
        let _ = tab.out.send(TabOut::Control(frame(route.tab_sub.clone())));
    }
}

/// Route worker progress and report whether the content outbox needs a turn.
fn serve_worker_event<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    content: Option<&HubContent>,
    event: ClientEvent,
) -> Result<bool, RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let mut wake = matches!(
        &event,
        ClientEvent::Reconnected
            | ClientEvent::SyncStatus(SyncStatus::Connected)
            | ClientEvent::MutationApplied { .. }
    );
    let rows_changed = matches!(
        &event,
        ClientEvent::LivePatch { .. }
            | ClientEvent::SnapshotEnd { .. }
            | ClientEvent::FullResync { .. }
    );
    handle_worker_event(worker, state, event)?;
    if rows_changed
        && let Some(content) = content
        && content.archive().heals_lost()
    {
        match content.archive().queue_lost(worker) {
            Ok(queued) => wake |= !queued.is_empty(),
            Err(error) => tracing::warn!(error = %error, "queueing lost content failed"),
        }
    }
    Ok(wake)
}

/// Route the worker's bookkeeping to the tabs, resyncing those whose snapshot
/// may hold provisional rows the worker has dropped.
fn drain_relay_notices<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    for notice in worker.take_relay_notices() {
        handle_relay_notice(state, notice);
    }
    let dropped = core::mem::take(&mut state.dropped_tables);
    if dropped.is_empty() {
        return Ok(());
    }
    resnapshot_tabs(
        worker,
        state,
        |sub| sub.unsettled && !sub.tables.is_disjoint(&dropped),
        &FullResyncReason::SnapshotReset,
    )
}

fn handle_relay_notice(state: &mut HubState, notice: RelayNotice) {
    match notice {
        RelayNotice::MutationRekey(rekey) => rekey_tab_mutation(state, rekey),
        RelayNotice::WritesSettled {
            writer,
            through_seq,
            kind,
        } => forward_writes_settled(state, writer, through_seq, kind),
        RelayNotice::ProvisionalDropped { tables } => state.dropped_tables.extend(tables),
    }
}

/// Handle one upstream event from the worker connection.
#[expect(
    clippy::too_many_lines,
    reason = "each upstream event has one explicit relay arm."
)]
fn handle_worker_event<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    event: ClientEvent,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    drain_relay_notices(worker, state)?;
    route_resolves(state, &event);
    match event {
        ClientEvent::LivePatch {
            cursor,
            patchset_zstd,
            ..
        } => forward_live_patch(state, &cursor, &patchset_zstd),
        ClientEvent::MutationApplied { writer, client_seq } => {
            let Some(route) = state.seq_map.get_mut(&(writer, client_seq)) else {
                return Ok(());
            };
            route.acknowledged = true;
            if let Some(tab) = state.tabs.get(&route.tab) {
                let _ = tab
                    .out
                    .send(TabOut::Control(ControlMessage::MutationApplied(
                        MutationApplied {
                            client_seq: route.tab_sequence,
                        },
                    )));
            }
            if route.settled {
                state.seq_map.remove(&(writer, client_seq));
            }
            Ok(())
        }
        ClientEvent::MutationRejected {
            writer,
            client_seq,
            reason,
            ..
        } => reject_tab_mutation(state, writer, client_seq, reason),
        ClientEvent::MutationConflict {
            writer,
            client_seq,
            rows,
            server_row,
        } => conflict_tab_mutation(state, writer, client_seq, &rows, server_row),
        ClientEvent::AggregateColumns { sub_id, columns } => {
            forward_aggregate(state, &sub_id, |tab_sub| {
                ControlMessage::AggregateColumns(AggregateColumns {
                    sub_id: tab_sub,
                    columns,
                })
            });
            Ok(())
        }
        ClientEvent::Aggregate { sub_id, change } => {
            forward_aggregate(state, &sub_id, |tab_sub| {
                ControlMessage::AggregateUpdate(AggregateUpdate {
                    sub_id: tab_sub,
                    change,
                })
            });
            Ok(())
        }
        ClientEvent::FullResync { sub_id, reason } => {
            // The worker's own client clears its replica on this frame and
            // repopulates from the fresh snapshot that follows. Defer the tab
            // fan-out to the matching SnapshotEnd, when that replica is whole.
            state.resyncing.insert(sub_id, reason);
            Ok(())
        }
        ClientEvent::SnapshotEnd { sub_id } => {
            state.refused_upstreams.remove(&sub_id);
            if let Some(reason) = state.resyncing.remove(&sub_id) {
                resnapshot_after_resync(worker, state, &sub_id, &reason)?;
            }
            Ok(())
        }
        ClientEvent::NonFatal { related_to, detail } => {
            forward_worker_nonfatal(state, related_to.as_deref(), &detail);
            Ok(())
        }
        ClientEvent::SubscriptionNotGranted {
            sub_id,
            table,
            kind,
        } => {
            forward_worker_refusal(state, &sub_id, &Refused::NotGranted { table, kind });
            Ok(())
        }
        ClientEvent::RateLimited {
            related_to,
            retry_after_ms,
        } => {
            forward_worker_rate_limited(state, related_to.as_deref(), retry_after_ms);
            Ok(())
        }
        // Whether the hub can reach the server is the answer every tab needs,
        // because a tab whose own link to the hub is perfect still cannot sync
        // while the hub cannot. It goes to every tab rather than to the readers
        // of some subscription, since it is about the connection and not about
        // any one query.
        ClientEvent::SyncStatus(status) => {
            state.sync_status = status;
            // Only tabs that have finished their own handshake: a control frame
            // ahead of a tab's ack is a protocol violation to that tab, and it
            // learns the current state as part of handshaking anyway.
            for tab in state.tabs.values().filter(|tab| tab.handshaken) {
                let _ = tab
                    .out
                    .send(TabOut::Control(ControlMessage::SyncStatus(status)));
            }
            Ok(())
        }
        ClientEvent::ShareKeysDropped { links } => {
            restate_identity(worker, state)?;
            for tab in state.tabs.values().filter(|tab| tab.handshaken) {
                let _ = tab
                    .out
                    .send(TabOut::Control(ControlMessage::ShareKeysDropped {
                        links: links.clone(),
                    }));
            }
            Ok(())
        }
        ClientEvent::Held(held) => {
            // The worker owns the drain of an older major's held work, so
            // every handshaken tab hears how it settled (R31).
            for tab in state.tabs.values().filter(|tab| tab.handshaken) {
                let _ = tab
                    .out
                    .send(TabOut::Control(ControlMessage::HeldWork(held.clone())));
            }
            Ok(())
        }
        // The worker owns the announcement of its major's sunset (R107).
        // It re-asserts the same instant on every attach, so the replace
        // guard pushes the frame once per hub lifetime.
        ClientEvent::Sunset { at_secs } => {
            if state.sunset.replace(at_secs) != Some(at_secs) {
                for tab in state.tabs.values().filter(|tab| tab.handshaken) {
                    let _ = tab
                        .out
                        .send(TabOut::Control(ControlMessage::TabSunset(at_secs)));
                }
            }
            Ok(())
        }
        ClientEvent::WritesCouriered { notice_id, notices } => {
            forward_courier_notice(state, &CourierNotice { notice_id, notices });
            Ok(())
        }
        // The worker keeps every tab's stored declarations, so each tab
        // hears every cause, the unlock stating what the gate hid.
        ClientEvent::Declaration {
            name,
            key,
            retirement,
        } => {
            if hub_locked(state) {
                return Ok(());
            }
            for tab in state.tabs.values().filter(|tab| tab.handshaken) {
                let _ = tab.out.send(TabOut::Control(ControlMessage::TabDeclaration(
                    TabDeclaration {
                        name: name.clone(),
                        key: key.clone(),
                        retirement,
                    },
                )));
            }
            Ok(())
        }
        ClientEvent::DeclarationConflict { name, key, current } => {
            let conflict = TabDeclarationConflict { name, key, current };
            if hub_locked(state) {
                state.held_conflicts.push(conflict);
            } else {
                forward_declaration_conflict(state, &conflict);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Tell every handshaken tab a declaration conflict the worker raised.
fn forward_declaration_conflict(state: &HubState, conflict: &TabDeclarationConflict) {
    for tab in state.tabs.values().filter(|tab| tab.handshaken) {
        let _ = tab
            .out
            .send(TabOut::Control(ControlMessage::TabDeclarationConflict(
                conflict.clone(),
            )));
    }
}

/// State every stored declaration's cause to every handshaken tab, then each
/// conflict the locked gate held, once the gate opens.
fn restate_declarations<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let causes = worker.declaration_causes().map_err(RelayError::from)?;
    for tab in state.tabs.values().filter(|tab| tab.handshaken) {
        for declaration in &causes {
            let _ = tab.out.send(TabOut::Control(ControlMessage::TabDeclaration(
                declaration.clone(),
            )));
        }
    }
    for conflict in core::mem::take(&mut state.held_conflicts) {
        forward_declaration_conflict(state, &conflict);
    }
    Ok(())
}

/// Relay one courier notice frame the worker holds to every handshaken tab
/// under the server's id, so the first tab's receipt is the one the worker
/// acks upstream (R78 decision 41 as amended).
fn forward_courier_notice(state: &HubState, notice: &CourierNotice) {
    for tab in state.tabs.values().filter(|tab| tab.handshaken) {
        let _ = tab.out.send(TabOut::Control(ControlMessage::CourierNotice(
            notice.clone(),
        )));
    }
}

/// Queue the worker's settlement mark to each tab whose writes it covers, in
/// the order of the worker's frames, without acknowledging their uploads.
fn forward_writes_settled(
    state: &mut HubState,
    writer: WriterRef,
    through_seq: u64,
    kind: SettlementKind,
) {
    let mut frontiers: HashMap<TabId, u64> = HashMap::new();
    state.seq_map.retain(|(route_writer, sequence), route| {
        if *route_writer != writer || *sequence > through_seq || route.settled {
            return true;
        }
        let frontier = frontiers.entry(route.tab).or_default();
        *frontier = (*frontier).max(route.tab_sequence);
        if kind == SettlementKind::Ahead {
            return true;
        }
        route.settled = true;
        !route.acknowledged
    });
    for (identifier, through_seq) in frontiers {
        if let Some(tab) = state.tabs.get_mut(&identifier) {
            enqueue_tab_settlement(tab, through_seq, kind);
        }
    }
}

fn rekey_tab_mutation(state: &mut HubState, rekey: connetto_client::MutationRekey) {
    if let Some(route) = state
        .seq_map
        .remove(&(rekey.previous_writer, rekey.previous_seq))
    {
        state
            .seq_map
            .insert((rekey.writer, rekey.client_seq), route);
    }
}

/// Queue a frontier under the writer granted to this tab.
fn enqueue_tab_settlement(tab: &mut TabState, through_seq: u64, kind: SettlementKind) {
    let Some(client_id) = tab.client_id else {
        return;
    };
    enqueue_tab_frame(
        tab,
        TabDeliverable::WritesSettled(WritesSettled {
            writer: WriterRef::Number(tab_writer_number(client_id)),
            through_seq,
            kind,
        }),
    );
}

/// Forward one patch to every tab that subscribes to a touched table.
fn forward_live_patch(
    state: &mut HubState,
    cursor: &Cursor,
    patchset_zstd: &Arc<[u8]>,
) -> Result<(), RelayError> {
    let tables = patch_tables(patchset_zstd)?;
    // Each tab holds ONE replica, so a patch is forwarded at most
    // once per tab, under the first subscription reading a touched
    // table. The tab's own update hook refreshes every affected handle.
    for tab in state.tabs.values_mut() {
        let subscription = tab.subs.iter().find(|sub| !sub.tables.is_disjoint(&tables));
        let message = subscription.map(|subscription| {
            BulkMessage::LivePatch(LivePatch::new(
                subscription.sub_id.clone(),
                cursor.clone(),
                patchset_zstd.to_vec(),
            ))
        });
        if let Some(message) = message {
            enqueue_tab_frame(tab, TabDeliverable::Rows(message));
        }
    }
    Ok(())
}

/// Record the worker's gate state and push it to the tabs that have finished
/// their own handshake, because a control frame ahead of a tab's ack is a protocol
/// violation to that tab, and it learns the current state as part of
/// handshaking anyway.
fn forward_gate_state(state: &mut HubState, gate: GateState) {
    state.gate = Some(gate);
    for tab in state.tabs.values().filter(|tab| tab.handshaken) {
        let _ = tab
            .out
            .send(TabOut::Control(ControlMessage::GateState(gate)));
    }
}

/// The gate's sink into the hub's event intake, which states each transition
/// to the tabs the way the hub's own sync status is stated.
///
/// The pump owns the gate, so the sink holds the intake weakly and the intake
/// closes once every handle and shovel is gone.
struct HubGateSink {
    events: WeakUnboundedSender<HubEvent>,
}

impl HubGateSink {
    fn state(&self, gate: GateState) {
        if let Some(events) = self.events.upgrade() {
            let _ = events.send(HubEvent::Gate(gate));
        }
    }
}

impl GateSink for HubGateSink {
    fn locked(&self) {
        self.state(GateState::Locked);
    }

    fn unlocked(&self) {
        self.state(GateState::Unlocked);
    }

    fn unlock_dismissed(&self) {
        self.state(GateState::UnlockDismissed);
    }
}

/// Re-snapshot every tab subscription reading a table of a just-resynced
/// upstream sub. The worker replica has already applied the fresh snapshot
/// (its own client cleared the stale rows on `FullResyncRequired`), so each
/// tab receives its own `FullResyncRequired` followed by a fresh snapshot: it
/// clears its mirror and repopulates it exactly as a direct client would,
/// dropping rows deleted during the outage.
fn resnapshot_after_resync<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    worker_sub: &str,
    reason: &FullResyncReason,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let Some(worker_tables) = state.resync_tables.get(worker_sub).cloned() else {
        return Ok(());
    };
    resnapshot_tabs(
        worker,
        state,
        |sub| !sub.tables.is_disjoint(&worker_tables),
        reason,
    )
}

/// Send every tab subscription `resyncs` accepts its own `FullResyncRequired`
/// under `reason`, followed by a fresh snapshot.
fn resnapshot_tabs<U>(
    worker: &mut ConnettoConnection<U>,
    state: &mut HubState,
    resyncs: impl Fn(&TabSub) -> bool,
    reason: &FullResyncReason,
) -> Result<(), RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let targets: Vec<(TabId, String, HashSet<String>)> = state
        .tabs
        .iter()
        .flat_map(|(id, tab)| {
            tab.subs
                .iter()
                .filter(|sub| resyncs(sub))
                .map(move |sub| (*id, sub.sub_id.clone(), sub.tables.clone()))
        })
        .collect();
    for (tab_id, tab_sub, tab_tables) in targets {
        let Some(tab) = state.tabs.get_mut(&tab_id) else {
            continue;
        };
        let _ = tab
            .out
            .send(TabOut::Control(ControlMessage::FullResyncRequired(
                FullResyncRequired {
                    sub_id: tab_sub.clone(),
                    reason: reason.clone(),
                },
            )));
        let unsettled = serve_snapshot(
            worker,
            &mut state.blank,
            &state.local_tables,
            tab,
            &tab_sub,
            &tab_tables,
        )?;
        if let Some(sub) = tab.subs.iter_mut().find(|sub| sub.sub_id == tab_sub) {
            sub.unsettled = unsettled;
        }
    }
    Ok(())
}

/// Returns the server's refusal under the owning tab's sequence number.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the event dispatch calls every handler through the same fallible signature"
)]
fn reject_tab_mutation(
    state: &mut HubState,
    writer: WriterRef,
    worker_seq: u64,
    reason: MutationRejectReason,
) -> Result<(), RelayError> {
    let Some(WriteRoute {
        tab: tab_id,
        tab_sequence: tab_seq,
        ..
    }) = state.seq_map.remove(&(writer, worker_seq))
    else {
        return Ok(());
    };
    if let Some(tab) = state.tabs.get(&tab_id) {
        let _ = tab.out.send(TabOut::Control(ControlMessage::MutationReject(
            MutationReject {
                client_seq: tab_seq,
                reason,
            },
        )));
    }
    Ok(())
}

/// Map an upstream conflict back to the owning tab's sequence number, as a
/// `MutationConflict` rather than a plain reject, so a relay tab draws the
/// same distinction a direct client does.
///
/// The server's copy of the conflicting row travels through the worker client
/// untouched, so the tab sees exactly what a direct client would. The table
/// name comes from the locally rolled-back rows, which the worker client
/// carries alongside it.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the event dispatch calls every handler through the same fallible signature"
)]
fn conflict_tab_mutation(
    state: &mut HubState,
    writer: WriterRef,
    worker_seq: u64,
    rows: &[AffectedRow],
    server_row: Option<ConflictRow>,
) -> Result<(), RelayError> {
    let Some(WriteRoute {
        tab: tab_id,
        tab_sequence: tab_seq,
        ..
    }) = state.seq_map.remove(&(writer, worker_seq))
    else {
        return Ok(());
    };
    if let Some(tab) = state.tabs.get(&tab_id) {
        let table = rows
            .first()
            .map(|row| row.table.clone())
            .unwrap_or_default();
        let _ = tab
            .out
            .send(TabOut::Control(ControlMessage::MutationConflict(
                MutationConflict {
                    client_seq: tab_seq,
                    table,
                    server_row,
                },
            )));
    }
    Ok(())
}

/// Send a scoped non-fatal error to one tab, leaving its session and every
/// sibling subscription intact, exactly as the direct server does for a
/// rejected or unservable request.
fn send_tab_nonfatal(tab: &TabState, related_to: &str, detail: &str) {
    let _ = tab.out.send(TabOut::Control(ControlMessage::NonFatalError(
        NonFatalError {
            related_to: Some(related_to.to_owned()),
            detail: detail.to_owned(),
        },
    )));
}

/// Tell one tab its subscription reads a table or a column the worker's kind
/// holds no grant for.
fn refuse_ungranted(tab: &TabState, id: TabId, sub_id: &str, table: String, kind: CallerKind) {
    tracing::warn!(tab = %id, %sub_id, %table, %kind, "tab subscription reads what the worker's kind may not");
    send_tab_refusal(tab, sub_id, &Refused::NotGranted { table, kind });
}

/// Send one tab the refusal of its subscription `related_to`, the fixed phrase
/// or the typed frame naming the table and the kind, as the server sent it.
fn send_tab_refusal(tab: &TabState, related_to: &str, refused: &Refused) {
    match refused {
        Refused::Fixed => send_tab_nonfatal(tab, related_to, SUBSCRIPTION_REFUSED),
        Refused::NotGranted { table, kind } => {
            let _ = tab
                .out
                .send(TabOut::Control(ControlMessage::SubscriptionNotGranted(
                    SubscriptionNotGranted {
                        sub_id: related_to.to_owned(),
                        table: table.clone(),
                        kind: *kind,
                    },
                )));
        }
    }
}

/// Send a rate-limit refusal to one tab, correlated to the tab's own sub id.
///
/// The session stays alive. The tab may retry after `retry_after_ms`.
fn send_tab_rate_limited(tab: &TabState, related_to: &str, retry_after_ms: u64) {
    let _ = tab
        .out
        .send(TabOut::Control(ControlMessage::RateLimited(RateLimited {
            related_to: Some(related_to.to_owned()),
            retry_after_ms,
        })));
}

/// Forward the worker's own non-fatal error to the tab subscriptions it
/// concerns. An aggregate upstream (`agg-{tab}-{sub}`) maps to its one owning
/// tab subscription. A row upstream maps to every tab subscription reading one
/// of its tables, mirroring the resync fan-out, so a rejected replica feed
/// surfaces on each affected tab rather than vanishing. An error the hub cannot
/// correlate to a tab is dropped. A refusal of one of its own upstream
/// subscriptions is also recorded, so a tab arriving later learns of it.
fn forward_worker_nonfatal(state: &mut HubState, related_to: Option<&str>, detail: &str) {
    let Some(upstream) = related_to else {
        return;
    };
    if let Some(route) = state.agg_routes.get(upstream) {
        if let Some(tab) = state.tabs.get(&route.tab) {
            send_tab_nonfatal(tab, &route.tab_sub, detail);
        }
        return;
    }
    let Some(tables) = state.resync_tables.get(upstream).cloned() else {
        return;
    };
    if detail == SUBSCRIPTION_REFUSED {
        state
            .refused_upstreams
            .insert(upstream.to_owned(), Refused::Fixed);
    }
    for tab in state.tabs.values() {
        for sub in &tab.subs {
            if !sub.tables.is_disjoint(&tables) {
                send_tab_nonfatal(tab, &sub.sub_id, detail);
            }
        }
    }
}

/// Forward the server's refusal of one worker upstream subscription to the tab
/// subscriptions it concerns, as [`forward_worker_nonfatal`] does, and record
/// it so a tab arriving later is answered the same.
fn forward_worker_refusal(state: &mut HubState, upstream: &str, refused: &Refused) {
    if let Some(route) = state.agg_routes.get(upstream) {
        if let Some(tab) = state.tabs.get(&route.tab) {
            send_tab_refusal(tab, &route.tab_sub, refused);
        }
        return;
    }
    let Some(tables) = state.resync_tables.get(upstream) else {
        return;
    };
    for tab in state.tabs.values() {
        for sub in &tab.subs {
            if !sub.tables.is_disjoint(tables) {
                send_tab_refusal(tab, &sub.sub_id, refused);
            }
        }
    }
    state
        .refused_upstreams
        .insert(upstream.to_owned(), refused.clone());
}

/// Forward the worker's own rate-limit refusal to the tab subscriptions it
/// concerns, mirroring the logic of [`forward_worker_nonfatal`]. An aggregate
/// upstream maps to its one owning tab subscription. A row upstream maps to
/// every tab subscription reading one of its tables. An uncorrelated refusal
/// is dropped.
fn forward_worker_rate_limited(state: &HubState, related_to: Option<&str>, retry_after_ms: u64) {
    let Some(upstream) = related_to else {
        return;
    };
    if let Some(route) = state.agg_routes.get(upstream) {
        if let Some(tab) = state.tabs.get(&route.tab) {
            send_tab_rate_limited(tab, &route.tab_sub, retry_after_ms);
        }
        return;
    }
    let Some(tables) = state.resync_tables.get(upstream) else {
        return;
    };
    for tab in state.tabs.values() {
        for sub in &tab.subs {
            if !sub.tables.is_disjoint(tables) {
                send_tab_rate_limited(tab, &sub.sub_id, retry_after_ms);
            }
        }
    }
}

/// Answer one tab subscription: a snapshot from the worker replica for the
/// synced tables, from the attached shared store under the account's overlay
/// for the device's shared tables, and from the attached device-private tables
/// for the rest, all over the one connection and between one begin and end pair.
///
/// Both payloads are built and compressed before any frame goes out. A begin
/// ahead of a failing read would mark the refusal as one that got as far as
/// the replica, and a refusal must not vary by cause.
///
/// Returns whether the rows were read over unsettled writes.
fn serve_snapshot<U>(
    worker: &mut ConnettoConnection<U>,
    blank: &mut BlankState,
    tier_tables: &HashSet<String>,
    tab: &mut TabState,
    sub_id: &str,
    tables: &HashSet<String>,
) -> Result<bool, RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    let local_tables: HashSet<String> = tables.intersection(tier_tables).cloned().collect();
    // The map cannot be borrowed across the mutable `conn()` borrow.
    let map = worker.policy_tables().clone();
    let shared = worker.shared_tables();
    let shared_tables: HashSet<String> = tables
        .iter()
        .filter(|name| {
            !local_tables.contains(*name)
                && (shared.contains(*name)
                    || map
                        .physical(name)
                        .is_some_and(|physical| shared.contains(physical)))
        })
        .cloned()
        .collect();
    let synced: HashSet<String> = tables
        .iter()
        .filter(|name| !local_tables.contains(*name) && !shared_tables.contains(*name))
        .cloned()
        .collect();
    let unsettled = worker.holds_unsettled()?;
    let mut payloads: Vec<Vec<u8>> = Vec::new();
    if !synced.is_empty() {
        let patchset = synced_snapshot(worker.conn(), MAIN_SCHEMA, &map, &synced, blank)?;
        push_payload(&mut payloads, &patchset)?;
    }
    if !shared_tables.is_empty() {
        let layout = worker.shared_layout();
        let overlays = layout
            .as_deref()
            .map_or(&[][..], |layout| layout.overlays());
        let patchset = shared_snapshot(worker.conn(), &map, overlays, &shared_tables, blank)?;
        push_payload(&mut payloads, &patchset)?;
    }
    if !local_tables.is_empty() {
        let patchset = snapshot_patchset(worker.conn(), LOCAL_SCHEMA, &local_tables, blank)?;
        push_payload(&mut payloads, &patchset)?;
    }
    let _ = tab.out.send(TabOut::Control(ControlMessage::SnapshotBegin(
        SnapshotBegin {
            sub_id: sub_id.to_owned(),
        },
    )));
    for payload in payloads {
        enqueue_tab_frame(
            tab,
            TabDeliverable::Rows(BulkMessage::SnapshotPatch(SnapshotPatch::new(
                sub_id.to_owned(),
                payload,
            ))),
        );
    }
    // Queued rather than sent, so it cannot overtake the rows it completes
    // when the tab's credit window is shut. It costs no credit: it waits its
    // turn, it is not rationed (R33).
    enqueue_tab_frame(
        tab,
        TabDeliverable::SnapshotComplete(SnapshotEnd {
            sub_id: sub_id.to_owned(),
            cursor: relay_cursor(worker),
        }),
    );
    Ok(unsettled)
}

/// Compress a non-empty snapshot patchset onto the payloads a subscription serves.
fn push_payload(payloads: &mut Vec<Vec<u8>>, patchset: &[u8]) -> Result<(), RelayError> {
    if !patchset.is_empty() {
        payloads.push(zstd::encode_all(patchset, ZSTD_LEVEL)?);
    }
    Ok(())
}

/// Queue one frame toward a tab under its credit window, then drain what the
/// credits allow in FIFO order. Mirrors the server's `enqueue_and_flush`.
fn enqueue_tab_frame(tab: &mut TabState, msg: TabDeliverable) {
    tab.pending.push_back(msg);
    flush_tab_bulk(tab);
}

/// Drain a tab's queue in order, stopping at the first bulk frame the credit
/// window cannot pay for. A dropped `out` means the tab is gone, so sends stay
/// best effort.
///
/// A free item behind a bulk frame the window cannot afford stays queued, and
/// that is the point: it is queued precisely because it describes data the tab
/// has not received.
fn flush_tab_bulk(tab: &mut TabState) {
    loop {
        if tab.credits == 0
            && tab
                .pending
                .front()
                .is_some_and(TabDeliverable::costs_credit)
        {
            return;
        }
        let Some(next) = tab.pending.pop_front() else {
            return;
        };
        match next {
            TabDeliverable::Rows(msg) => {
                let _ = tab.out.send(TabOut::Bulk(msg));
                tab.credits -= 1;
            }
            TabDeliverable::SnapshotComplete(end) => {
                let _ = tab
                    .out
                    .send(TabOut::Control(ControlMessage::SnapshotEnd(end)));
            }
            TabDeliverable::WritesSettled(marker) => {
                let _ = tab
                    .out
                    .send(TabOut::Control(ControlMessage::WritesSettled(marker)));
            }
            TabDeliverable::ResetAnswered(answer) => {
                let _ = tab
                    .out
                    .send(TabOut::Control(ControlMessage::TabResetAnswer(answer)));
            }
        }
    }
}

/// Build the snapshot for `tables` (logical names) in `schema`, reading each
/// policy-split table through its physical backing table and renaming the
/// patchset back, so the tab-facing payload speaks logical names exactly like
/// the server does.
///
/// The logical name of a split table is a view in the schema, which a
/// session cannot diff, and the plain read used to match nothing and serve an
/// empty snapshot silently.
fn synced_snapshot(
    conn: &mut SqliteConnection,
    schema: &str,
    map: &PolicyTables,
    tables: &HashSet<String>,
    blank: &mut BlankState,
) -> Result<Vec<u8>, RelayError> {
    let mut read = HashSet::with_capacity(tables.len());
    let mut back: HashMap<String, String> = HashMap::new();
    for name in tables {
        match map.physical(name) {
            Some(physical) => {
                read.insert(physical.to_owned());
                back.insert(physical.to_owned(), name.clone());
            }
            None => {
                read.insert(name.clone());
            }
        }
    }
    let patchset = snapshot_patchset(conn, schema, &read, blank)?;
    if back.is_empty() || patchset.is_empty() {
        return Ok(patchset);
    }
    let mut parsed = ParsedDiffSet::parse(&patchset)
        .map_err(|err| RelayError::Patch(format!("renaming a split snapshot: {err:?}")))?;
    if parsed.rename_tables(&mut |table: &str| back.get(&table.to_lowercase()).cloned()) == 0 {
        return Ok(patchset);
    }
    Ok(parsed.into())
}

/// Build the snapshot of the shared `tables` (logical names) as the account
/// reads them, its overlay's rows in place of the store's at every key the
/// overlay holds and no row where the overlay marks one deleted.
fn shared_snapshot(
    conn: &mut SqliteConnection,
    map: &PolicyTables,
    overlays: &[SharedOverlay],
    tables: &HashSet<String>,
    blank: &mut BlankState,
) -> Result<Vec<u8>, RelayError> {
    let stored = synced_snapshot(conn, SHARED_SCHEMA, map, tables, blank)?;
    let logical_names: HashMap<String, String> = overlays
        .iter()
        .map(|overlay| {
            (
                overlay.overlay().to_lowercase(),
                overlay.logical().to_lowercase(),
            )
        })
        .filter(|(_, logical)| tables.contains(logical))
        .collect();
    if logical_names.is_empty() {
        return Ok(stored);
    }
    let overlay_tables = logical_names.keys().cloned().collect();
    let overlaid = snapshot_patchset(conn, MAIN_SCHEMA, &overlay_tables, blank)?;
    if overlaid.is_empty() {
        return Ok(stored);
    }
    lay_overlay(&stored, &overlaid, &logical_names)
}

/// Lay the rows of `overlaid`, a snapshot of overlay tables, over `stored`,
/// the snapshot of the tables `logical_names` maps them to.
fn lay_overlay(
    stored: &[u8],
    overlaid: &[u8],
    logical_names: &HashMap<String, String>,
) -> Result<Vec<u8>, RelayError> {
    let malformed = |detail: &str| RelayError::Patch(format!("laying an overlay: {detail}"));
    let parse = |patchset: &[u8]| match ParsedDiffSet::parse(patchset) {
        Ok(ParsedDiffSet::Patchset(rows)) => Ok(Some(rows)),
        // The session writes no bytes for a table set with no row.
        Ok(ParsedDiffSet::Changeset(_)) if patchset.is_empty() => Ok(None),
        Ok(ParsedDiffSet::Changeset(_)) => Err(malformed("a snapshot is a patchset")),
        Err(err) => Err(malformed(&format!("{err:?}"))),
    };
    let insert_row = |rows: PatchSet<TableSchema<String>, String, Vec<u8>>,
                      table: TableSchema<String>,
                      values: &[Value<String, Vec<u8>>]| {
        let mut insert = Insert::from(table);
        for (column, value) in values.iter().enumerate() {
            insert = insert
                .set(column, value.clone())
                .map_err(|err| malformed(&format!("{err:?}")))?;
        }
        Ok::<_, RelayError>(rows.insert(insert))
    };
    let (stored, overlaid) = (parse(stored)?, parse(overlaid)?);
    let mut merged = PatchSet::new();
    let mut held = HashSet::new();
    for op in overlaid
        .iter()
        .flat_map(DiffSet::<PatchsetFormat, _, _, _>::iter)
    {
        let PatchsetOp::Insert { table, values, .. } = op else {
            return Err(malformed("a snapshot holds inserts only"));
        };
        let logical = logical_names
            .get(&table.name().to_lowercase())
            .ok_or_else(|| malformed("an overlay of no requested table"))?;
        // The translator appends the tombstone flag to the table's own columns.
        let Some((tombstone, row)) = values.split_last() else {
            return Err(malformed("an overlay row without columns"));
        };
        held.insert((logical.as_str(), op.primary_key()));
        if *tombstone == Value::Integer(0) {
            let schema = TableSchema::new(
                logical.clone(),
                row.len(),
                table.pk_flags()[..row.len()].to_vec(),
            );
            merged = insert_row(merged, schema, row)?;
        }
    }
    for op in stored
        .iter()
        .flat_map(DiffSet::<PatchsetFormat, _, _, _>::iter)
    {
        let PatchsetOp::Insert { table, values, .. } = op else {
            return Err(malformed("a snapshot holds inserts only"));
        };
        if !held.contains(&(table.name().as_str(), op.primary_key())) {
            merged = insert_row(merged, table.clone(), values)?;
        }
    }
    Ok(merged.build())
}

/// Build one insert patchset holding every current row of the requested
/// tables in `schema`, by diffing them against empty twins in an attached
/// blank database.
///
/// `sqlite3session_diff` requires the twin to live on the same connection
/// under the same table name, so the blank database is attached once and each
/// requested table's stored DDL is replayed into it with a schema qualifier
/// spliced in. The throwaway session never sees a write, it only loads the
/// diff, so nothing it does reaches the outbox.
///
/// `schema` is what lets one connection serve both tiers. A session binds to
/// one database for its whole life, so the device-private tables need a
/// session opened on their attached name rather than on `main`. One blank
/// database serves both, because its twins are keyed by table name and a name
/// shared between the two tiers is a generation-time error.
fn snapshot_patchset(
    conn: &mut SqliteConnection,
    schema: &str,
    tables: &HashSet<String>,
    blank: &mut BlankState,
) -> Result<Vec<u8>, RelayError> {
    #[derive(QueryableByName)]
    struct SchemaRow {
        #[diesel(sql_type = diesel::sql_types::Text)]
        name: String,
        #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::Text>)]
        sql: Option<String>,
    }
    let rows: Vec<SchemaRow> = sql_query(format!(
        "SELECT name, sql FROM {schema}.sqlite_master \
         WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ))
    .load(&mut *conn)?;
    let matching: Vec<SchemaRow> = rows
        .into_iter()
        .filter(|row| tables.contains(&row.name.to_lowercase()))
        .collect();
    if matching.is_empty() {
        return Ok(Vec::new());
    }
    if !blank.attached {
        // An in-memory database needs no creation permit, only the write one:
        // the twins below are created inside it.
        connetto_client::harden::attach_in_window(
            conn,
            ":memory:",
            "blank",
            connetto_client::harden::AttachPermits::Write,
        )?;
        blank.attached = true;
    }
    for row in &matching {
        if blank.tables.contains(&row.name) {
            continue;
        }
        let ddl = row
            .sql
            .as_deref()
            .ok_or_else(|| RelayError::Snapshot(format!("table {} has no stored DDL", row.name)))?;
        let twin = qualify_ddl(ddl, &row.name).ok_or_else(|| {
            RelayError::Snapshot(format!("cannot qualify the DDL of table {}", row.name))
        })?;
        conn.batch_execute(&twin)?;
        blank.tables.insert(row.name.clone());
    }
    let mut session = conn.create_session_on(schema).map_err(session_err)?;
    for row in &matching {
        session.attach_by_name(&row.name).map_err(session_err)?;
        session.diff("blank", &row.name).map_err(session_err)?;
    }
    session.patchset().map_err(session_err)
}

/// Splice the `blank` schema qualifier onto the table name of a stored
/// `CREATE TABLE` statement, so replaying it builds the empty twin inside the
/// attached database.
///
/// `sqlite_master` stores the original DDL text, so the name token follows
/// `CREATE TABLE` in one of the four SQLite quoting forms or bare. Returns
/// `None` when the text does not match that shape.
fn qualify_ddl(ddl: &str, table: &str) -> Option<String> {
    let after_create = strip_ci(ddl.trim_start(), "CREATE")?;
    let after_table = strip_ci(after_create.trim_start(), "TABLE")?;
    let name_and_body = after_table.trim_start();
    for quoted in [
        format!("\"{table}\""),
        format!("`{table}`"),
        format!("[{table}]"),
        table.to_owned(),
    ] {
        let matches_token = name_and_body
            .get(..quoted.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(&quoted));
        if matches_token {
            return Some(format!("CREATE TABLE blank.{name_and_body}"));
        }
    }
    None
}

/// Case-insensitive prefix strip over ASCII keywords.
fn strip_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &s[prefix.len()..])
}

/// The lowercased set of tables a compressed patchset touches.
fn patch_tables(patchset_zstd: &[u8]) -> Result<HashSet<String>, RelayError> {
    let bytes = zstd::decode_all(patchset_zstd)?;
    changeset_tables(&bytes)
}

/// The lowercased set of tables an uncompressed changeset or patchset
/// touches.
fn changeset_tables(bytes: &[u8]) -> Result<HashSet<String>, RelayError> {
    let parsed =
        ParsedDiffSet::parse(bytes).map_err(|err| RelayError::Patch(format!("{err:?}")))?;
    let mut tables = HashSet::new();
    match parsed {
        ParsedDiffSet::Changeset(diff) => {
            for op in diff.iter() {
                tables.insert(op.table().name().to_lowercase());
            }
        }
        ParsedDiffSet::Patchset(diff) => {
            for op in diff.iter() {
                tables.insert(op.table().name().to_lowercase());
            }
        }
    }
    Ok(tables)
}

/// Namespace for [`tab_key`], fixed so a label keeps its key across boots.
const TAB_KEY_NAMESPACE: uuid::Uuid =
    uuid::Uuid::from_u128(0x30c2_f59b_c387_4bd2_8ad6_eeaa_c0ab_1d65);

/// The watermark key for a tab client id, which like the server's is a label
/// of any shape.
fn tab_key(client_id: &str) -> rosetta_uuid::Uuid {
    uuid::Uuid::new_v5(&TAB_KEY_NAMESPACE, client_id.as_bytes()).into()
}

/// The tab's writer number, derived from its client id so a re-attach within
/// the same page re-presents the number its first handshake was granted.
/// The 0 a fresh issue must never answer is ruled out by the floor.
fn tab_writer_number(client_id: rosetta_uuid::Uuid) -> u64 {
    let id: [u8; 16] = client_id.into();
    u64::max(
        1,
        u64::from_le_bytes(id[8..16].try_into().expect("8 bytes")),
    )
}

/// The hub's durable watermark for one tab client id, if any, from the
/// attached hub meta schema.
fn tab_watermark<U>(
    worker: &mut ConnettoConnection<U>,
    client_id: rosetta_uuid::Uuid,
) -> Result<Option<u64>, RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    // sql_query is kept here because connetto_hub._tab_mutations lives in an
    // ATTACHED schema that diesel's table! macro does not model for SQLite.
    #[derive(diesel::QueryableByName)]
    struct WatermarkRow {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        last_seq: i64,
    }
    let rows: Vec<WatermarkRow> =
        diesel::sql_query("SELECT last_seq FROM connetto_hub._tab_mutations WHERE client_id = ?")
            .bind::<rosetta_uuid::diesel_impls::Uuid, _>(client_id)
            .load(worker.conn())?;
    Ok(rows
        .into_iter()
        .next()
        .and_then(|row| u64::try_from(row.last_seq).ok()))
}

/// The local tier's durable watermark for one tab client id, if any.
fn local_tab_watermark<U>(
    worker: &mut ConnettoConnection<U>,
    client_id: rosetta_uuid::Uuid,
) -> Result<Option<u64>, RelayError>
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    use local_schema::_connetto_tab_mutations::dsl as wm;
    let result = wm::_connetto_tab_mutations
        .filter(wm::client_id.eq(client_id))
        .select(wm::last_seq)
        .first::<i64>(worker.conn())
        .optional()?;
    Ok(result.and_then(|v| u64::try_from(v).ok()))
}

/// The worker's resume cursor, or an empty placeholder before the first
/// upstream snapshot end arrives.
fn relay_cursor<U>(worker: &ConnettoConnection<U>) -> Cursor
where
    U: Transport,
    U::Error: core::fmt::Display,
{
    worker
        .cursor()
        .cloned()
        .unwrap_or_else(|| Cursor::new(Vec::new()))
}

/// Fold a session extension error into [`RelayError::Session`].
fn session_err<E: core::fmt::Display>(err: E) -> RelayError {
    RelayError::Session(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        BrowserHttp, ContentFrame, GateController, GateSink, HubContent, HubEvent,
        changeset_blob_values, recovery_interrupts_attach, recovery_serves_idle,
        schedule_recovery_event,
    };
    use connetto_file_core::FileId;
    use diesel::connection::SimpleConnection;
    use diesel::{Connection, RunQueryDsl, SqliteConnection};
    use diesel_sqlite_session::SqliteSessionExt;
    use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

    wasm_bindgen_test_configure!(run_in_dedicated_worker);

    /// The major line the test schema source declares.
    const SOURCE: &str = "-- connetto:major 1";

    const DDL: &str = "CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT)";

    /// A build over `ddl` that never reaches a server.
    fn offline_build(
        ddl: &str,
    ) -> connetto_client::ClientBuilder<connetto_core::test_support::FakeTransport> {
        connetto_client::ClientBuilder::new(
            connetto_client::SyncSchema::new(
                connetto_core::schema::SchemaBundle::new(
                    SOURCE,
                    "",
                    connetto_core::ReplicaCopy::new(
                        ddl,
                        Vec::<(String, String)>::new(),
                        Vec::<String>::new(),
                    ),
                    None::<&str>,
                )
                .expect("the source declares major 1"),
            ),
            || async { Err::<connetto_core::test_support::FakeTransport, _>("offline") },
        )
    }

    fn user(name: &str) -> rosetta_uuid::Uuid {
        uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes()).into()
    }

    /// A worker signed in as `token`, opened offline.
    fn offline_signed_in(
        ddl: &str,
    ) -> connetto_client::ConnettoConnection<connetto_core::test_support::FakeTransport> {
        offline_build(ddl)
            .signed_in(
                connetto_client::HeldCredential::new(
                    connetto_client::Grant::new(format!("user:{}", user("token"))),
                    &user("token"),
                )
                .expect("a string identity serializes"),
            )
            .open_driven()
            .expect("the worker opens offline")
    }

    /// An anonymous worker, opened offline.
    fn offline_anonymous(
        ddl: &str,
    ) -> connetto_client::ConnettoConnection<connetto_core::test_support::FakeTransport> {
        offline_build(ddl)
            .open_driven()
            .expect("the worker opens offline")
    }

    #[wasm_bindgen_test]
    async fn relay_worker_standalone_marker_reaches_tab_without_another_event() {
        use connetto_core::IncomingFrame;
        use connetto_core::messages::{ControlMessage, WritesSettled};
        use connetto_core::test_support::FakeTransport;

        let (mut worker, mut state, mut author, _) = folders_hub();
        worker.track_relay_notices();
        worker
            .attach(FakeTransport::accepting_then_delivering([
                IncomingFrame::Control(ControlMessage::WritesSettled(WritesSettled {
                    writer: super::WriterRef::Number(1),
                    through_seq: 1,
                    kind: super::SettlementKind::End,
                })),
            ]))
            .await
            .expect("attach worker");
        settled_route(&mut state, 1, 1, 42);
        let mut saw_marker = false;
        for _ in 0..8 {
            let event = worker.pump_relay_step().await.expect("worker step");
            super::drain_relay_notices(&mut worker, &mut state).expect("route notices");
            if let Some(event) = event {
                super::handle_worker_event(&mut worker, &mut state, event).expect("route event");
                while let Ok(frame) = author.try_recv() {
                    assert!(matches!(
                        frame,
                        super::TabOut::Control(ControlMessage::SyncStatus(_))
                    ));
                }
            } else {
                saw_marker = true;
                break;
            }
        }
        assert!(saw_marker);
        expect_settled(
            &mut author,
            tab_writer(&state, 1),
            42,
            super::SettlementKind::End,
        );
    }

    #[wasm_bindgen_test]
    async fn relay_disconnected_worker_step_reports_not_connected() {
        let mut worker = offline_signed_in(DDL);
        assert!(matches!(
            worker.pump_relay_step().await,
            Ok(Some(connetto_client::ClientEvent::SyncStatus(
                connetto_core::messages::SyncStatus::Offline
            )))
        ));
        assert!(matches!(
            worker.pump_relay_step().await,
            Err(connetto_client::ClientError::NotConnected)
        ));
    }

    #[expect(
        clippy::too_many_lines,
        reason = "keeps the worker marker, relay routing and tab replica in one proof"
    )]
    #[wasm_bindgen_test]
    async fn relay_worker_marks_replace_tab_provisional_rows_by_row_then_drop_the_rest() {
        use connetto_core::messages::{
            BulkMessage, ControlMessage, LivePatch, SubscriptionSpec, WritesSettled,
        };
        use connetto_core::test_support::FakeTransport;
        use connetto_core::{Cursor, IncomingFrame};
        use diesel::{ExpressionMethods, QueryDsl};

        diesel::table! {
            audit (id) {
                id -> Integer,
            }
        }

        const DERIVED_DDL: &str = "CREATE TABLE actions (id INTEGER PRIMARY KEY);
            CREATE TABLE audit (id INTEGER PRIMARY KEY);
            CREATE TRIGGER derive AFTER INSERT ON actions
            WHEN NOT connetto_write_exempt() BEGIN
                SELECT connetto_derived_write(1);
                INSERT INTO audit VALUES (NEW.id);
                INSERT INTO audit VALUES (NEW.id + 100);
                SELECT connetto_derived_write(-1);
            END;";
        let mut source = SqliteConnection::establish(":memory:").expect("source");
        source
            .batch_execute("CREATE TABLE audit (id INTEGER PRIMARY KEY)")
            .expect("schema");
        let mut session = source.create_session().expect("session");
        session.attach_all().expect("capture");
        diesel::insert_into(audit::table)
            .values(audit::id.eq(1))
            .execute(&mut source)
            .expect("server row");
        let patch =
            zstd::encode_all(session.patchset().expect("patch").as_slice(), 0).expect("compress");
        let mut worker = offline_signed_in(DERIVED_DDL);
        worker.track_relay_notices();
        worker
            .subscribe_spec("audit", SubscriptionSpec::new("SELECT * FROM audit"))
            .await
            .expect("worker subscription");
        worker
            .attach(FakeTransport::accepting_then_delivering([
                IncomingFrame::Control(ControlMessage::WritesSettled(WritesSettled {
                    writer: super::WriterRef::Number(1),
                    through_seq: 1,
                    kind: super::SettlementKind::Ahead,
                })),
                IncomingFrame::Bulk(BulkMessage::LivePatch(LivePatch::new(
                    "audit",
                    Cursor::new(Vec::new()),
                    patch,
                ))),
                IncomingFrame::Control(ControlMessage::WritesSettled(WritesSettled {
                    writer: super::WriterRef::Number(1),
                    through_seq: 1,
                    kind: super::SettlementKind::End,
                })),
            ]))
            .await
            .expect("attach worker");
        let mut state = super::HubState::default();
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        super::attach_tab(&mut state, 1, sender);
        let tab = state.tabs.get_mut(&1).expect("tab");
        tab.handshaken = true;
        tab.client_id = Some(rosetta_uuid::Uuid::from([0; 16]));
        tab.subs.push(super::TabSub {
            sub_id: "audit".to_owned(),
            tables: ["audit".to_owned()].into(),
            unsettled: false,
        });
        settled_route(&mut state, 1, 1, 1);
        let mut markers = 0;
        let mut saw_patch = false;
        for _ in 0..8 {
            let event = worker.pump_relay_step().await.expect("worker step");
            super::drain_relay_notices(&mut worker, &mut state).expect("route notices");
            if let Some(event) = event {
                let is_patch = matches!(event, connetto_client::ClientEvent::LivePatch { .. });
                if is_patch {
                    assert_eq!(markers, 1);
                    saw_patch = true;
                }
                super::handle_worker_event(&mut worker, &mut state, event).expect("route event");
            } else {
                markers += 1;
                if saw_patch {
                    break;
                }
            }
        }
        assert!(saw_patch);
        assert_eq!(markers, 2);
        let mut frames = Vec::new();
        while let Ok(frame) = receiver.try_recv() {
            match frame {
                super::TabOut::Control(ControlMessage::WritesSettled(marker)) => {
                    let expected = if frames.is_empty() {
                        super::SettlementKind::Ahead
                    } else {
                        super::SettlementKind::End
                    };
                    assert_eq!(marker.kind, expected);
                    frames.push(IncomingFrame::Control(ControlMessage::WritesSettled(
                        marker,
                    )));
                }
                super::TabOut::Bulk(patch) => frames.push(IncomingFrame::Bulk(patch)),
                _ => {}
            }
        }
        assert_eq!(frames.len(), 3);
        let mut replica = offline_signed_in(DERIVED_DDL);
        replica
            .subscribe_spec("audit", SubscriptionSpec::new("SELECT * FROM audit"))
            .await
            .expect("tab subscription");
        replica
            .conn()
            .batch_execute("INSERT INTO actions VALUES (1)")
            .expect("local action");
        assert_eq!(replica.push().await.expect("queue action"), Some(1));
        replica
            .attach(FakeTransport::accepting_then_delivering(frames))
            .await
            .expect("attach tab");
        let mut applied = false;
        for _ in 0..8 {
            if matches!(
                replica
                    .pump_one_or(core::future::pending())
                    .await
                    .expect("tab step"),
                Some(connetto_client::ClientEvent::LivePatch { .. })
            ) {
                applied = true;
                break;
            }
        }
        assert!(applied);
        let audit_rows = |replica: &mut connetto_client::ConnettoConnection<FakeTransport>| {
            audit::table
                .select(audit::id)
                .order(audit::id)
                .load::<i32>(replica.conn())
                .expect("audit rows")
        };
        assert_eq!(
            audit_rows(&mut replica),
            [1, 101],
            "the patch replaces only the row it carries"
        );
        assert!(
            replica
                .pump_one_or(core::future::pending())
                .await
                .expect("tab end")
                .is_none()
        );
        assert_eq!(audit_rows(&mut replica), [1], "the end drops the rest");
    }

    #[wasm_bindgen_test]
    async fn derived_profile_trace_resets_raw_browser_statements() {
        let mut worker = offline_signed_in(
            "CREATE TABLE actions (id INTEGER PRIMARY KEY);
             CREATE TABLE audit (id INTEGER PRIMARY KEY);
             CREATE TRIGGER derive AFTER INSERT ON actions
             WHEN NOT connetto_write_exempt() BEGIN
                 SELECT connetto_derived_write(1);
                 INSERT INTO audit VALUES (NEW.id);
                 SELECT CASE WHEN NEW.id = -1 THEN RAISE(ABORT, 'refused') END;
                 SELECT connetto_derived_write(-1);
             END;",
        );
        assert!(
            worker
                .conn()
                .batch_execute("INSERT INTO actions VALUES (-1)")
                .is_err()
        );
        worker
            .conn()
            .batch_execute("INSERT INTO actions VALUES (1)")
            .expect("write after failure");
        assert_eq!(worker.push().await.expect("queue raw write"), Some(1));
    }

    fn settled_route(state: &mut super::HubState, sequence: u64, tab: u64, tab_sequence: u64) {
        state.seq_map.insert(
            (super::WriterRef::Number(1), sequence),
            super::WriteRoute {
                tab,
                tab_sequence,
                acknowledged: false,
                settled: false,
            },
        );
    }

    fn expect_settled(
        receiver: &mut tokio::sync::mpsc::UnboundedReceiver<super::TabOut>,
        writer: connetto_core::messages::WriterRef,
        through_seq: u64,
        kind: super::SettlementKind,
    ) {
        let super::TabOut::Control(connetto_core::messages::ControlMessage::WritesSettled(marker)) =
            receiver.try_recv().expect("settling marker")
        else {
            panic!("expected settling marker");
        };
        assert_eq!(marker.writer, writer);
        assert_eq!(marker.through_seq, through_seq);
        assert_eq!(marker.kind, kind);
    }

    fn tab_writer(state: &super::HubState, identifier: u64) -> connetto_core::messages::WriterRef {
        connetto_core::messages::WriterRef::Number(super::tab_writer_number(
            state.tabs[&identifier].client_id.expect("handshaken tab"),
        ))
    }

    #[wasm_bindgen_test]
    fn relay_later_writer_frontier_drops_earlier_effects_without_acknowledging_them() {
        let (mut worker, mut state, mut author, _) = folders_hub();
        let author_writer = tab_writer(&state, 1);
        settled_route(&mut state, 10, 1, 42);
        state.seq_map.insert(
            (super::WriterRef::Number(2), 1),
            super::WriteRoute {
                tab: 1,
                tab_sequence: 43,
                acknowledged: false,
                settled: false,
            },
        );
        super::handle_relay_notice(
            &mut state,
            connetto_client::RelayNotice::WritesSettled {
                writer: super::WriterRef::Number(2),
                through_seq: 1,
                kind: super::SettlementKind::Ahead,
            },
        );
        expect_settled(&mut author, author_writer, 43, super::SettlementKind::Ahead);
        let changeset = mirror_changeset(|connection| {
            connection
                .batch_execute("DELETE FROM folders WHERE id = 1")
                .expect("delete");
        });
        let compressed = std::sync::Arc::<[u8]>::from(
            zstd::encode_all(changeset.as_slice(), 0).expect("compress"),
        );
        super::forward_live_patch(
            &mut state,
            &connetto_core::Cursor::new(Vec::new()),
            &compressed,
        )
        .expect("later writer patch");
        assert!(matches!(
            author.try_recv().expect("later writer rows"),
            super::TabOut::Bulk(_)
        ));
        let earlier_route = &state.seq_map[&(super::WriterRef::Number(1), 10)];
        assert!(!earlier_route.acknowledged);
        assert!(!earlier_route.settled);
        super::handle_worker_event(
            &mut worker,
            &mut state,
            connetto_client::ClientEvent::MutationApplied {
                writer: super::WriterRef::Number(1),
                client_seq: 10,
            },
        )
        .expect("earlier writer answer");
        assert!(matches!(
            author.try_recv().expect("earlier writer acknowledgement"),
            super::TabOut::Control(connetto_core::messages::ControlMessage::MutationApplied(
                connetto_core::messages::MutationApplied { client_seq: 42 }
            ))
        ));
        assert!(state.seq_map[&(super::WriterRef::Number(1), 10)].acknowledged);
        assert!(author.try_recv().is_err());
    }

    #[wasm_bindgen_test]
    fn relay_settlement_keeps_writers_with_equal_sequences_separate() {
        let (mut worker, mut state, mut author, mut sibling) = folders_hub();
        let author_writer = tab_writer(&state, 1);
        let sibling_writer = tab_writer(&state, 2);
        settled_route(&mut state, 10, 1, 42);
        state.seq_map.insert(
            (super::WriterRef::Number(2), 10),
            super::WriteRoute {
                tab: 2,
                tab_sequence: 43,
                acknowledged: false,
                settled: false,
            },
        );
        for (writer, receiver, tab_writer, tab_sequence) in [
            (super::WriterRef::Number(1), &mut author, author_writer, 42),
            (
                super::WriterRef::Number(2),
                &mut sibling,
                sibling_writer,
                43,
            ),
        ] {
            super::handle_relay_notice(
                &mut state,
                connetto_client::RelayNotice::WritesSettled {
                    writer,
                    through_seq: 10,
                    kind: super::SettlementKind::End,
                },
            );
            expect_settled(
                receiver,
                tab_writer,
                tab_sequence,
                super::SettlementKind::End,
            );
            super::handle_worker_event(
                &mut worker,
                &mut state,
                connetto_client::ClientEvent::MutationApplied {
                    writer,
                    client_seq: 10,
                },
            )
            .expect("acknowledge writer");
            let super::TabOut::Control(connetto_core::messages::ControlMessage::MutationApplied(
                answer,
            )) = receiver.try_recv().expect("acknowledgement")
            else {
                panic!("expected acknowledgement");
            };
            assert_eq!(answer.client_seq, tab_sequence);
            assert!(receiver.try_recv().is_err());
        }
        assert!(state.seq_map.is_empty());
    }

    #[wasm_bindgen_test]
    fn relay_settlement_follows_issued_and_carried_routes() {
        let (_, mut state, mut author, _) = folders_hub();
        let author_writer = tab_writer(&state, 1);
        state.seq_map.insert(
            (super::WriterRef::Number(0), 10),
            super::WriteRoute {
                tab: 1,
                tab_sequence: 42,
                acknowledged: false,
                settled: false,
            },
        );
        for rekey in [
            connetto_client::MutationRekey {
                previous_writer: super::WriterRef::Number(0),
                previous_seq: 10,
                writer: super::WriterRef::Number(1),
                client_seq: 10,
            },
            connetto_client::MutationRekey {
                previous_writer: super::WriterRef::Number(1),
                previous_seq: 10,
                writer: super::WriterRef::Number(2),
                client_seq: 3,
            },
        ] {
            super::rekey_tab_mutation(&mut state, rekey);
        }
        super::handle_relay_notice(
            &mut state,
            connetto_client::RelayNotice::WritesSettled {
                writer: super::WriterRef::Number(1),
                through_seq: 10,
                kind: super::SettlementKind::End,
            },
        );
        assert!(author.try_recv().is_err());
        super::handle_relay_notice(
            &mut state,
            connetto_client::RelayNotice::WritesSettled {
                writer: super::WriterRef::Number(2),
                through_seq: 3,
                kind: super::SettlementKind::End,
            },
        );
        expect_settled(&mut author, author_writer, 42, super::SettlementKind::End);
    }

    #[wasm_bindgen_test]
    fn relay_resnapshot_rows_follow_the_ahead_mark_and_precede_the_end() {
        let (mut worker, mut state, mut author, mut sibling) = folders_hub();
        let author_writer = tab_writer(&state, 1);
        let sibling_writer = tab_writer(&state, 2);
        settled_route(&mut state, 10, 1, 42);
        settled_route(&mut state, 11, 2, 43);
        state
            .resync_tables
            .insert("upstream".to_owned(), ["folders".to_owned()].into());
        super::handle_worker_event(
            &mut worker,
            &mut state,
            connetto_client::ClientEvent::FullResync {
                sub_id: "upstream".to_owned(),
                reason: connetto_core::messages::FullResyncReason::AuthorizationChange,
            },
        )
        .expect("resync event");
        super::handle_relay_notice(
            &mut state,
            connetto_client::RelayNotice::WritesSettled {
                writer: super::WriterRef::Number(1),
                through_seq: 11,
                kind: super::SettlementKind::Ahead,
            },
        );
        super::handle_worker_event(
            &mut worker,
            &mut state,
            connetto_client::ClientEvent::SnapshotEnd {
                sub_id: "upstream".to_owned(),
            },
        )
        .expect("snapshot event");
        super::handle_relay_notice(
            &mut state,
            connetto_client::RelayNotice::WritesSettled {
                writer: super::WriterRef::Number(1),
                through_seq: 11,
                kind: super::SettlementKind::End,
            },
        );
        expect_settled(&mut author, author_writer, 42, super::SettlementKind::Ahead);
        assert!(matches!(
            author.try_recv().expect("resync"),
            super::TabOut::Control(connetto_core::messages::ControlMessage::FullResyncRequired(
                _
            ))
        ));
        assert!(matches!(
            author.try_recv().expect("begin"),
            super::TabOut::Control(connetto_core::messages::ControlMessage::SnapshotBegin(_))
        ));
        assert!(matches!(
            author.try_recv().expect("snapshot rows"),
            super::TabOut::Bulk(connetto_core::messages::BulkMessage::SnapshotPatch(_))
        ));
        assert!(matches!(
            author.try_recv().expect("snapshot end"),
            super::TabOut::Control(connetto_core::messages::ControlMessage::SnapshotEnd(_))
        ));
        expect_settled(&mut author, author_writer, 42, super::SettlementKind::End);
        expect_settled(
            &mut sibling,
            sibling_writer,
            43,
            super::SettlementKind::Ahead,
        );
        expect_settled(&mut sibling, sibling_writer, 43, super::SettlementKind::End);
    }

    #[wasm_bindgen_test]
    fn relay_settlement_retains_acknowledged_routes() {
        let (mut worker, mut state, mut author, mut sibling) = folders_hub();
        let author_writer = tab_writer(&state, 1);
        let sibling_writer = tab_writer(&state, 2);
        settled_route(&mut state, 10, 1, 42);
        settled_route(&mut state, 11, 2, 43);
        settled_route(&mut state, 12, 1, 44);
        settled_route(&mut state, 13, 1, 45);
        super::handle_worker_event(
            &mut worker,
            &mut state,
            connetto_client::ClientEvent::MutationApplied {
                writer: super::WriterRef::Number(1),
                client_seq: 10,
            },
        )
        .expect("acknowledge");
        assert!(matches!(
            author.try_recv().expect("ack"),
            super::TabOut::Control(connetto_core::messages::ControlMessage::MutationApplied(
                connetto_core::messages::MutationApplied { client_seq: 42 }
            ))
        ));
        super::handle_relay_notice(
            &mut state,
            connetto_client::RelayNotice::WritesSettled {
                writer: connetto_core::messages::WriterRef::Number(1),
                through_seq: 12,
                kind: super::SettlementKind::End,
            },
        );
        expect_settled(&mut author, author_writer, 44, super::SettlementKind::End);
        expect_settled(&mut sibling, sibling_writer, 43, super::SettlementKind::End);
        assert!(
            !state
                .seq_map
                .contains_key(&(super::WriterRef::Number(1), 10))
        );
        assert!(
            state
                .seq_map
                .contains_key(&(super::WriterRef::Number(1), 11))
        );
        assert!(
            state
                .seq_map
                .contains_key(&(super::WriterRef::Number(1), 13))
        );
    }

    #[wasm_bindgen_test]
    fn relay_settlement_before_ack_is_idempotent() {
        let (mut worker, mut state, mut author, _) = folders_hub();
        let author_writer = tab_writer(&state, 1);
        settled_route(&mut state, 10, 1, 42);
        for through_seq in [10, 10, 9] {
            super::handle_relay_notice(
                &mut state,
                connetto_client::RelayNotice::WritesSettled {
                    writer: connetto_core::messages::WriterRef::Number(1),
                    through_seq,
                    kind: super::SettlementKind::End,
                },
            );
        }
        expect_settled(&mut author, author_writer, 42, super::SettlementKind::End);
        assert!(author.try_recv().is_err());
        super::handle_worker_event(
            &mut worker,
            &mut state,
            connetto_client::ClientEvent::MutationApplied {
                writer: super::WriterRef::Number(1),
                client_seq: 10,
            },
        )
        .expect("acknowledge");
        assert!(matches!(
            author.try_recv().expect("ack"),
            super::TabOut::Control(connetto_core::messages::ControlMessage::MutationApplied(_))
        ));
        assert!(state.seq_map.is_empty());
    }

    #[wasm_bindgen_test]
    fn relay_ack_requires_a_settlement_marker_to_retire_route() {
        let (mut worker, mut state, mut author, _) = folders_hub();
        settled_route(&mut state, 10, 1, 42);
        super::handle_worker_event(
            &mut worker,
            &mut state,
            connetto_client::ClientEvent::MutationApplied {
                writer: super::WriterRef::Number(1),
                client_seq: 10,
            },
        )
        .expect("record answer");
        assert!(matches!(
            author.try_recv().expect("ack"),
            super::TabOut::Control(connetto_core::messages::ControlMessage::MutationApplied(
                connetto_core::messages::MutationApplied { client_seq: 42 }
            ))
        ));
        assert!(
            state
                .seq_map
                .contains_key(&(super::WriterRef::Number(1), 10))
        );
        assert!(author.try_recv().is_err());
    }

    #[wasm_bindgen_test]
    fn relay_settlement_follows_tab_patch_routing_and_credits() {
        let (_, mut state, mut author, mut sibling) = folders_hub();
        let author_writer = tab_writer(&state, 1);
        let sibling_writer = tab_writer(&state, 2);
        let changeset = mirror_changeset(|connection| {
            connection
                .batch_execute("DELETE FROM folders WHERE id = 1")
                .expect("delete");
        });
        let compressed = std::sync::Arc::<[u8]>::from(
            zstd::encode_all(changeset.as_slice(), 0).expect("compress"),
        );
        state.tabs.get_mut(&1).expect("author").credits = 0;
        super::forward_live_patch(
            &mut state,
            &connetto_core::Cursor::new(Vec::new()),
            &compressed,
        )
        .expect("older patch");
        settled_route(&mut state, 10, 1, 42);
        settled_route(&mut state, 11, 2, 43);
        super::handle_relay_notice(
            &mut state,
            connetto_client::RelayNotice::WritesSettled {
                writer: connetto_core::messages::WriterRef::Number(1),
                through_seq: 11,
                kind: super::SettlementKind::Ahead,
            },
        );
        assert!(author.try_recv().is_err());
        expect_settled(
            &mut sibling,
            sibling_writer,
            43,
            super::SettlementKind::Ahead,
        );
        super::forward_live_patch(
            &mut state,
            &connetto_core::Cursor::new(Vec::new()),
            &compressed,
        )
        .expect("settled patch");
        assert!(sibling.try_recv().is_err());
        assert!(author.try_recv().is_err());
        let tab = state.tabs.get_mut(&1).expect("author");
        tab.credits = 1;
        super::flush_tab_bulk(tab);
        assert!(matches!(
            author.try_recv().expect("older patch"),
            super::TabOut::Bulk(_)
        ));
        expect_settled(&mut author, author_writer, 42, super::SettlementKind::Ahead);
        assert!(author.try_recv().is_err());
        tab.credits = 1;
        super::flush_tab_bulk(tab);
        assert!(matches!(
            author.try_recv().expect("settled patch"),
            super::TabOut::Bulk(_)
        ));
    }

    #[wasm_bindgen_test]
    fn relay_boundaries_preserve_routes_until_a_settlement_marker() {
        for event in [
            connetto_client::ClientEvent::SyncStatus(
                connetto_core::messages::SyncStatus::Connected,
            ),
            connetto_client::ClientEvent::FullResync {
                sub_id: "upstream".to_owned(),
                reason: connetto_core::messages::FullResyncReason::AuthorizationChange,
            },
        ] {
            let (mut worker, mut state, mut author, _) = folders_hub();
            settled_route(&mut state, 10, 1, 42);
            settled_route(&mut state, 11, 1, 43);
            state
                .seq_map
                .get_mut(&(super::WriterRef::Number(1), 10))
                .expect("route")
                .acknowledged = true;
            let forwards_status = matches!(
                &event,
                connetto_client::ClientEvent::SyncStatus(
                    connetto_core::messages::SyncStatus::Connected
                )
            );
            super::handle_worker_event(&mut worker, &mut state, event).expect("boundary");
            if forwards_status {
                assert!(matches!(
                    author.try_recv().expect("connection status"),
                    super::TabOut::Control(connetto_core::messages::ControlMessage::SyncStatus(
                        connetto_core::messages::SyncStatus::Connected
                    ))
                ));
            }
            assert!(author.try_recv().is_err());
            assert!(
                state
                    .seq_map
                    .contains_key(&(super::WriterRef::Number(1), 11))
            );
            assert!(
                state
                    .seq_map
                    .contains_key(&(super::WriterRef::Number(1), 10))
            );
        }
    }

    #[wasm_bindgen_test]
    async fn relay_replayed_tab_write_receives_an_ordinary_ack() {
        let (mut worker, mut state, mut author, _) = folders_hub();
        state.tabs.get_mut(&1).expect("author").applied_watermark = Some(42);
        assert!(
            super::handle_synced_mutation(
                &mut worker,
                &mut state,
                1,
                42,
                &[],
                Vec::new(),
                None,
                &mut super::WalkState::default(),
            )
            .await
            .is_ok()
        );
        assert!(matches!(
            author.try_recv().expect("record answer"),
            super::TabOut::Control(connetto_core::messages::ControlMessage::MutationApplied(
                connetto_core::messages::MutationApplied { client_seq: 42 }
            ))
        ));
    }

    /// A sink that drops the gate's transitions, for a runtime under test.
    struct TestGateSink;

    impl GateSink for TestGateSink {
        fn locked(&self) {}

        fn unlocked(&self) {}

        fn unlock_dismissed(&self) {}
    }

    fn test_gate() -> std::rc::Rc<GateController> {
        std::rc::Rc::new(GateController::new(std::sync::Arc::new(TestGateSink)))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "keeps the worker, locked gate and both wire endpoints within one bounded proof"
    )]
    #[wasm_bindgen_test]
    async fn a_locked_gate_keeps_tab_audit_receipts_live() {
        use connetto_client::{
            ClientBuilder, GateAskFuture, GateMechanism, Grant, HeldCredential, SyncSchema,
        };
        use connetto_core::messages::{
            ControlMessage, CourierAuditAnswer, CourierAuditOutcome, CourierAuditRequest,
            Handshake, HandshakeAck, WriterGrant,
        };
        use connetto_core::schema::SchemaBundle;
        use connetto_core::traits::IncomingFrame;
        use connetto_core::{
            Cursor, LoopbackTransport, Major, PROTOCOL_VERSION, Transport, loopback,
        };
        use std::sync::Arc;

        struct Locked;
        impl GateMechanism for Locked {
            fn lock(&self) {}
            fn ask(&self) -> GateAskFuture {
                panic!("a receipt observation must not prompt for the replica key")
            }
        }

        let proof = async {
            let schema = SyncSchema::new(
                SchemaBundle::new(
                    SOURCE,
                    "",
                    connetto_core::ReplicaCopy::new(
                        DDL,
                        Vec::<(String, String)>::new(),
                        Vec::<String>::new(),
                    ),
                    None::<&str>,
                )
                .expect("audit schema"),
            );
            let mut worker = ClientBuilder::new(schema, || async {
                Err::<LoopbackTransport, _>("no redial")
            })
            .signed_in(
                HeldCredential::new(
                    Grant::new(format!("user:{}", user("audit-gate"))),
                    &user("audit-gate"),
                )
                .expect("identity"),
            )
            .open_driven()
            .expect("open audit worker");
            let (transport, mut server) = loopback();
            let answer = async {
                assert!(matches!(
                    server.recv().await.expect("handshake"),
                    Some(IncomingFrame::Control(ControlMessage::Handshake(_)))
                ));
                server
                    .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                        connection_id: "audit-gate".to_owned(),
                        session_token: "audit-gate".to_owned(),
                        resume_token: "audit-gate".to_owned(),
                        current_cursor: Cursor::new(Vec::new()),
                        schema_version: None,
                        sunset_at_secs: None,
                        courier: false,
                        push: false,
                        durable: false,
                        initial_credits: 64,
                        writer: Some(WriterGrant {
                            number: 7,
                            frontier: 0,
                        }),
                    }))
                    .await
                    .expect("acknowledge worker");
            };
            let (attached, ()) = tokio::join!(worker.attach(transport), answer);
            attached.expect("attach worker");
            let (hub, pump, _notices) =
                super::RelayHub::new(worker, ":memory:").expect("audit hub");
            hub.gate.enable(None, Arc::new(Locked));
            assert!(hub.gate.is_locked());
            let channel = web_sys::MessageChannel::new().expect("audit channel");
            hub.attach(crate::MessageTransport::<web_sys::MessagePort>::new(
                channel.port1(),
            ));
            let mut tab = crate::MessageTransport::<web_sys::MessagePort>::new(channel.port2());
            let observation = async {
                tab.send_control(ControlMessage::Handshake(
                    Handshake::new(PROTOCOL_VERSION, "locked-audit")
                        .with_major(Major::new(1).expect("major")),
                ))
                .await
                .expect("tab handshake");
                while !matches!(
                    tab.recv()
                        .await
                        .expect("tab frame")
                        .expect("tab remains open"),
                    IncomingFrame::Control(ControlMessage::HandshakeAck(_))
                ) {}
                tab.send_control(ControlMessage::CourierAuditRequest(CourierAuditRequest {
                    request_id: "locked-receipt".to_owned(),
                    author: [7; 32],
                    seqs: vec![91],
                    remaining_ms: 5_000,
                }))
                .await
                .expect("observe receipt");
                let request = loop {
                    if let IncomingFrame::Control(ControlMessage::CourierAuditRequest(request)) =
                        server
                            .recv()
                            .await
                            .expect("audit request")
                            .expect("upstream remains open")
                    {
                        break request;
                    }
                };
                assert_eq!(request.author, [7; 32]);
                assert_eq!(request.seqs, vec![91]);
                server
                    .send_control(ControlMessage::CourierAuditAnswer(CourierAuditAnswer {
                        request_id: request.request_id,
                        outcome: CourierAuditOutcome::Confirmed,
                    }))
                    .await
                    .expect("answer receipt");
                loop {
                    if let IncomingFrame::Control(ControlMessage::CourierAuditAnswer(answer)) = tab
                        .recv()
                        .await
                        .expect("audit answer")
                        .expect("tab remains open")
                    {
                        assert_eq!(answer.request_id, "locked-receipt");
                        assert_eq!(answer.outcome, CourierAuditOutcome::Confirmed);
                        break;
                    }
                }
                assert!(hub.gate.is_locked());
            };
            tokio::select! {
                result = pump => panic!("hub ended before locked-receipt {result:?}"),
                () = observation => {}
            }
        };
        tokio::select! {
            () = proof => {}
            () = crate::workers::helpers::sleep_ms(8_000) => panic!("locked-receipt exceeded its bound"),
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "keeps the durable worker, gate and secret-store lifetimes in one scope"
    )]
    #[wasm_bindgen_test]
    async fn a_locked_expiry_defers_its_secret_save_until_the_prompt_is_approved() {
        use base64::Engine as _;
        use connetto_client::share_keys::{ShareKeyFuture, ShareKeySet, ShareKeyStore};
        use connetto_client::{
            ClientBuilder, ClientError, ContentPlace, Custody, Gate, GateAskFuture, GateAskOutcome,
            GateMechanism, Grant, HeldCredential, Located, ReplicaKey, ReplicaPlace, SyncSchema,
        };
        use connetto_core::auth::CapabilitySubject;
        use connetto_core::messages::{
            ControlMessage, HandshakeAck, ShareKeysReplaced, WriterGrant,
        };
        use connetto_core::traits::{ReplicaKeyStore, Transport};
        use connetto_core::{Cursor, IncomingFrame, LoopbackTransport, SchemaBundle, loopback};
        use parking_lot::Mutex;
        use std::cell::RefCell;
        use std::rc::Rc;
        use std::sync::Arc;

        struct At(String);
        impl ReplicaPlace for At {
            fn locate(&self, name: &str) -> Result<Located, ClientError> {
                Ok(Located::new(
                    name,
                    self.0.clone(),
                    false,
                    ContentPlace::InMemory,
                ))
            }
        }
        struct Holding(ReplicaKey);
        impl ReplicaKeyStore for Holding {
            type Error = ClientError;
            fn load(
                &self,
                _name: &str,
            ) -> impl Future<Output = Result<Option<ReplicaKey>, ClientError>> {
                core::future::ready(Ok(Some(self.0.clone())))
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
        #[derive(Clone, Default)]
        struct Recording(Rc<RefCell<Vec<ShareKeySet>>>);
        impl ShareKeyStore for Recording {
            type Error = ClientError;
            fn load<'a>(
                &'a self,
                _record: &'a str,
            ) -> ShareKeyFuture<'a, Option<ShareKeySet>, ClientError> {
                Box::pin(async { Ok(None) })
            }
            fn save<'a>(
                &'a self,
                _record: &'a str,
                set: &'a ShareKeySet,
            ) -> ShareKeyFuture<'a, (), ClientError> {
                Box::pin(async move {
                    self.0.borrow_mut().push(set.clone());
                    Ok(())
                })
            }
            fn clear<'a>(&'a self, _record: &'a str) -> ShareKeyFuture<'a, (), ClientError> {
                Box::pin(async { Ok(()) })
            }
            fn protection(&self) -> Custody {
                Custody::Ephemeral
            }
        }
        struct Prompt(Mutex<Option<futures_channel::oneshot::Receiver<GateAskOutcome>>>);
        impl GateMechanism for Prompt {
            fn lock(&self) {}
            fn ask(&self) -> GateAskFuture {
                let reply = self.0.lock().take().expect("one correlated prompt");
                Box::pin(async move {
                    tokio::select! {
                        outcome = reply => outcome.expect("the prompt remains owned"),
                        () = crate::workers::helpers::sleep_ms(12_000) => GateAskOutcome::Dismissed,
                    }
                })
            }
        }
        async fn bounded<T>(future: impl Future<Output = T>) -> T {
            tokio::select! {
                value = future => value,
                () = crate::workers::helpers::sleep_ms(6_000) => panic!("gate deadline observation expired"),
            }
        }

        let storage = crate::storage::ReplicaStorage::install()
            .await
            .expect("install storage");
        let name = "share-key-gate-deadline.sqlite";
        storage.delete_db(name).expect("clear the fixture replica");
        storage
            .reserve(4)
            .await
            .expect("reserve the fixture replica");
        let schema = SyncSchema::new(
            SchemaBundle::new(
                "-- connetto:major 1",
                "",
                connetto_core::ReplicaCopy::new(
                    DDL,
                    Vec::<(String, String)>::new(),
                    Vec::<String>::new(),
                ),
                None::<&str>,
            )
            .expect("the source declares major 1"),
        );
        let version = schema.version();
        let store = Recording::default();
        // Opened with no key, so loading the durable set at open cannot drop
        // one that expired during a slow setup.
        let mut worker = ClientBuilder::new(schema, || async {
            Err::<LoopbackTransport, _>("no redial")
        })
        .with_share_keys(Vec::<(Grant, CapabilitySubject)>::new())
        .signed_in(
            HeldCredential::new(Grant::new(format!("user:{}", user("gate"))), &user("gate"))
                .expect("identity"),
        )
        .durable(
            At(storage.db_url(name)),
            Holding(ReplicaKey::from_bytes([0x47; ReplicaKey::LEN])),
            store.clone(),
        )
        .with_gate(Gate::off())
        .open_driven()
        .await
        .expect("open the durable worker");
        let (transport, mut server) = loopback();
        let answer = async {
            let hello = bounded(server.recv()).await.expect("read the handshake");
            assert!(matches!(
                hello,
                Some(IncomingFrame::Control(ControlMessage::Handshake(_)))
            ));
            server
                .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                    connection_id: "gate-deadline".to_owned(),
                    session_token: "gate-deadline".to_owned(),
                    resume_token: "gate-deadline".to_owned(),
                    current_cursor: Cursor::new(Vec::new()),
                    schema_version: Some(version),
                    sunset_at_secs: None,
                    courier: false,
                    push: false,
                    durable: false,
                    initial_credits: 64,
                    writer: Some(WriterGrant {
                        number: 7,
                        frontier: 0,
                    }),
                }))
                .await
                .expect("answer the handshake");
        };
        let (attached, ()) = tokio::join!(worker.attach(transport), answer);
        attached.expect("attach the worker");
        // Only the hub's pump expires a key added now, and the pump first runs
        // with the gate already locked, however long the setup took.
        let expiry = (js_sys::Date::now() / 1000.0).floor() + 3.0;
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(format!("{{\"exp\":{expiry:.0}}}"));
        worker
            .add_share_key(
                &Grant::new(format!("header.{payload}.signature")),
                &CapabilitySubject::new(connetto_core::test_support::share_link("gate-subject")),
            )
            .await
            .expect("hold the expiring key");
        store.0.borrow_mut().clear();
        let (hub, pump, _notices) = super::RelayHub::new(worker, ":memory:").expect("open the hub");
        let (approve, reply) = futures_channel::oneshot::channel();
        hub.gate
            .enable(None, Arc::new(Prompt(Mutex::new(Some(reply)))));
        assert!(hub.gate.unlock());
        {
            tokio::pin!(pump);
            let observation = async {
                // The added key's replacement comes first unless the key had
                // already expired when the pump ran, so each is settled until
                // the one dropping it.
                loop {
                    let frame = bounded(server.recv())
                        .await
                        .expect("read the expiry replacement");
                    let Some(IncomingFrame::Control(ControlMessage::ReplaceShareKeys(request))) =
                        frame
                    else {
                        panic!("expiry sends its correlated replacement");
                    };
                    let expired = request.keys.is_empty();
                    if expired {
                        assert!(
                            store.0.borrow().is_empty(),
                            "a locked gate defers secret writes"
                        );
                    }
                    server
                        .send_control(ControlMessage::ShareKeysReplaced(ShareKeysReplaced {
                            request_id: request.request_id,
                        }))
                        .await
                        .expect("settle the replacement");
                    if expired {
                        break;
                    }
                }
                approve
                    .send(GateAskOutcome::Approved)
                    .expect("approve the held prompt");
                bounded(async {
                    while store.0.borrow().is_empty() {
                        crate::workers::helpers::sleep_ms(10).await;
                    }
                })
                .await;
                assert_eq!(
                    *store.0.borrow(),
                    vec![ShareKeySet::new(Vec::<(Grant, CapabilitySubject)>::new())],
                    "approval persists the reduced set exactly once",
                );
            };
            tokio::select! {
                result = &mut pump => panic!("the hub stopped before its gate observation: {result:?}"),
                () = observation => {}
            }
        }
        drop(hub);
        storage
            .delete_db(name)
            .expect("release the fixture replica");
    }

    #[wasm_bindgen_test]
    fn a_local_recovery_request_cannot_overtake_an_ordinary_event() {
        let mut deferred = std::collections::VecDeque::new();
        deferred.push_back(HubEvent::Kill(7));
        let (reply, _answer) = futures_channel::oneshot::channel();

        assert!(
            schedule_recovery_event(
                &mut deferred,
                HubEvent::Unsynced(reply),
                recovery_serves_idle
            )
            .is_none()
        );
        assert!(matches!(deferred.pop_front(), Some(HubEvent::Kill(7))));
        assert!(matches!(deferred.pop_front(), Some(HubEvent::Unsynced(_))));
    }

    #[wasm_bindgen_test]
    fn a_local_recovery_request_is_serviceable_at_the_queue_head() {
        let mut deferred = std::collections::VecDeque::new();
        let (reply, _answer) = futures_channel::oneshot::channel();

        assert!(matches!(
            schedule_recovery_event(
                &mut deferred,
                HubEvent::Unsynced(reply),
                recovery_serves_idle
            ),
            Some(HubEvent::Unsynced(_))
        ));
        assert!(deferred.is_empty());
    }

    /// Acknowledging a retirement only writes the replica, so it is served during recovery
    /// rather than queued behind an upstream that may never come back.
    #[wasm_bindgen_test]
    fn a_retirement_acknowledgement_is_serviceable_during_recovery() {
        let mut deferred = std::collections::VecDeque::new();
        let (reply, _answer) = futures_channel::oneshot::channel();

        assert!(matches!(
            schedule_recovery_event(
                &mut deferred,
                HubEvent::ForgetRetired(Vec::new(), reply),
                recovery_serves_idle,
            ),
            Some(HubEvent::ForgetRetired(_, _))
        ));
        assert!(deferred.is_empty());
    }

    /// Chapter 18's idle column (amended R69-F): every event that can be answered from
    /// local state is served where it arrives during idle recovery, including Frames. A
    /// tab mutation commits to durable pending and replays exactly once on attach under
    /// the R67 watermark, mirroring the native client's offline behaviour. The only events
    /// that wait for the upstream are those in `recovery_interrupts_attach` not in this
    /// predicate, because the attach phase owns the connection for replay.
    #[wasm_bindgen_test]
    fn a_frame_is_served_into_pending_during_idle_recovery() {
        use connetto_core::messages::{ControlMessage, Ping};
        use connetto_core::traits::IncomingFrame;
        use tokio::sync::mpsc::unbounded_channel;

        let mut deferred = std::collections::VecDeque::new();
        let (out, _out_rx) = unbounded_channel();
        assert!(
            matches!(
                schedule_recovery_event(
                    &mut deferred,
                    HubEvent::Attached(1, out),
                    recovery_serves_idle
                ),
                Some(HubEvent::Attached(_, _))
            ),
            "a tab attach writes hub state and is served"
        );
        assert!(matches!(
            schedule_recovery_event(&mut deferred, HubEvent::Gone(1), recovery_serves_idle),
            Some(HubEvent::Gone(1))
        ));
        assert!(matches!(
            schedule_recovery_event(&mut deferred, HubEvent::Kill(1), recovery_serves_idle),
            Some(HubEvent::Kill(1))
        ));
        // Frames are now served during idle recovery: a tab mutation that arrives while
        // the upstream is down commits to the replica and to _connetto_pending, then
        // replays exactly once when the upstream attaches, the same contract as native.
        assert!(
            matches!(
                schedule_recovery_event(
                    &mut deferred,
                    HubEvent::Frame(
                        1,
                        IncomingFrame::Control(ControlMessage::Ping(Ping { nonce: 1 })),
                    ),
                    recovery_serves_idle,
                ),
                Some(HubEvent::Frame(_, _))
            ),
            "a frame is served from local state during idle recovery"
        );
        assert_eq!(
            deferred.len(),
            0,
            "nothing is queued while the deque was empty"
        );
    }

    /// Chapter 09's worker hub table, attach column: a departure or a kill unsubscribes through the
    /// connection the attach owns, so it keeps its place instead of interrupting.
    #[wasm_bindgen_test]
    fn a_departure_does_not_interrupt_an_attach() {
        let mut deferred = std::collections::VecDeque::new();
        assert!(
            schedule_recovery_event(&mut deferred, HubEvent::Gone(1), recovery_interrupts_attach)
                .is_none()
        );
        let (reply, _answer) = futures_channel::oneshot::channel();
        assert!(
            schedule_recovery_event(
                &mut deferred,
                HubEvent::Unsynced(reply),
                recovery_interrupts_attach,
            )
            .is_none(),
            "and the request behind it keeps the arrival order"
        );
        assert_eq!(deferred.len(), 2);
    }

    /// A staged blob only writes hub state, and a resolve is answered from
    /// the replica or the chunk store, so both are served wherever they
    /// arrive. A resolve has a tab waiting on the answer, so it interrupts a
    /// replay. A stage waits on nobody and keeps its queue place.
    #[wasm_bindgen_test]
    fn internal_content_frames_follow_the_recovery_columns() {
        let stage = HubEvent::Internal(
            1,
            ContentFrame::Stage {
                file_id: [1; 32],
                mime: 0,
            },
            None,
        );
        let resolve = HubEvent::Internal(
            1,
            ContentFrame::Resolve {
                request_id: 7,
                file_id: [2; 32],
            },
            None,
        );
        assert!(
            recovery_serves_idle(&stage),
            "a stage writes hub state only"
        );
        assert!(
            recovery_serves_idle(&resolve),
            "a resolve never needs the server"
        );
        assert!(
            recovery_interrupts_attach(&resolve),
            "a tab waits on its resolve, so it overtakes a replay"
        );
        assert!(
            !recovery_interrupts_attach(&stage),
            "nothing waits on a stage, so it keeps its place"
        );
    }

    /// Pairing reads the declared identity straight out of the tab's
    /// changeset: every 32-byte blob an insert writes or an update names in
    /// its new values. Old images name nothing, and a delete writes nothing.
    #[wasm_bindgen_test]
    fn a_changeset_names_its_thirty_two_byte_blobs() {
        let mut conn = SqliteConnection::establish(":memory:").expect("open");
        conn.batch_execute(
            "CREATE TABLE photos (id INTEGER PRIMARY KEY, content_id BLOB NOT NULL)",
        )
        .expect("schema");
        let mut session = conn.create_session().expect("session");
        session.attach_all().expect("attach");
        conn.batch_execute("INSERT INTO photos VALUES (1, x'000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f')")
            .expect("insert");
        let changeset = session.changeset().expect("changeset");
        assert_eq!(
            changeset_blob_values(&changeset),
            vec![FileId::from_bytes([
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
                0x1c, 0x1d, 0x1e, 0x1f
            ])],
            "an insert names its content"
        );

        conn.batch_execute("UPDATE photos SET content_id = x'202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f' WHERE id = 1")
            .expect("update");
        let changeset = session.changeset().expect("changeset");
        let named = changeset_blob_values(&changeset);
        assert!(
            named.contains(&FileId::from_bytes([
                0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
                0x2e, 0x2f, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b,
                0x3c, 0x3d, 0x3e, 0x3f
            ])),
            "an update names its new content, got {named:?}"
        );
        assert!(
            !named.contains(&FileId::from_bytes([
                0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
                0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
                0x1c, 0x1d, 0x1e, 0x1f
            ])),
            "the old image a column sheds names nothing, got {named:?}"
        );

        conn.batch_execute("DELETE FROM photos WHERE id = 1")
            .expect("delete");
        let changeset = session.changeset().expect("changeset");
        assert!(
            changeset_blob_values(&changeset).is_empty(),
            "a delete writes no content and stages nothing"
        );
    }

    /// Thirty-one bytes is data, not an identity, and a blob value longer
    /// than a hash is nobody's file.
    #[wasm_bindgen_test]
    fn only_a_thirty_two_byte_blob_names_a_file() {
        let mut conn = SqliteConnection::establish(":memory:").expect("open");
        conn.batch_execute(
            "CREATE TABLE photos (id INTEGER PRIMARY KEY, content_id BLOB NOT NULL)",
        )
        .expect("schema");
        let mut session = conn.create_session().expect("session");
        session.attach_all().expect("attach");
        conn.batch_execute("INSERT INTO photos VALUES (1, x'010203')")
            .expect("short blob");
        let changeset = session.changeset().expect("changeset");
        assert!(
            changeset_blob_values(&changeset).is_empty(),
            "a short blob is not an identity"
        );
        assert!(
            changeset_blob_values(b"not even a changeset").is_empty(),
            "undecodable bytes name nothing"
        );
    }

    /// Chapter 18's job table: the walk owes a turn through the retry sleep and the
    /// connect, where the connection is idle.
    #[wasm_bindgen_test]
    fn the_walk_owes_a_turn_while_the_connection_is_idle() {
        use connetto_file_core::FileId;

        let settled = super::WalkState::default();
        assert!(
            !super::walk_owes(&settled),
            "a settled walk asks for no turn"
        );
        let mut owing = super::WalkState::default();
        owing.unverified.push_back(FileId::from_bytes([1; 32]));
        assert!(super::walk_owes(&owing), "a queued file owes a turn");
        let mut swept = super::WalkState {
            unswept: true,
            ..super::WalkState::default()
        };
        assert!(super::walk_owes(&swept), "an owed sweep owes a turn");
        swept.sweep_waiting = true;
        assert!(
            !super::walk_owes(&swept),
            "and a sweep waiting for the retry timer does not"
        );
    }

    /// A database holding `drafts` with one row, in memory.
    fn seeded(body: &str) -> SqliteConnection {
        let mut conn = SqliteConnection::establish(":memory:").expect("open");
        conn.batch_execute(DDL).expect("schema");
        conn.batch_execute(&format!("INSERT INTO drafts VALUES (1, '{body}')"))
            .expect("seed");
        conn
    }

    fn body(conn: &mut SqliteConnection) -> Option<String> {
        #[derive(diesel::QueryableByName)]
        struct Row {
            #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::Text>)]
            body: Option<String>,
        }
        diesel::sql_query("SELECT body FROM drafts WHERE id = 1")
            .load::<Row>(conn)
            .expect("read")
            .into_iter()
            .next()
            .and_then(|row| row.body)
    }

    /// R18: the generic snapshot's scratch database still attaches, even though
    /// the replica connection refuses every attach at rest.
    ///
    /// The hub's own meta database is covered by the `logout_refusal` suite,
    /// which builds a real hub. This one is the mid-session attach, which no
    /// suite reaches through a tab.
    #[wasm_bindgen_test]
    fn the_snapshot_scratch_database_attaches_through_a_window() {
        let mut conn = seeded("under lockdown");
        connetto_client::harden::harden_replica_connection(&mut conn, 0).expect("harden");
        assert_eq!(
            conn.get_limit(diesel::sqlite::SqliteLimit::Attached),
            0,
            "nothing is attached, so nothing may be"
        );

        let mut blank = super::BlankState::default();
        let tables: std::collections::HashSet<String> =
            core::iter::once("drafts".to_owned()).collect();
        let patchset = super::snapshot_patchset(&mut conn, super::MAIN_SCHEMA, &tables, &mut blank)
            .expect("the snapshot attaches its scratch database and diffs against it");
        assert!(
            !patchset.is_empty(),
            "the seeded row has to appear in the patchset"
        );
        assert_eq!(
            conn.get_limit(diesel::sqlite::SqliteLimit::Attached),
            1,
            "the ceiling followed the scratch attach and closed behind it"
        );
    }

    /// The hub's snapshot must see a policy-split table: the logical name is
    /// a view, the rows live under the backing table, and the served patchset
    /// has to come back under the logical name. This served an empty snapshot
    /// silently before the worker's map was threaded through.
    #[wasm_bindgen_test]
    fn a_split_table_snapshot_reads_the_backing_table_and_speaks_logically() {
        let mut conn = SqliteConnection::establish(":memory:").expect("open");
        conn.batch_execute(
            "CREATE TABLE orders_rls (id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL);
             CREATE VIEW orders AS SELECT id, owner_id FROM orders_rls;
             INSERT INTO orders_rls VALUES (7, 'alice');",
        )
        .expect("split schema");
        let map =
            connetto_client::PolicyTables::from_translation([("orders", "orders_rls")], ["orders"]);
        let tables: std::collections::HashSet<String> =
            core::iter::once("orders".to_owned()).collect();
        let mut blank = super::BlankState::default();
        let patchset =
            super::synced_snapshot(&mut conn, super::MAIN_SCHEMA, &map, &tables, &mut blank)
                .expect("snapshot");
        assert!(
            !patchset.is_empty(),
            "the seeded backing-table row has to appear in the patchset"
        );
        let sqlite_diff_rs::ParsedDiffSet::Patchset(set) =
            sqlite_diff_rs::ParsedDiffSet::parse(&patchset).expect("parse")
        else {
            panic!("a session patchset parses as a patchset");
        };
        let names: Vec<String> = set.iter().map(|op| op.table().name().clone()).collect();
        assert_eq!(names, ["orders"], "one insert, under the logical name");
    }

    /// One cell of a decoded snapshot row.
    type Cell = sqlite_diff_rs::Value<String, Vec<u8>>;

    /// The private table of the shared-store fixture.
    const SHARED_FIXTURE_ORDERS: &str = "CREATE TABLE orders (id INTEGER PRIMARY KEY, label TEXT)";

    /// The reader the layout recreates on every open, a TEMP view over the
    /// split shared table's backing table in the attached store.
    const SHARED_FIXTURE_TEMP: &str =
        "CREATE TEMP VIEW public AS SELECT id, owner_id FROM connetto_shared.public_rls";

    /// The shared-file side of the shared-store fixture.
    const SHARED_FIXTURE_SHARED: &str = "CREATE TABLE connetto_shared.entries (id INTEGER PRIMARY KEY, author TEXT); \
         CREATE TABLE connetto_shared.public_rls (id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL)";

    /// The shared-store fixture bundle, whose main layout keeps the shared
    /// tables as ordinary tables for a relay tab's mirror.
    fn shared_bundle() -> connetto_core::schema::SchemaBundle {
        connetto_core::schema::SchemaBundle::new(
            "-- connetto:major 1",
            "",
            connetto_core::ReplicaCopy::new(
                "CREATE TABLE orders (id INTEGER PRIMARY KEY, label TEXT); \
         CREATE TABLE entries (id INTEGER PRIMARY KEY, author TEXT); \
         CREATE TABLE public_rls (id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL); \
         CREATE VIEW public AS SELECT id, owner_id FROM public_rls;",
                [("public", "public_rls")],
                ["public"],
            )
            .with_shared_tables(["entries", "public"])
            .with_shared_layout(connetto_core::schema::SharedLayout::new(
                format!("{SHARED_FIXTURE_ORDERS}; {SHARED_FIXTURE_TEMP}; {SHARED_FIXTURE_SHARED}"),
                format!("{SHARED_FIXTURE_ORDERS}; {SHARED_FIXTURE_TEMP}"),
                format!("{SHARED_FIXTURE_SHARED}; {SHARED_FIXTURE_TEMP}"),
                SHARED_FIXTURE_TEMP,
            )),
            None::<&str>,
        )
        .expect("the fixture declares its major")
    }

    /// An offline signed-in worker over the shared-store fixture, the shared
    /// store enabled when `shared`.
    fn shared_worker(
        shared: bool,
    ) -> connetto_client::ConnettoConnection<connetto_core::test_support::FakeTransport> {
        let schema = connetto_client::SyncSchema::new(shared_bundle()).with_shared_store(shared);
        connetto_client::ClientBuilder::new(schema, || async {
            Err::<connetto_core::test_support::FakeTransport, _>("offline")
        })
        .signed_in(
            connetto_client::HeldCredential::new(
                connetto_client::Grant::new(format!("user:{}", user("token"))),
                &user("token"),
            )
            .expect("a string identity serializes"),
        )
        .open_driven()
        .expect("the worker opens offline")
    }

    /// The rows a late tab reads for `query` through the hub's tab path, the
    /// snapshot payloads decoded.
    async fn late_tab_rows(
        worker: &mut connetto_client::ConnettoConnection<
            connetto_core::test_support::FakeTransport,
        >,
        query: &str,
    ) -> Vec<(String, Vec<Cell>)> {
        use connetto_core::messages::{BulkMessage, ControlMessage, Subscribe, SubscriptionSpec};
        use std::collections::{HashMap, VecDeque};
        use tokio::sync::mpsc::unbounded_channel;

        let (out_tx, mut out_rx) = unbounded_channel();
        let mut tab = super::TabState {
            out: out_tx,
            handshaken: true,
            audit_closed: false,
            subs: Vec::new(),
            pending_write: None,
            client_id: None,
            applied_watermark: None,
            local_watermark: None,
            credits: super::INITIAL_CREDITS,
            pending: VecDeque::new(),
            staged: VecDeque::new(),
        };
        let mut blank = super::BlankState::default();
        let local: std::collections::HashSet<String> = std::collections::HashSet::new();
        let spec = SubscriptionSpec::new(query);
        let subscribe = Subscribe {
            sub_id: "s1".to_owned(),
            spec,
            snapshot_complete: false,
        };
        match super::handle_tab_subscribe(
            worker,
            &mut HashMap::new(),
            &mut blank,
            &local,
            &HashMap::new(),
            &mut tab,
            1,
            subscribe,
        )
        .await
        {
            Ok(()) => {}
            Err(super::TabFault::Close(detail)) => {
                panic!("the hub closed the tab: {detail}")
            }
            Err(super::TabFault::Hub(err)) => panic!("the hub failed: {err}"),
            Err(super::TabFault::Refuse(reason)) => {
                panic!("the hub refused the tab with {reason:?}")
            }
        }
        let mut rows = Vec::new();
        loop {
            let frame = out_rx
                .try_recv()
                .expect("the snapshot frame reaches the tab");
            match frame {
                super::TabOut::Control(ControlMessage::SnapshotBegin(begin)) => {
                    assert_eq!(begin.sub_id, "s1", "the snapshot belongs to the sub");
                }
                super::TabOut::Bulk(BulkMessage::SnapshotPatch(patch)) => {
                    assert_eq!(patch.sub_id, "s1", "the patch belongs to the sub");
                    let bytes = zstd::decode_all(patch.patchset_zstd.as_slice())
                        .expect("the payload decompresses");
                    let sqlite_diff_rs::ParsedDiffSet::Patchset(set) =
                        sqlite_diff_rs::ParsedDiffSet::parse(&bytes).expect("the payload parses")
                    else {
                        panic!("a snapshot travels as a patchset");
                    };
                    for op in set.iter() {
                        let sqlite_diff_rs::PatchsetOp::Insert { table, values, .. } = op else {
                            panic!("a snapshot holds inserts only");
                        };
                        rows.push((table.name().to_owned(), values.to_vec()));
                    }
                }
                super::TabOut::Control(ControlMessage::SnapshotEnd(_)) => break,
                _ => panic!("an unexpected frame precedes the snapshot end"),
            }
        }
        rows
    }

    /// The rendered form of a cell, for row comparison.
    fn cell_key(cell: &Cell) -> String {
        match cell {
            Cell::Null => "null".to_owned(),
            Cell::Integer(number) => format!("int:{number}"),
            Cell::Real(number) => format!("real:{number}"),
            Cell::Text(text) => format!("text:{text}"),
            Cell::Blob(bytes) => format!("blob:{}", bytes.len()),
        }
    }

    /// The fixture's rows grouped by table, rendered.
    fn fixture_rows() -> std::collections::BTreeMap<String, Vec<Vec<String>>> {
        let mut map = std::collections::BTreeMap::new();
        map.insert(
            "orders".to_owned(),
            vec![vec!["int:1".to_owned(), "text:bob".to_owned()]],
        );
        map.insert(
            "entries".to_owned(),
            vec![
                vec!["int:1".to_owned(), "text:alice".to_owned()],
                vec!["int:2".to_owned(), "text:bob".to_owned()],
            ],
        );
        map.insert(
            "public".to_owned(),
            vec![vec!["int:7".to_owned(), "text:alice".to_owned()]],
        );
        map
    }

    /// `rows` grouped by table and rendered, so the assert ignores payload
    /// and row order.
    fn rows_by_table(
        rows: Vec<(String, Vec<Cell>)>,
    ) -> std::collections::BTreeMap<String, Vec<Vec<String>>> {
        let mut map: std::collections::BTreeMap<String, Vec<Vec<String>>> =
            std::collections::BTreeMap::new();
        for (table, values) in rows {
            map.entry(table)
                .or_default()
                .push(values.iter().map(cell_key).collect());
        }
        for rows in map.values_mut() {
            rows.sort();
        }
        map
    }

    /// A late tab that reads private and shared tables in one query gets both
    /// tiers' rows, the shared rows from the store and not from the replica.
    #[wasm_bindgen_test]
    async fn a_late_tab_snapshot_covers_private_and_shared_tables() {
        let mut worker = shared_worker(true);
        worker
            .conn()
            .batch_execute(
                "INSERT INTO orders VALUES (1, 'bob');
                 INSERT INTO connetto_shared.entries VALUES (1, 'alice'), (2, 'bob');
                 INSERT INTO connetto_shared.public_rls VALUES (7, 'alice');",
            )
            .expect("seed the tiers");
        let rows = late_tab_rows(
            &mut worker,
            "SELECT o.label, e.author FROM orders o JOIN entries e ON o.id = e.id",
        )
        .await;
        let mut expected = fixture_rows();
        expected.remove("public");
        assert_eq!(
            rows_by_table(rows),
            expected,
            "the join's private and shared tables both arrive, under logical names"
        );
    }

    /// A late tab reading only shared tables gets the store's rows and nothing
    /// from the worker's own replica.
    #[wasm_bindgen_test]
    async fn a_shared_only_snapshot_serves_nothing_from_the_replica() {
        let mut worker = shared_worker(true);
        worker
            .conn()
            .batch_execute(
                "INSERT INTO orders VALUES (1, 'bob');
                 INSERT INTO connetto_shared.entries VALUES (1, 'alice'), (2, 'bob');",
            )
            .expect("seed the tiers");
        let rows = late_tab_rows(&mut worker, "SELECT id, author FROM entries").await;
        let mut expected = fixture_rows();
        expected.remove("orders");
        expected.remove("public");
        assert_eq!(
            rows_by_table(rows),
            expected,
            "the shared rows arrive and the private rows stay behind"
        );
    }

    /// A late tab reading a policy-split shared table gets its rows under the
    /// logical name, the physical backing table staying out of the payload.
    #[wasm_bindgen_test]
    async fn a_split_shared_table_snapshot_reads_the_store_and_speaks_logically() {
        let mut worker = shared_worker(true);
        worker
            .conn()
            .batch_execute("INSERT INTO connetto_shared.public_rls VALUES (7, 'alice');")
            .expect("seed the store");
        let rows = late_tab_rows(&mut worker, "SELECT id, owner_id FROM public").await;
        let mut expected = fixture_rows();
        expected.remove("orders");
        expected.remove("entries");
        assert_eq!(
            rows_by_table(rows),
            expected,
            "one insert, under the logical name"
        );
    }

    /// A worker over a shared `coded` the trigger on `actions` derives writes
    /// into, laid out as the translator lays an overlaid shared table.
    fn overlaid_worker()
    -> connetto_client::ConnettoConnection<connetto_core::test_support::FakeTransport> {
        const MAIN: &str = "CREATE TABLE actions (id INTEGER PRIMARY KEY); \
             CREATE TABLE coded_pg2sqlite_overlay (id INTEGER PRIMARY KEY, label TEXT, \
                 pg2sqlite_tombstone INTEGER NOT NULL DEFAULT 0)";
        const SHARED: &str = "CREATE TABLE connetto_shared.coded_pg2sqlite_shared \
             (id INTEGER PRIMARY KEY, label TEXT)";
        const TEMP: &str = "CREATE TEMP TABLE coded_pg2sqlite_shared_write (id INTEGER PRIMARY KEY); \
             CREATE TEMP VIEW coded AS \
                 SELECT id, label FROM coded_pg2sqlite_overlay WHERE pg2sqlite_tombstone = 0 \
                 UNION ALL SELECT id, label FROM coded_pg2sqlite_shared WHERE NOT EXISTS \
                 (SELECT 1 FROM coded_pg2sqlite_overlay \
                  WHERE coded_pg2sqlite_overlay.id = coded_pg2sqlite_shared.id); \
             CREATE TEMP TRIGGER coded_insert INSTEAD OF INSERT ON coded BEGIN \
                 INSERT INTO coded_pg2sqlite_overlay VALUES (NEW.id, NEW.label, 0); END; \
             CREATE TEMP TRIGGER coded_update INSTEAD OF UPDATE ON coded BEGIN \
                 INSERT OR REPLACE INTO coded_pg2sqlite_overlay VALUES (NEW.id, NEW.label, 0); END; \
             CREATE TEMP TRIGGER coded_delete INSTEAD OF DELETE ON coded BEGIN \
                 INSERT OR REPLACE INTO coded_pg2sqlite_overlay VALUES (OLD.id, OLD.label, 1); END; \
             CREATE TEMP TRIGGER actions_derive AFTER INSERT ON main.actions \
             WHEN NOT connetto_write_exempt() BEGIN \
                 SELECT connetto_derived_write(1); \
                 INSERT INTO coded VALUES (NEW.id + 100, 'derived'); \
                 UPDATE coded SET label = 'changed' WHERE id = 2; \
                 DELETE FROM coded WHERE id = 3; \
                 SELECT connetto_derived_write(-1); END";
        let bundle = connetto_core::schema::SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                "CREATE TABLE actions (id INTEGER PRIMARY KEY); \
                 CREATE TABLE coded (id INTEGER PRIMARY KEY, label TEXT);",
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            )
            .with_shared_tables(["coded"])
            .with_shared_layout(
                connetto_core::schema::SharedLayout::new(
                    format!("{MAIN}; {SHARED}; {TEMP};"),
                    format!("{MAIN}; {TEMP};"),
                    format!("{SHARED}; {TEMP};"),
                    format!("{TEMP};"),
                )
                .with_overlays([connetto_core::schema::SharedOverlay::new(
                    "coded",
                    "coded_pg2sqlite_shared",
                    "coded_pg2sqlite_overlay",
                    "coded_pg2sqlite_shared_write",
                )]),
            ),
            None::<&str>,
        )
        .expect("the fixture declares its major");
        connetto_client::ClientBuilder::new(
            connetto_client::SyncSchema::new(bundle).with_shared_store(true),
            || async { Err::<connetto_core::test_support::FakeTransport, _>("offline") },
        )
        .signed_in(
            connetto_client::HeldCredential::new(
                connetto_client::Grant::new(format!("user:{}", user("token"))),
                &user("token"),
            )
            .expect("a string identity serializes"),
        )
        .open_driven()
        .expect("the worker opens offline")
    }

    /// A late tab reads a shared table as the account's own queries do, with
    /// the rows its unsettled writes inserted, changed and deleted.
    #[wasm_bindgen_test]
    async fn a_shared_table_snapshot_holds_what_the_account_derived() {
        let mut worker = overlaid_worker();
        worker
            .conn()
            .batch_execute(
                "INSERT INTO connetto_shared.coded_pg2sqlite_shared \
                     VALUES (1, 'one'), (2, 'two'), (3, 'three');",
            )
            .expect("seed the store");
        worker
            .conn()
            .batch_execute("INSERT INTO actions VALUES (1);")
            .expect("derive the overlay");
        let rows = late_tab_rows(&mut worker, "SELECT * FROM coded").await;
        assert_eq!(
            rows_by_table(rows),
            [(
                "coded".to_owned(),
                vec![
                    vec!["int:1".to_owned(), "text:one".to_owned()],
                    vec!["int:101".to_owned(), "text:derived".to_owned()],
                    vec!["int:2".to_owned(), "text:changed".to_owned()],
                ]
            )]
            .into(),
            "the late tab reads the account's merged rows"
        );
    }

    async fn subscribe_tab(
        worker: &mut connetto_client::ConnettoConnection<
            connetto_core::test_support::FakeTransport,
        >,
        state: &mut super::HubState,
        id: u64,
    ) -> tokio::sync::mpsc::UnboundedReceiver<super::TabOut> {
        let (out, frames) = tokio::sync::mpsc::unbounded_channel();
        super::attach_tab(state, id, out);
        let tab = state.tabs.get_mut(&id).expect("the tab just attached");
        tab.handshaken = true;
        tab.client_id = Some(rosetta_uuid::Uuid::new_v4());
        for table in ["actions", "coded"] {
            let served = super::handle_tab_subscribe(
                worker,
                &mut state.agg_routes,
                &mut state.blank,
                &state.local_tables,
                &std::collections::HashMap::new(),
                tab,
                id,
                connetto_core::messages::Subscribe {
                    sub_id: table.to_owned(),
                    spec: connetto_core::messages::SubscriptionSpec::new(format!(
                        "SELECT * FROM {table}"
                    )),
                    snapshot_complete: false,
                },
            )
            .await;
            assert!(served.is_ok(), "the hub serves {table}");
        }
        frames
    }

    /// Apply the queued frames to `held`, a tab's rows by table and key, and
    /// return every key a frame inserted.
    fn replay_tab(
        frames: &mut tokio::sync::mpsc::UnboundedReceiver<super::TabOut>,
        held: &mut std::collections::BTreeMap<(String, String), Vec<String>>,
    ) -> Vec<String> {
        use connetto_core::messages::{BulkMessage, ControlMessage};
        use sqlite_diff_rs::PatchsetOp;

        let mut inserted = Vec::new();
        while let Ok(frame) = frames.try_recv() {
            let payload = match frame {
                super::TabOut::Control(ControlMessage::FullResyncRequired(resync)) => {
                    held.retain(|(table, _), _| *table != resync.sub_id);
                    continue;
                }
                super::TabOut::Bulk(BulkMessage::SnapshotPatch(patch)) => patch.patchset_zstd,
                super::TabOut::Bulk(BulkMessage::LivePatch(patch)) => patch.patchset_zstd,
                _ => continue,
            };
            let bytes = zstd::decode_all(payload.as_slice()).expect("the payload decompresses");
            let sqlite_diff_rs::ParsedDiffSet::Patchset(set) =
                sqlite_diff_rs::ParsedDiffSet::parse(&bytes).expect("the payload parses")
            else {
                panic!("rows travel as a patchset");
            };
            for op in set.iter() {
                let key = cell_key(&op.primary_key()[0]);
                let row = (op.table().name().clone(), key.clone());
                match op {
                    PatchsetOp::Insert { values, .. } => {
                        held.insert(row, values.iter().map(cell_key).collect());
                        inserted.push(key);
                    }
                    PatchsetOp::Update { entries, .. } => {
                        if let Some(cells) = held.get_mut(&row) {
                            for (cell, ((), new)) in cells.iter_mut().zip(entries) {
                                if let Some(new) = new {
                                    *cell = cell_key(new);
                                }
                            }
                        }
                    }
                    PatchsetOp::Delete { .. } => {
                        held.remove(&row);
                    }
                }
            }
        }
        inserted
    }

    /// The server's answer to the write [`overlaid_worker`] derives from, with
    /// the row it derived under key 555.
    fn rekeying_patch() -> Vec<u8> {
        let mut server = SqliteConnection::establish(":memory:").expect("open");
        server
            .batch_execute(
                "CREATE TABLE actions (id INTEGER PRIMARY KEY); \
                 CREATE TABLE coded (id INTEGER PRIMARY KEY, label TEXT); \
                 INSERT INTO coded VALUES (1, 'one'), (2, 'two'), (3, 'three');",
            )
            .expect("the server's rows");
        let mut session = server.create_session().expect("session");
        session.attach_all().expect("attach");
        server
            .batch_execute(
                "INSERT INTO actions VALUES (1); \
                 INSERT INTO coded VALUES (555, 'derived'); \
                 UPDATE coded SET label = 'changed' WHERE id = 2; \
                 DELETE FROM coded WHERE id = 3;",
            )
            .expect("the server's write");
        zstd::encode_all(session.patchset().expect("patchset").as_slice(), 0).expect("compress")
    }

    /// An [`overlaid_worker`] with a seeded store, set up to serve a hub.
    async fn overlaid_hub_worker()
    -> connetto_client::ConnettoConnection<connetto_core::test_support::FakeTransport> {
        let mut worker = overlaid_worker();
        worker.track_relay_notices();
        connetto_client::harden::attach_in_window(
            worker.conn(),
            ":memory:",
            super::HUB_SCHEMA,
            connetto_client::harden::AttachPermits::CreateAndWrite,
        )
        .expect("attach the hub metadata");
        worker
            .conn()
            .batch_execute(super::HUB_META_DDL)
            .expect("the tab watermark");
        // Seeded as bookkeeping, since a refusal would undo a recorded write.
        worker
            .transact_with_bookkeeping(
                |conn| {
                    conn.batch_execute(
                        "INSERT INTO connetto_shared.coded_pg2sqlite_shared \
                             VALUES (1, 'one'), (2, 'two'), (3, 'three');",
                    )
                },
                |_| Ok::<_, diesel::result::Error>(()),
            )
            .expect("seed the store");
        for table in ["actions", "coded"] {
            worker
                .subscribe_spec(
                    table,
                    connetto_core::messages::SubscriptionSpec::new(format!(
                        "SELECT * FROM {table}"
                    )),
                )
                .await
                .expect("worker subscription");
        }
        worker
    }

    /// The changeset of a tab inserting the first action.
    fn action_changeset() -> Vec<u8> {
        let mut mirror = SqliteConnection::establish(":memory:").expect("open");
        mirror
            .batch_execute("CREATE TABLE actions (id INTEGER PRIMARY KEY)")
            .expect("the mirror schema");
        let mut session = mirror.create_session().expect("session");
        session.attach_all().expect("attach");
        mirror
            .batch_execute("INSERT INTO actions VALUES (1)")
            .expect("the tab's write");
        session.changeset().expect("changeset")
    }

    /// A tab write whose end the hub's lost connection never delivered ends
    /// at the next attach's frontier, so the tab drops what the write derived
    /// and the hub retires the write's route.
    #[wasm_bindgen_test]
    async fn an_attach_frontier_ends_a_tab_write_whose_end_was_lost() {
        use connetto_core::IncomingFrame;
        use connetto_core::messages::{ControlMessage, MutationApplied};
        use connetto_core::test_support::FakeTransport;

        let mut worker = overlaid_worker();
        worker.track_relay_notices();
        connetto_client::harden::attach_in_window(
            worker.conn(),
            ":memory:",
            super::HUB_SCHEMA,
            connetto_client::harden::AttachPermits::CreateAndWrite,
        )
        .expect("attach the hub metadata");
        worker
            .conn()
            .batch_execute(super::HUB_META_DDL)
            .expect("the tab watermark");
        let mut state = super::HubState::default();
        let mut author = subscribe_tab(&mut worker, &mut state, 1).await;
        let written = super::handle_synced_mutation(
            &mut worker,
            &mut state,
            1,
            1,
            &action_changeset(),
            Vec::new(),
            None,
            &mut super::WalkState::default(),
        )
        .await;
        assert!(written.is_ok(), "the hub takes the write");
        worker
            .attach(FakeTransport::accepting())
            .await
            .expect("first attach");
        for _ in 0..8 {
            if !worker.is_connected() {
                break;
            }
            let event = worker.pump_relay_step().await.expect("worker step");
            super::drain_relay_notices(&mut worker, &mut state).expect("route notices");
            if let Some(event) = event {
                super::handle_worker_event(&mut worker, &mut state, event).expect("route event");
            }
        }
        assert!(
            !worker.is_connected(),
            "the connection drops before the end"
        );
        while author.try_recv().is_ok() {}
        worker
            .attach(
                FakeTransport::accepting_then_delivering([IncomingFrame::Control(
                    ControlMessage::MutationApplied(MutationApplied { client_seq: 1 }),
                )])
                .with_frontier(1),
            )
            .await
            .expect("attach worker");
        super::drain_relay_notices(&mut worker, &mut state).expect("route notices");
        for _ in 0..8 {
            let event = worker.pump_relay_step().await.expect("worker step");
            let applied = matches!(
                event,
                Some(connetto_client::ClientEvent::MutationApplied { .. })
            );
            super::drain_relay_notices(&mut worker, &mut state).expect("route notices");
            if let Some(event) = event {
                super::handle_worker_event(&mut worker, &mut state, event).expect("route event");
            }
            if applied {
                break;
            }
        }
        let mut settlements = Vec::new();
        while let Ok(frame) = author.try_recv() {
            if let super::TabOut::Control(ControlMessage::WritesSettled(marker)) = frame {
                settlements.push((marker.through_seq, marker.kind));
            }
        }
        assert_eq!(
            settlements,
            [
                (1, super::SettlementKind::Ahead),
                (1, super::SettlementKind::End)
            ]
        );
        assert!(state.seq_map.is_empty(), "the ended write's route retires");
    }

    /// Route the worker's frames to the hub until the server refused the
    /// write or ended it.
    async fn route_until_refused_or_ended(
        worker: &mut connetto_client::ConnettoConnection<
            connetto_core::test_support::FakeTransport,
        >,
        state: &mut super::HubState,
    ) {
        for _ in 0..8 {
            let event = worker.pump_relay_step().await.expect("worker step");
            let notices = worker.take_relay_notices();
            let ended = notices.iter().any(|notice| {
                matches!(
                    notice,
                    connetto_client::RelayNotice::WritesSettled {
                        kind: super::SettlementKind::End,
                        ..
                    }
                )
            });
            for notice in notices {
                super::handle_relay_notice(state, notice);
            }
            super::drain_relay_notices(worker, state).expect("route notices");
            let rejected = matches!(
                event,
                Some(connetto_client::ClientEvent::MutationRejected { .. })
            );
            if let Some(event) = event {
                super::handle_worker_event(worker, state, event).expect("route event");
            }
            if rejected || ended {
                break;
            }
        }
    }

    /// A tab that subscribed while a write was unsettled loses the write's
    /// provisional rows when the server refuses it or derives them under
    /// another key, and a tab that subscribed before never holds them.
    #[wasm_bindgen_test]
    async fn no_tab_keeps_a_provisional_row_the_worker_dropped() {
        use connetto_core::IncomingFrame;
        use connetto_core::messages::{
            BulkMessage, ControlMessage, LivePatch, MutationReject, MutationRejectReason,
            WritesSettled,
        };
        use connetto_core::test_support::FakeTransport;

        let refused = vec![IncomingFrame::Control(ControlMessage::MutationReject(
            MutationReject {
                client_seq: 1,
                reason: MutationRejectReason::Unauthorized,
            },
        ))];
        let rekeyed = vec![
            IncomingFrame::Control(ControlMessage::WritesSettled(WritesSettled {
                writer: super::WriterRef::Number(1),
                through_seq: 1,
                kind: super::SettlementKind::Ahead,
            })),
            IncomingFrame::Bulk(BulkMessage::LivePatch(LivePatch::new(
                "coded",
                connetto_core::Cursor::new(Vec::new()),
                rekeying_patch(),
            ))),
            IncomingFrame::Control(ControlMessage::WritesSettled(WritesSettled {
                writer: super::WriterRef::Number(1),
                through_seq: 1,
                kind: super::SettlementKind::End,
            })),
        ];
        // The rekeyed write is still unacknowledged when its rows arrive.
        for (answer, expected, pending) in [
            (refused, vec!["int:1", "int:2", "int:3"], false),
            (rekeyed, vec!["int:1", "int:1", "int:2", "int:555"], true),
        ] {
            let mut worker = overlaid_hub_worker().await;
            let mut state = super::HubState::default();
            let _author = subscribe_tab(&mut worker, &mut state, 1).await;
            let mut early = subscribe_tab(&mut worker, &mut state, 2).await;
            let written = super::handle_synced_mutation(
                &mut worker,
                &mut state,
                1,
                1,
                &action_changeset(),
                Vec::new(),
                None,
                &mut super::WalkState::default(),
            )
            .await;
            assert!(written.is_ok(), "the hub takes the write");
            assert!(state.tabs[&2].subs.iter().all(|sub| !sub.unsettled));
            let mut late = subscribe_tab(&mut worker, &mut state, 3).await;
            assert!(state.tabs[&3].subs.iter().all(|sub| sub.unsettled));
            let mut early_rows = std::collections::BTreeMap::new();
            let mut late_rows = std::collections::BTreeMap::new();
            replay_tab(&mut early, &mut early_rows);
            assert!(
                replay_tab(&mut late, &mut late_rows).contains(&"int:101".to_owned()),
                "the late tab reads the provisional row"
            );
            worker
                .attach(FakeTransport::accepting_then_delivering(answer))
                .await
                .expect("attach worker");
            route_until_refused_or_ended(&mut worker, &mut state).await;
            assert!(
                !replay_tab(&mut early, &mut early_rows).contains(&"int:101".to_owned()),
                "the hub never sends the early tab the provisional row"
            );
            replay_tab(&mut late, &mut late_rows);
            assert_eq!(early_rows, late_rows, "both tabs hold the worker's rows");
            let keys: Vec<&str> = late_rows.keys().map(|(_, key)| key.as_str()).collect();
            assert_eq!(keys, expected);
            assert!(
                state.tabs[&3]
                    .subs
                    .iter()
                    .all(|sub| sub.unsettled == pending)
            );
        }
    }

    /// With the shared store disabled the same names are ordinary replica
    /// tables, and the snapshot serves them from the replica.
    #[wasm_bindgen_test]
    async fn a_disabled_shared_store_serves_its_names_from_the_replica() {
        let mut worker = shared_worker(false);
        assert!(
            worker.shared_tables().is_empty(),
            "a disabled store names no shared tables"
        );
        worker
            .conn()
            .batch_execute(
                "INSERT INTO orders VALUES (1, 'bob');
                 INSERT INTO entries VALUES (1, 'alice');
                 INSERT INTO public_rls VALUES (7, 'alice');",
            )
            .expect("seed the replica");
        let rows = late_tab_rows(
            &mut worker,
            "SELECT o.label, e.author FROM orders o JOIN entries e ON o.id = e.id",
        )
        .await;
        let mut expected = fixture_rows();
        expected.remove("public");
        expected.insert(
            "entries".to_owned(),
            vec![vec!["int:1".to_owned(), "text:alice".to_owned()]],
        );
        assert_eq!(
            rows_by_table(rows),
            expected,
            "every name serves from the replica when the store is off"
        );
    }

    /// R83 browser done-when: a tab's aggregate watch is answered from the
    /// resting table while the worker is offline, so the tab shows the last
    /// synced value through the DB worker rather than nothing.
    ///
    /// The worker rests the answer on the connection's own frame path, the
    /// same path the native client uses, which is what lets the hub answer
    /// with no server: it reads the rested answer and replays the frames the
    /// server would have sent, the columns and then each row under its key.
    #[wasm_bindgen_test]
    async fn a_tab_aggregate_watch_is_answered_from_rest_while_offline() {
        use connetto_core::messages::{
            AggregateChange, AggregateColumns, AggregateUpdate, ColumnType, ControlMessage,
            SqliteValue, Subscribe, SubscriptionSpec,
        };
        use connetto_core::test_support::FakeTransport;
        use connetto_core::traits::IncomingFrame;
        use std::collections::{HashMap, VecDeque};
        use tokio::sync::mpsc::unbounded_channel;

        const AGG_DDL: &str = "CREATE TABLE orders (id INTEGER PRIMARY KEY, quantity INTEGER)";
        let query = "SELECT COUNT(*) FROM orders";
        let spec = SubscriptionSpec::new(query);

        // A fake server that acks the handshake, declares the scalar's column
        // and delivers its answer for the worker's upstream subscription, then
        // drains so the worker goes offline with the answer on record.
        let transport = FakeTransport::accepting_then_delivering([
            IncomingFrame::Control(ControlMessage::AggregateColumns(AggregateColumns {
                sub_id: "wire-0".to_owned(),
                columns: vec![ColumnType::Integer],
            })),
            IncomingFrame::Control(ControlMessage::AggregateUpdate(AggregateUpdate {
                sub_id: "wire-0".to_owned(),
                change: AggregateChange::Replace {
                    rows: vec![vec![SqliteValue::Integer(7)]],
                },
            })),
        ]);
        // Subscribe offline first, so the frame's sub id resolves to a query
        // identity the instant it lands, then attach the fake server and pump
        // until it drains, which drains the connect notice, rests the
        // bootstrap, and takes the close.
        let mut worker = offline_signed_in(AGG_DDL);
        worker
            .subscribe_spec("wire-0", spec.clone())
            .await
            .expect("worker records its upstream subscription");
        worker.attach(transport).await.expect("worker attaches");
        while worker.is_connected() {
            if worker.pump_one().await.is_err() {
                break;
            }
        }
        assert!(!worker.is_connected(), "the worker is offline for the test");

        // A tab subscribes the same aggregate through the hub while offline.
        let (out_tx, mut out_rx) = unbounded_channel();
        let mut tab = super::TabState {
            out: out_tx,
            handshaken: true,
            audit_closed: false,
            subs: Vec::new(),
            pending_write: None,
            client_id: None,
            applied_watermark: None,
            local_watermark: None,
            credits: super::INITIAL_CREDITS,
            pending: VecDeque::new(),
            staged: VecDeque::new(),
        };
        let mut agg_routes: HashMap<String, super::AggRoute> = HashMap::new();
        let subscribe = Subscribe {
            sub_id: "s1".to_owned(),
            spec,
            snapshot_complete: false,
        };
        if super::register_tab_aggregate(&mut worker, &mut agg_routes, &mut tab, 1, subscribe)
            .await
            .is_err()
        {
            panic!("the hub failed to answer the tab from rest");
        }

        match out_rx
            .try_recv()
            .expect("the replayed columns reach the tab")
        {
            super::TabOut::Control(ControlMessage::AggregateColumns(columns)) => {
                assert_eq!(columns.sub_id, "s1", "under the tab's own sub id");
                assert_eq!(
                    columns.columns,
                    vec![ColumnType::Integer],
                    "the declared type, from rest"
                );
            }
            _ => panic!("expected the replayed aggregate columns toward the tab"),
        }
        match out_rx.try_recv().expect("the replayed row reaches the tab") {
            super::TabOut::Control(ControlMessage::AggregateUpdate(update)) => {
                assert_eq!(update.sub_id, "s1", "under the tab's own sub id");
                assert_eq!(
                    update.change,
                    AggregateChange::Upsert {
                        key: 0_u64.to_be_bytes().to_vec(),
                        row: vec![SqliteValue::Integer(7)],
                    },
                    "the last synced value under the scalar's key, from rest"
                );
            }
            _ => panic!("expected the replayed aggregate row toward the tab"),
        }
        assert!(
            out_rx.try_recv().is_err(),
            "a scalar answer replays as one row"
        );
    }

    /// A committed import stays a success when the post-commit replay fails, because the
    /// rows are durable and the outbox driver retries the upload.
    #[wasm_bindgen_test]
    async fn a_committed_import_survives_a_failing_replay() {
        use connetto_client::ExportScope;
        use connetto_core::test_support::FakeTransport;

        let mut source = offline_signed_in(DDL);
        source
            .conn()
            .batch_execute("INSERT INTO drafts VALUES (1, 'restored')")
            .expect("the source writes one row");
        source
            .push()
            .await
            .expect("the write queues while the source is offline");
        let archive = source
            .export_local_data(ExportScope::Everything, crate::workers::BlobSink::new())
            .expect("the source exports")
            .into_blob()
            .expect("the sink closes into one blob");

        let mut target = offline_signed_in(DDL);
        target
            .attach(FakeTransport::accepting_but_failing_bulk())
            .await
            .expect("the target attaches");

        let (outcome, _collisions) = super::import_archive(&mut target, None, archive)
            .await
            .expect("a committed import must survive a failing replay");
        assert!(
            outcome.writes_restored > 0,
            "the restored writes must be reported, got {outcome:?}"
        );
        assert_eq!(
            body(target.conn()).as_deref(),
            Some("restored"),
            "the rows are committed before the replay is attempted"
        );
    }

    /// An import schedules the orphan sweep again, because an import that fails part way
    /// leaves chunks no manifest names.
    #[wasm_bindgen_test]
    async fn an_import_schedules_the_orphan_sweep() {
        use connetto_client::ExportScope;
        use tokio::sync::mpsc::unbounded_channel;

        let mut source = offline_anonymous(DDL);
        source
            .conn()
            .batch_execute("INSERT INTO drafts VALUES (1, 'swept')")
            .expect("the source writes one row");
        let archive = source
            .export_local_data(ExportScope::Everything, crate::workers::BlobSink::new())
            .expect("the source exports")
            .into_blob()
            .expect("the sink closes into one blob");

        let worker = offline_anonymous(DDL);
        let (notices, _notice_rx) = unbounded_channel();
        let (_events, event_rx) = unbounded_channel();
        let mut runtime = super::HubRuntime {
            worker,
            state: super::HubState::default(),
            notices,
            content: None,
            events: event_rx,
            retry: super::ContentRetry::default(),
            gate: test_gate(),
            walk: super::WalkState::default(),
        };

        let (reply, answer) = futures_channel::oneshot::channel();
        runtime
            .serve_local(Some(HubEvent::Import(archive, reply)))
            .await
            .expect("the import is served");
        answer
            .await
            .expect("the caller is answered")
            .expect("the import applies");
        assert!(
            runtime.walk.unswept,
            "an import must leave the orphan sweep owed a turn"
        );
    }

    /// The integrity walk checks one outbox file per turn, so the cycle it shares with
    /// tab attachments and upstream frames is never held by a long outbox.
    #[wasm_bindgen_test]
    async fn the_content_integrity_walk_checks_one_file_per_turn() {
        use connetto_file_client::{BrowserStore, ContentArchive};
        use connetto_file_core::FileId;
        use std::collections::VecDeque;
        use tokio::sync::mpsc::unbounded_channel;

        let mut worker = offline_anonymous(DDL);
        let content = ContentArchive::new(BrowserStore::ephemeral(), [5; 32]);
        content.install(&mut worker).expect("content tables");
        let (notices, _notice_rx) = unbounded_channel();
        let (_events, event_rx) = unbounded_channel();
        let mut runtime = super::HubRuntime {
            worker,
            state: super::HubState::default(),
            notices,
            content: Some(super::HubContent {
                archive: content,
                http: BrowserHttp::new(),
            }),
            events: event_rx,
            retry: super::ContentRetry::default(),
            gate: test_gate(),
            walk: super::WalkState {
                unverified: VecDeque::from([
                    FileId::from_bytes([7; 32]),
                    FileId::from_bytes([9; 32]),
                ]),
                ..super::WalkState::default()
            },
        };

        assert!(
            runtime.verify_turn().await.expect("the turn serves"),
            "the hub keeps running"
        );
        assert_eq!(
            runtime.walk.unverified.len(),
            1,
            "one turn checks exactly one file, leaving the cycle free for everything else"
        );
        assert!(
            runtime.verify_turn().await.expect("the turn serves"),
            "the hub keeps running"
        );
        assert!(
            runtime.walk.unverified.is_empty(),
            "and the walk finishes file by file"
        );
    }

    /// A hub request answers the refusals with their details, and a hub retry clears the
    /// mark and wakes the outbox driver.
    #[wasm_bindgen_test]
    async fn a_hub_request_answers_refusals_and_a_hub_retry_clears_the_mark() {
        use super::{ContentRetry, HubEvent, HubRuntime, HubState, WalkState};
        use connetto_file_client::{BrowserStore, ContentArchive};
        use connetto_file_core::FileId;
        use tokio::sync::mpsc::unbounded_channel;

        let mut worker = offline_anonymous(DDL);
        let content = ContentArchive::new(BrowserStore::ephemeral(), [5; 32]);
        content.install(&mut worker).expect("content tables");

        // Insert a refused outbox entry via raw SQL; connetto-file-client's db
        // module is private from here.
        let file_id = FileId::from_bytes([0xAA; 32]);
        let mut hex_id = String::with_capacity(64);
        for b in file_id.as_bytes() {
            use core::fmt::Write;
            write!(hex_id, "{b:02X}").expect("writing to a String cannot fail");
        }
        worker
            .conn()
            .batch_execute(&format!(
                "INSERT INTO _connetto_content_outbox (file_id, refused) \
                 VALUES (X'{hex_id}', 'over the ceiling')"
            ))
            .expect("insert refused entry");

        let (notices, _notice_rx) = unbounded_channel();
        let (_events, event_rx) = unbounded_channel();
        let mut runtime = HubRuntime {
            worker,
            state: HubState::default(),
            notices,
            content: Some(HubContent {
                archive: content,
                http: BrowserHttp::new(),
            }),
            events: event_rx,
            retry: ContentRetry::default(),
            gate: test_gate(),
            walk: WalkState::default(),
        };

        // Serve a RefusedContent request and verify the reply lists the refused entry.
        let (reply, answer) = futures_channel::oneshot::channel();
        runtime
            .serve_local(Some(HubEvent::RefusedContent(reply)))
            .await
            .expect("the request is served");
        let refusals = answer
            .await
            .expect("the caller is answered")
            .expect("the read succeeds");
        assert_eq!(refusals.len(), 1, "one refused entry must appear");
        assert_eq!(refusals[0].0, file_id, "the refused entry names the file");
        assert!(
            !refusals[0].1.is_empty(),
            "the refused entry carries a non-empty detail"
        );

        // Serve a RetryRefused request and verify the mark is cleared and the walk wakes.
        let (retry_reply, retry_answer) = futures_channel::oneshot::channel();
        runtime
            .serve_local(Some(HubEvent::RetryRefused(file_id, retry_reply)))
            .await
            .expect("the retry request is served");
        retry_answer
            .await
            .expect("the caller is answered")
            .expect("the clear succeeds");
        assert!(
            runtime.walk.outbox_wake,
            "clearing a refusal must schedule the outbox driver"
        );

        // A second RefusedContent request must find an empty list.
        let (reply2, answer2) = futures_channel::oneshot::channel();
        runtime
            .serve_local(Some(HubEvent::RefusedContent(reply2)))
            .await
            .expect("the second request is served");
        let after = answer2
            .await
            .expect("the caller is answered")
            .expect("the read succeeds");
        assert!(
            after.is_empty(),
            "no refused entries must remain after the mark is cleared"
        );
    }

    /// Both new requests are served while the connection is idle and interrupt an attach,
    /// asserted through the recovery predicates.
    #[wasm_bindgen_test]
    fn both_refusal_requests_are_served_during_recovery_and_interrupt_an_attach() {
        use connetto_core::messages::{ControlMessage, Ping};
        use connetto_core::traits::IncomingFrame;
        use connetto_file_core::FileId;

        let mut deferred = std::collections::VecDeque::new();
        let (reply_a, _) = futures_channel::oneshot::channel();
        let (reply_b, _) = futures_channel::oneshot::channel();

        assert!(
            matches!(
                schedule_recovery_event(
                    &mut deferred,
                    HubEvent::RefusedContent(reply_a),
                    recovery_serves_idle,
                ),
                Some(HubEvent::RefusedContent(_))
            ),
            "RefusedContent must be served while the connection is idle"
        );
        assert!(
            matches!(
                schedule_recovery_event(
                    &mut deferred,
                    HubEvent::RetryRefused(FileId::from_bytes([1; 32]), reply_b),
                    recovery_serves_idle,
                ),
                Some(HubEvent::RetryRefused(_, _))
            ),
            "RetryRefused must be served while the connection is idle"
        );

        // A held request is queued first, because a served one leaves the queue empty and
        // the order rule only bites behind something already waiting.
        let mut deferred = std::collections::VecDeque::new();
        assert!(
            schedule_recovery_event(
                &mut deferred,
                HubEvent::Frame(
                    1,
                    IncomingFrame::Control(ControlMessage::Ping(Ping { nonce: 1 }))
                ),
                recovery_interrupts_attach,
            )
            .is_none(),
            "a frame waits for the upstream"
        );
        let (reply_c, _) = futures_channel::oneshot::channel();
        let (reply_d, _) = futures_channel::oneshot::channel();
        assert!(
            schedule_recovery_event(
                &mut deferred,
                HubEvent::RefusedContent(reply_c),
                recovery_interrupts_attach,
            )
            .is_none(),
            "RefusedContent behind a queued event must not overtake it"
        );
        assert!(
            schedule_recovery_event(
                &mut deferred,
                HubEvent::RetryRefused(FileId::from_bytes([2; 32]), reply_d),
                recovery_interrupts_attach,
            )
            .is_none(),
            "RetryRefused behind a queued event must not overtake it"
        );

        let (reply_e, _) = futures_channel::oneshot::channel();
        let (reply_f, _) = futures_channel::oneshot::channel();
        let mut empty = std::collections::VecDeque::new();
        assert!(
            matches!(
                schedule_recovery_event(
                    &mut empty,
                    HubEvent::RefusedContent(reply_e),
                    recovery_interrupts_attach,
                ),
                Some(HubEvent::RefusedContent(_))
            ),
            "RefusedContent at the queue head must interrupt an attach"
        );
        assert!(
            matches!(
                schedule_recovery_event(
                    &mut empty,
                    HubEvent::RetryRefused(FileId::from_bytes([3; 32]), reply_f),
                    recovery_interrupts_attach,
                ),
                Some(HubEvent::RetryRefused(_, _))
            ),
            "RetryRefused at the queue head must interrupt an attach"
        );
    }

    /// A queued event is served before a transfer that is also ready, so an import waiting
    /// in the channel is applied before an upload's loss is finalized.
    #[wasm_bindgen_test]
    async fn transfer_step_serves_a_queued_event_before_a_ready_transfer() {
        use super::{TransferStep, transfer_step};
        use connetto_file_client::ContentError;
        use tokio::sync::mpsc::unbounded_channel;

        let (tx, mut rx) = unbounded_channel();
        tx.send(HubEvent::Kill(9)).expect("queue an event");
        let transfer =
            async { Err::<(), ContentError>(ContentError::Transport("done".to_owned())) };
        tokio::pin!(transfer);
        let step = transfer_step(&mut transfer, &mut rx, true).await;
        assert!(
            matches!(step, TransferStep::Event(Some(HubEvent::Kill(9)))),
            "a queued event must be served before a transfer that is also ready"
        );
    }

    /// The tier tables the hub tests below serve. `folders.id` keys the
    /// reference, so a note cascades away with its folder on the worker.
    mod tier {
        diesel::table! {
            /// The tier parent.
            folders (id) {
                /// Row key.
                id -> BigInt,
            }
        }

        diesel::table! {
            /// The tier child.
            notes (id) {
                /// Row key.
                id -> BigInt,
                /// The folder it sits in.
                folder -> BigInt,
            }
        }
    }

    /// The device-private tier the hub tests serve: a note cascades away with
    /// its folder.
    const FOLDERS_TIER: &str = "CREATE TABLE folders (id INTEGER PRIMARY KEY); \
        CREATE TABLE notes (id INTEGER PRIMARY KEY, \
        folder INTEGER NOT NULL REFERENCES folders(id) ON DELETE CASCADE)";

    /// The same tables as a tab mirror holds them, with no references.
    const FOLDERS_MIRROR: &str = "CREATE TABLE folders (id INTEGER PRIMARY KEY); \
        CREATE TABLE notes (id INTEGER PRIMARY KEY, folder INTEGER NOT NULL)";

    /// Folder 1 holding notes 10 and 11.
    fn seed_folders(conn: &mut SqliteConnection) {
        use diesel::ExpressionMethods;
        diesel::insert_into(tier::folders::table)
            .values(tier::folders::id.eq(1))
            .execute(conn)
            .expect("seed the folder");
        diesel::insert_into(tier::notes::table)
            .values(&vec![
                (tier::notes::id.eq(10), tier::notes::folder.eq(1)),
                (tier::notes::id.eq(11), tier::notes::folder.eq(1)),
            ])
            .execute(conn)
            .expect("seed the notes");
    }

    /// A worker whose tier holds [`seed_folders`], a hub state serving that
    /// tier, and one tab reading each table: tab 1 the folders, tab 2 the
    /// notes.
    fn folders_hub() -> (
        connetto_client::ConnettoConnection<connetto_core::test_support::FakeTransport>,
        super::HubState,
        tokio::sync::mpsc::UnboundedReceiver<super::TabOut>,
        tokio::sync::mpsc::UnboundedReceiver<super::TabOut>,
    ) {
        let mut worker = connetto_client::ClientBuilder::new(
            connetto_client::SyncSchema::new(
                connetto_core::schema::SchemaBundle::new(
                    SOURCE,
                    "",
                    connetto_core::ReplicaCopy::new(
                        DDL,
                        Vec::<(String, String)>::new(),
                        Vec::<String>::new(),
                    ),
                    Some(FOLDERS_TIER),
                )
                .expect("the source declares major 1"),
            ),
            || async { Err::<connetto_core::test_support::FakeTransport, _>("offline") },
        )
        .open_driven()
        .expect("the worker opens offline");
        worker
            .conn()
            .batch_execute(super::LOCAL_META_DDL)
            .expect("the tier watermark");
        seed_folders(worker.conn());
        let mut state = super::HubState {
            local_tables: ["folders", "notes"].map(str::to_owned).into(),
            ..super::HubState::default()
        };
        let (author, author_rx) = tokio::sync::mpsc::unbounded_channel();
        let (sibling, sibling_rx) = tokio::sync::mpsc::unbounded_channel();
        for (id, out, table) in [(1, author, "folders"), (2, sibling, "notes")] {
            super::attach_tab(&mut state, id, out);
            let tab = state.tabs.get_mut(&id).expect("the tab just attached");
            tab.handshaken = true;
            tab.client_id = Some(rosetta_uuid::Uuid::new_v4());
            tab.subs.push(super::TabSub {
                sub_id: table.to_owned(),
                tables: [table.to_owned()].into(),
                unsettled: false,
            });
        }
        (worker, state, author_rx, sibling_rx)
    }

    /// The changeset a tab mirror captures for `write`, run against the
    /// worker's starting rows.
    fn mirror_changeset(write: impl FnOnce(&mut SqliteConnection)) -> Vec<u8> {
        let mut mirror = SqliteConnection::establish(":memory:").expect("open");
        mirror
            .batch_execute(FOLDERS_MIRROR)
            .expect("the mirror schema");
        seed_folders(&mut mirror);
        let mut session = mirror.create_session().expect("session");
        session.attach_all().expect("attach");
        write(&mut mirror);
        session.changeset().expect("changeset")
    }

    /// Hand `changeset` to the hub as tab 1's first tier mutation.
    fn author_writes(
        worker: &mut connetto_client::ConnettoConnection<
            connetto_core::test_support::FakeTransport,
        >,
        state: &mut super::HubState,
        changeset: &[u8],
    ) {
        assert!(
            super::handle_local_mutation(worker, state, 1, 1, changeset).is_ok(),
            "the hub serves the mutation"
        );
    }

    /// Every row operation the live patches in `rx` carry, as table and verb.
    fn delivered(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<super::TabOut>,
    ) -> Vec<(String, &'static str)> {
        use sqlite_diff_rs::{ChangesetOp, ParsedDiffSet};
        let mut ops = Vec::new();
        while let Ok(frame) = rx.try_recv() {
            let super::TabOut::Bulk(connetto_core::messages::BulkMessage::LivePatch(patch)) = frame
            else {
                continue;
            };
            let bytes = zstd::decode_all(patch.patchset_zstd.as_slice()).expect("decompress");
            let Ok(ParsedDiffSet::Changeset(set)) = ParsedDiffSet::parse(&bytes) else {
                panic!("a tier fan-out is a changeset");
            };
            for op in set.iter() {
                let verb = match op {
                    ChangesetOp::Insert { .. } => "insert",
                    ChangesetOp::Update { .. } => "update",
                    ChangesetOp::Delete { .. } => "delete",
                };
                ops.push((op.table().name().to_owned(), verb));
            }
        }
        ops.sort_unstable();
        ops
    }

    #[wasm_bindgen_test]
    fn local_mutation_capture_excludes_full_text_shadow_rows() {
        let (mut worker, mut state, _author, mut sibling) = folders_hub();
        worker
            .conn()
            .batch_execute(
                "CREATE VIRTUAL TABLE connetto_local.search USING fts5(body);
                 CREATE TRIGGER connetto_local.index_notes AFTER INSERT ON notes BEGIN
                     INSERT INTO search(rowid, body) VALUES (NEW.id, 'indexed');
                 END;",
            )
            .expect("install local search index");
        let changeset = mirror_changeset(|mirror| {
            mirror
                .batch_execute("INSERT INTO notes VALUES (12, 1)")
                .expect("insert note 12");
        });
        author_writes(&mut worker, &mut state, &changeset);
        assert_eq!(delivered(&mut sibling), [("notes".to_owned(), "insert")]);
    }

    /// Whether `rx` holds a refusal.
    fn rejected(rx: &mut tokio::sync::mpsc::UnboundedReceiver<super::TabOut>) -> bool {
        core::iter::from_fn(|| rx.try_recv().ok()).any(|frame| {
            matches!(
                frame,
                super::TabOut::Control(connetto_core::messages::ControlMessage::MutationReject(_))
            )
        })
    }

    fn note_count(
        worker: &mut connetto_client::ConnettoConnection<
            connetto_core::test_support::FakeTransport,
        >,
    ) -> i64 {
        use diesel::QueryDsl;
        tier::notes::table
            .count()
            .get_result(worker.conn())
            .expect("count notes")
    }

    /// A folder a tab deletes takes its notes with it on the worker, and every
    /// tab reading a table the worker touched hears the whole effect, the
    /// cascaded notes included, although its author never wrote them.
    #[wasm_bindgen_test]
    fn a_tier_cascade_reaches_the_tabs_reading_what_it_removed() {
        use diesel::{ExpressionMethods, QueryDsl};
        let (mut worker, mut state, mut author, mut sibling) = folders_hub();
        author_writes(
            &mut worker,
            &mut state,
            &mirror_changeset(|db| {
                diesel::delete(tier::folders::table.filter(tier::folders::id.eq(1)))
                    .execute(db)
                    .expect("the tab's delete");
            }),
        );
        assert_eq!(note_count(&mut worker), 0, "the worker cascaded");
        let effect = vec![
            ("folders".to_owned(), "delete"),
            ("notes".to_owned(), "delete"),
            ("notes".to_owned(), "delete"),
        ];
        assert_eq!(
            delivered(&mut sibling),
            effect,
            "the notes tab hears of both cascaded notes"
        );
        assert_eq!(
            delivered(&mut author),
            effect,
            "the author hears what the worker did beyond its own write"
        );
    }

    /// A tab's changeset lists its tables in the order it first touched them,
    /// so a child ahead of its parent is checked at the commit, not row by row.
    #[wasm_bindgen_test]
    fn a_child_written_before_its_parent_in_one_mutation_lands() {
        use diesel::ExpressionMethods;
        let (mut worker, mut state, mut author, _sibling) = folders_hub();
        author_writes(
            &mut worker,
            &mut state,
            &mirror_changeset(|db| {
                diesel::insert_into(tier::notes::table)
                    .values((tier::notes::id.eq(12), tier::notes::folder.eq(2)))
                    .execute(db)
                    .expect("the tab's note");
                diesel::insert_into(tier::folders::table)
                    .values(tier::folders::id.eq(2))
                    .execute(db)
                    .expect("the tab's folder");
            }),
        );
        assert!(!rejected(&mut author), "the mutation is accepted");
        assert_eq!(note_count(&mut worker), 3, "the note landed");
    }

    /// A note naming a folder the tier does not hold is refused back to its
    /// author, the worker is left as it was, and the next write commits.
    #[wasm_bindgen_test]
    fn an_orphan_is_refused_back_to_its_author() {
        use diesel::ExpressionMethods;
        let (mut worker, mut state, mut author, mut sibling) = folders_hub();
        author_writes(
            &mut worker,
            &mut state,
            &mirror_changeset(|db| {
                diesel::insert_into(tier::notes::table)
                    .values((tier::notes::id.eq(12), tier::notes::folder.eq(9)))
                    .execute(db)
                    .expect("the tab's orphan");
            }),
        );
        assert!(rejected(&mut author), "the author is refused");
        assert_eq!(note_count(&mut worker), 2, "the worker holds what it held");
        assert!(delivered(&mut sibling).is_empty(), "nothing fans out");

        assert!(
            super::handle_local_mutation(
                &mut worker,
                &mut state,
                1,
                2,
                &mirror_changeset(|db| {
                    diesel::insert_into(tier::notes::table)
                        .values((tier::notes::id.eq(13), tier::notes::folder.eq(1)))
                        .execute(db)
                        .expect("the tab's next note");
                }),
            )
            .is_ok(),
            "the hub serves the next mutation"
        );
        assert!(!rejected(&mut author), "the next write is accepted");
        assert_eq!(note_count(&mut worker), 3, "the next write committed");
    }

    #[wasm_bindgen_test]
    fn dropped_links_reach_every_attached_tab() {
        let link = connetto_core::test_support::share_link("revoked");
        let mut worker = offline_signed_in(DDL);
        let mut state = super::HubState::default();
        let (first, mut first_received) = tokio::sync::mpsc::unbounded_channel();
        let (second, mut second_received) = tokio::sync::mpsc::unbounded_channel();
        let (pending, mut pending_received) = tokio::sync::mpsc::unbounded_channel();
        super::attach_tab(&mut state, 1, first);
        super::attach_tab(&mut state, 2, second);
        super::attach_tab(&mut state, 3, pending);
        state.tabs.get_mut(&1).unwrap().handshaken = true;
        state.tabs.get_mut(&2).unwrap().handshaken = true;
        super::handle_worker_event(
            &mut worker,
            &mut state,
            connetto_client::ClientEvent::ShareKeysDropped { links: vec![link] },
        )
        .unwrap();
        for received in [&mut first_received, &mut second_received] {
            match received.try_recv().unwrap() {
                super::TabOut::Control(
                    connetto_core::messages::ControlMessage::ShareKeysDropped { links },
                ) => {
                    assert_eq!(links, vec![link]);
                }
                _ => panic!("expected dropped links"),
            }
        }
        assert!(pending_received.try_recv().is_err());
    }

    /// A locked hub answers a tab's share-key change with `Locked` and holds
    /// the set it held, stating nothing to any tab.
    #[wasm_bindgen_test]
    async fn a_locked_hub_refuses_a_tab_share_key_change() {
        use connetto_core::messages::{
            ControlMessage, GateState, ShareKeyChange, TabShareKeyChange, TabShareKeyOutcome,
        };
        let mut worker = offline_signed_in(DDL);
        let mut state = super::HubState {
            gate: Some(GateState::Locked),
            ..super::HubState::default()
        };
        let (requester, mut answers) = tokio::sync::mpsc::unbounded_channel();
        let (sibling, mut sibling_heard) = tokio::sync::mpsc::unbounded_channel();
        super::attach_tab(&mut state, 1, requester);
        super::attach_tab(&mut state, 2, sibling);
        for tab in state.tabs.values_mut() {
            tab.handshaken = true;
        }
        super::serve_tab_share_key_change(
            &mut worker,
            &mut state,
            1,
            TabShareKeyChange {
                request_id: "locked".to_owned(),
                change: ShareKeyChange::Add {
                    grant: connetto_client::Grant::new("h.e30.s"),
                    link: connetto_core::test_support::share_link("kept-out"),
                },
            },
        )
        .await
        .expect("the hub answers");
        match answers.try_recv() {
            Ok(super::TabOut::Control(ControlMessage::TabShareKeyAnswer(answer))) => {
                assert_eq!(answer.request_id, "locked");
                assert_eq!(answer.outcome, TabShareKeyOutcome::Locked);
            }
            _ => panic!("the asking tab is answered first and only"),
        }
        assert!(
            answers.try_recv().is_err(),
            "nothing else reaches the asker"
        );
        assert!(
            sibling_heard.try_recv().is_err(),
            "no tab hears a new identity"
        );
        assert_eq!(
            worker.relay_identity().expect("identity").link_ids,
            None,
            "the worker holds the set it held"
        );
    }

    /// The `drafts` declaration [`declared_hub`] stores, as a tab hears it.
    fn drafts_declaration() -> connetto_core::messages::TabDeclaration {
        connetto_core::messages::TabDeclaration {
            name: "drafts".to_owned(),
            key: "null".to_owned(),
            retirement: None,
        }
    }

    /// The conflict over the `drafts` declaration naming `current`, as a tab
    /// hears it.
    fn drafts_conflict(current: u64) -> connetto_core::messages::TabDeclarationConflict {
        connetto_core::messages::TabDeclarationConflict {
            name: "drafts".to_owned(),
            key: "null".to_owned(),
            current,
        }
    }

    /// A worker storing the `drafts` declaration, its hub's gate at `gate`,
    /// and the receiver of the one tab handshaken with it.
    async fn declared_hub(
        gate: connetto_core::messages::GateState,
    ) -> (
        connetto_client::ConnettoConnection<connetto_core::test_support::FakeTransport>,
        super::HubState,
        tokio::sync::mpsc::UnboundedReceiver<super::TabOut>,
    ) {
        use connetto_core::messages::{
            ControlMessage, Handshake, Lifetime, SubscriptionSpec, TabDeclare, TabDeclareOutcome,
        };
        use connetto_core::{Major, PROTOCOL_VERSION};
        let mut worker = offline_signed_in(DDL);
        connetto_client::harden::attach_in_window(
            worker.conn(),
            ":memory:",
            super::HUB_SCHEMA,
            connetto_client::harden::AttachPermits::CreateAndWrite,
        )
        .expect("attach the hub metadata");
        worker
            .conn()
            .batch_execute(super::HUB_META_DDL)
            .expect("the tab watermark");
        assert_eq!(
            worker
                .declare_for_tab(TabDeclare {
                    request_id: "kept".to_owned(),
                    name: "drafts".to_owned(),
                    key: "null".to_owned(),
                    spec: SubscriptionSpec::new("SELECT * FROM drafts"),
                    lifetime: Lifetime::Kept,
                })
                .await
                .outcome,
            TabDeclareOutcome::Stored(None)
        );
        let mut state = super::HubState {
            gate: Some(gate),
            ..super::HubState::default()
        };
        let (notices, _notices_heard) = tokio::sync::mpsc::unbounded_channel();
        let (out, heard) = tokio::sync::mpsc::unbounded_channel();
        super::attach_tab(&mut state, 1, out);
        match super::handle_tab_control(
            &mut worker,
            &mut state,
            &notices,
            1,
            ControlMessage::Handshake(
                Handshake::new(PROTOCOL_VERSION, "locked-declarations")
                    .with_major(Major::new(1).expect("major")),
            ),
        )
        .await
        {
            Ok(()) => {}
            Err(super::TabFault::Close(reason)) => panic!("the tab closed: {reason}"),
            Err(super::TabFault::Refuse(reason)) => panic!("the tab was refused: {reason:?}"),
            Err(super::TabFault::Hub(error)) => panic!("the hub failed: {error}"),
        }
        (worker, state, heard)
    }

    /// The worker's declaration events as the hub routes them.
    fn say_declaration_events(
        worker: &mut connetto_client::ConnettoConnection<
            connetto_core::test_support::FakeTransport,
        >,
        state: &mut super::HubState,
        current: u64,
    ) {
        let declaration = drafts_declaration();
        let conflict = drafts_conflict(current);
        for event in [
            connetto_client::ClientEvent::Declaration {
                name: declaration.name,
                key: declaration.key,
                retirement: declaration.retirement,
            },
            connetto_client::ClientEvent::DeclarationConflict {
                name: conflict.name,
                key: conflict.key,
                current: conflict.current,
            },
        ] {
            super::handle_worker_event(worker, state, event).expect("routed");
        }
    }

    /// The gate's controller says `gate` to the hub.
    async fn say_gate(
        worker: &mut connetto_client::ConnettoConnection<
            connetto_core::test_support::FakeTransport,
        >,
        state: &mut super::HubState,
        gate: connetto_core::messages::GateState,
    ) {
        let (notices, _notices_heard) = tokio::sync::mpsc::unbounded_channel();
        super::handle_hub_event(
            worker,
            state,
            &notices,
            None,
            &mut super::WalkState::default(),
            super::HubEvent::Gate(gate),
        )
        .await
        .expect("gate");
    }

    /// The declaration frames the tab heard since the last call.
    fn declaration_frames(
        heard: &mut tokio::sync::mpsc::UnboundedReceiver<super::TabOut>,
    ) -> Vec<connetto_core::messages::ControlMessage> {
        use connetto_core::messages::ControlMessage;
        std::iter::from_fn(|| heard.try_recv().ok())
            .filter_map(|out| match out {
                super::TabOut::Control(
                    frame @ (ControlMessage::TabDeclaration(_)
                    | ControlMessage::TabDeclarationConflict(_)),
                ) => Some(frame),
                _ => None,
            })
            .collect()
    }

    /// A locked hub states no declaration and no conflict, to a tab
    /// handshaking or handshaken, and the unlock states every standing
    /// declaration and then each conflict it held, once.
    #[wasm_bindgen_test]
    async fn a_locked_hub_holds_declarations_until_the_unlock() {
        use connetto_core::messages::{ControlMessage, GateState};
        let (mut worker, mut state, mut heard) = declared_hub(GateState::Locked).await;
        say_declaration_events(&mut worker, &mut state, 9);
        assert_eq!(
            declaration_frames(&mut heard),
            [],
            "the locked gate hides both"
        );
        say_gate(&mut worker, &mut state, GateState::Unlocked).await;
        assert_eq!(
            declaration_frames(&mut heard),
            [
                ControlMessage::TabDeclaration(drafts_declaration()),
                ControlMessage::TabDeclarationConflict(drafts_conflict(9)),
            ],
            "the unlock states the declaration, then the held conflict"
        );
        say_gate(&mut worker, &mut state, GateState::Locked).await;
        say_gate(&mut worker, &mut state, GateState::Unlocked).await;
        assert_eq!(
            declaration_frames(&mut heard),
            [ControlMessage::TabDeclaration(drafts_declaration())],
            "a later unlock never states the held conflict again"
        );
    }

    /// An open hub states each declaration at the handshake, and every
    /// cause and conflict the moment the worker raises it.
    #[wasm_bindgen_test]
    async fn an_open_hub_states_declarations_at_once() {
        use connetto_core::messages::{ControlMessage, GateState};
        let (mut worker, mut state, mut heard) = declared_hub(GateState::Unlocked).await;
        assert_eq!(
            declaration_frames(&mut heard),
            [ControlMessage::TabDeclaration(drafts_declaration())],
            "the handshake states the declaration"
        );
        say_declaration_events(&mut worker, &mut state, 10);
        assert_eq!(
            declaration_frames(&mut heard),
            [
                ControlMessage::TabDeclaration(drafts_declaration()),
                ControlMessage::TabDeclarationConflict(drafts_conflict(10)),
            ]
        );
        say_gate(&mut worker, &mut state, GateState::Unlocked).await;
        assert_eq!(
            declaration_frames(&mut heard),
            [],
            "an unlock of an open gate restates nothing"
        );
    }

    /// A share-key change is answered from the worker's replica with a tab
    /// waiting on it, so it interrupts an attach like the other such requests.
    #[wasm_bindgen_test]
    fn a_tab_share_key_change_interrupts_an_attach() {
        use connetto_core::messages::{ControlMessage, Ping, ShareKeyChange, TabShareKeyChange};
        use connetto_core::traits::IncomingFrame;
        let change = HubEvent::Frame(
            1,
            IncomingFrame::Control(ControlMessage::TabShareKeyChange(TabShareKeyChange {
                request_id: "attach".to_owned(),
                change: ShareKeyChange::Remove {
                    link: connetto_core::test_support::share_link("gone"),
                },
            })),
        );
        assert!(recovery_interrupts_attach(&change));
        let ping = HubEvent::Frame(
            1,
            IncomingFrame::Control(ControlMessage::Ping(Ping { nonce: 1 })),
        );
        assert!(
            !recovery_interrupts_attach(&ping),
            "other tab frames keep their place"
        );
    }

    /// A tab's mutation the worker replica's deferred check judges at the
    /// commit of the worker's apply.
    mod deferred_checks {
        use connetto_core::messages::{ControlMessage, MutationReject};
        use diesel::connection::SimpleConnection;
        use diesel::{Connection, ExpressionMethods, QueryDsl, RunQueryDsl, SqliteConnection};
        use diesel_sqlite_session::SqliteSessionExt;
        use wasm_bindgen_test::wasm_bindgen_test;

        const TABLES: &str = "CREATE TABLE parents (id INTEGER PRIMARY KEY);
            CREATE TABLE children (id INTEGER PRIMARY KEY,
                parent_id INTEGER NOT NULL REFERENCES parents (id));";

        // pg2sqlite's queue of deferred firings in miniature, so the commit
        // fails while a firing is queued and the drain runs the check.
        const CHECKS: &str = "CREATE TABLE barriers (id INTEGER PRIMARY KEY);
            CREATE TABLE checks (parent INTEGER PRIMARY KEY, barrier INTEGER NOT NULL DEFAULT 1
                REFERENCES barriers (id) DEFERRABLE INITIALLY DEFERRED);
            CREATE TRIGGER parents_queue AFTER INSERT ON parents
                BEGIN INSERT INTO checks (parent) VALUES (NEW.id); END;
            CREATE TRIGGER parents_check AFTER DELETE ON checks
                WHEN NOT EXISTS (SELECT 1 FROM children WHERE parent_id = OLD.parent)
                BEGIN SELECT RAISE(ABORT, 'a parent needs a child'); END;";

        diesel::table! {
            parents (id) {
                id -> Integer,
            }
        }

        diesel::table! {
            children (id) {
                id -> Integer,
                parent_id -> Integer,
            }
        }

        fn hub() -> (
            connetto_client::ConnettoConnection<connetto_core::test_support::FakeTransport>,
            super::super::HubState,
            tokio::sync::mpsc::UnboundedReceiver<super::super::TabOut>,
        ) {
            let mut worker = connetto_client::ClientBuilder::new(
                connetto_client::SyncSchema::new(
                    connetto_core::schema::SchemaBundle::new(
                        super::SOURCE,
                        "",
                        connetto_core::ReplicaCopy::new(
                            format!("{TABLES}\n{CHECKS}"),
                            Vec::<(String, String)>::new(),
                            Vec::<String>::new(),
                        )
                        .with_helper_tables(
                            ["barriers", "checks"]
                                .map(|table| ("main".to_owned(), table.to_owned())),
                        )
                        .with_deferred_checks(Some(
                            connetto_core::DeferredChecks::new(
                                "SELECT 1 FROM checks LIMIT 1",
                                "DELETE FROM checks;",
                            ),
                        )),
                        None::<&str>,
                    )
                    .expect("the source declares major 1"),
                ),
                || async { Err::<connetto_core::test_support::FakeTransport, _>("offline") },
            )
            .open_driven()
            .expect("the worker opens offline");
            connetto_client::harden::attach_in_window(
                worker.conn(),
                ":memory:",
                super::super::HUB_SCHEMA,
                connetto_client::harden::AttachPermits::CreateAndWrite,
            )
            .expect("attach the hub metadata");
            worker
                .conn()
                .batch_execute(super::super::HUB_META_DDL)
                .expect("the tab watermark");
            let mut state = super::super::HubState::default();
            let (author, author_rx) = tokio::sync::mpsc::unbounded_channel();
            super::super::attach_tab(&mut state, 1, author);
            let tab = state.tabs.get_mut(&1).expect("the tab just attached");
            tab.handshaken = true;
            tab.client_id = Some(rosetta_uuid::Uuid::new_v4());
            (worker, state, author_rx)
        }

        fn mirror_changeset(with_child: bool) -> Vec<u8> {
            let mut mirror = SqliteConnection::establish(":memory:").expect("open");
            mirror.batch_execute(TABLES).expect("the mirror schema");
            let mut session = mirror.create_session().expect("session");
            session.attach_all().expect("attach");
            diesel::insert_into(parents::table)
                .values(parents::id.eq(1))
                .execute(&mut mirror)
                .expect("the tab's parent");
            if with_child {
                diesel::insert_into(children::table)
                    .values((children::id.eq(1), children::parent_id.eq(1)))
                    .execute(&mut mirror)
                    .expect("the tab's child");
            }
            session.changeset().expect("changeset")
        }

        /// A tab's child whose parent the worker does not hold.
        fn orphan_changeset() -> Vec<u8> {
            let mut mirror = SqliteConnection::establish(":memory:").expect("open");
            mirror
                .batch_execute(&format!("PRAGMA foreign_keys = OFF; {TABLES}"))
                .expect("the mirror schema");
            let mut session = mirror.create_session().expect("session");
            session.attach_all().expect("attach");
            diesel::insert_into(children::table)
                .values((children::id.eq(1), children::parent_id.eq(7)))
                .execute(&mut mirror)
                .expect("the tab's child");
            session.changeset().expect("changeset")
        }

        /// The reason the hub rejected the tab's mutation with, if it did.
        fn refusal(
            author: &mut tokio::sync::mpsc::UnboundedReceiver<super::super::TabOut>,
        ) -> Option<String> {
            core::iter::from_fn(|| author.try_recv().ok()).find_map(|frame| match frame {
                super::super::TabOut::Control(ControlMessage::MutationReject(MutationReject {
                    reason,
                    ..
                })) => Some(format!("{reason:?}")),
                _ => None,
            })
        }

        async fn tab_writes(
            worker: &mut connetto_client::ConnettoConnection<
                connetto_core::test_support::FakeTransport,
            >,
            state: &mut super::super::HubState,
            changeset: &[u8],
        ) {
            let served = super::super::handle_synced_mutation(
                worker,
                state,
                1,
                1,
                changeset,
                Vec::new(),
                None,
                &mut super::super::WalkState::default(),
            )
            .await;
            match served {
                Ok(()) => {}
                Err(super::super::TabFault::Close(reason)) => {
                    panic!("the hub closed the tab: {reason}")
                }
                Err(super::super::TabFault::Refuse(reason)) => {
                    panic!("the hub refused the tab: {reason:?}")
                }
                Err(super::super::TabFault::Hub(error)) => panic!("the hub failed: {error}"),
            }
        }

        fn parent_count(
            worker: &mut connetto_client::ConnettoConnection<
                connetto_core::test_support::FakeTransport,
            >,
        ) -> i64 {
            parents::table
                .count()
                .get_result(worker.conn())
                .expect("count parents")
        }

        #[wasm_bindgen_test]
        async fn a_tab_mutation_the_check_admits_commits_on_the_worker() {
            let (mut worker, mut state, mut author) = hub();
            tab_writes(&mut worker, &mut state, &mirror_changeset(true)).await;
            assert!(
                !super::rejected(&mut author),
                "the child exists by the commit"
            );
            assert_eq!(parent_count(&mut worker), 1);
        }

        #[wasm_bindgen_test]
        async fn a_tab_mutation_the_check_refuses_is_rejected_with_its_message() {
            let (mut worker, mut state, mut author) = hub();
            tab_writes(&mut worker, &mut state, &mirror_changeset(false)).await;
            let refusal = refusal(&mut author);
            assert!(
                refusal
                    .as_deref()
                    .is_some_and(|reason| reason.contains("a parent needs a child")),
                "the check's own message rejects the mutation: {refusal:?}"
            );
            assert_eq!(parent_count(&mut worker), 0);
        }

        #[wasm_bindgen_test]
        async fn a_tab_mutation_breaking_a_reference_is_rejected() {
            let (mut worker, mut state, mut author) = hub();
            tab_writes(&mut worker, &mut state, &orphan_changeset()).await;
            let refusal = refusal(&mut author);
            assert!(
                refusal
                    .as_deref()
                    .is_some_and(|reason| reason.contains("FOREIGN KEY constraint failed")),
                "the broken reference rejects the mutation: {refusal:?}"
            );
            let children: i64 = children::table
                .count()
                .get_result(worker.conn())
                .expect("count children");
            assert_eq!(children, 0);
        }
    }
}
