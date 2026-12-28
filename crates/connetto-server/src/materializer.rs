//! The Subscription Materializer core.
//!
//! Session-agnostic: it wraps one `subql` [`SubscriptionEngine`] on the
//! pgoutput vehicle and exposes the primitives the session layer composes.
//!
//! The catalog is the served one, read from the live database. The write policy
//! is generic (`W`), and which tables accept mutations and where each finds its version column live
//! behind [`WritableCatalog`], implemented per catalog rather than baked in.
//!
//! * [`Materializer::register`] / [`Materializer::unregister`] manage engine
//!   subscriptions keyed by a caller-chosen consumer id.
//! * [`Materializer::dispatch`] runs one CDC [`PgChangeEvent`] through matching,
//!   folds the matched event into a `sqlite-diff-rs` patchset with
//!   [`pgoutput_patchset_builder`], turns it into the wire's shape,
//!   compresses it, and returns one [`MatchedPatch`] per notified consumer.
//! * [`Materializer::advance_cursor`] moves the per-`(session, subscription)`
//!   resume cursor. The session layer owns session ids, so cursor advancement
//!   lives above this core.
//! * [`Materializer::apply_mutation`] / [`Materializer::apply_diffset`] apply an
//!   inbound diffset through `subql`'s catalog-driven apply path.
//!
//! The write path (frame pairing, authorization, idempotency, replies) lives in
//! the session layer. This core supplies its schema-driven pieces: parse an
//! upload into ops, and probe a row for a stale-version conflict.
//!
//! See `docs/architecture/10-subscription-materializer.md`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;

use connetto_core::messages::{
    AggregateChange, ColumnType, MutationPatch, SqliteValue, SubscriptionShape,
};
use connetto_core::write::{VersionColumn, WritableCatalog};
use connetto_core::{CallerKind, KindRoles, quote_ident};
use diesel::query_builder::{BoxedSqlQuery, SqlQuery};
use diesel::sql_types::{BigInt, Binary, Double, Nullable, Text};
use diesel::{QueryableByName, SqliteConnection, sql_query};
use pg2sqlite::manifest::ColumnStorage;
use pg2sqlite::options::{Pg2SqliteOptions, TranslationContext};
use pg2sqlite::prelude::ReverseTranslator;
use pg2sqlite::reversed::{ParameterType, ReversedStatement};
use sql_traits::structs::{Deployment, TargetName};
use sqlite_diff_rs::{
    ChangesetOp, ChangesetUpdatePairExt, DiffOps, Indirect, Insert, ParsedDiffSet, PatchDelete,
    PatchSet, PatchsetFormat, PatchsetOp, SchemaWithPK, TableSchema, Update, Value,
};
use sqlparser::ast::{
    BinaryOperator, CastKind, DataType, Distinct, Expr, GroupByExpr, Ident, ObjectNamePart, Select,
    SelectItem, SetExpr, Statement, TableFactor, TableWithJoins, Value as SqlValue,
    WildcardAdditionalOptions,
};
use sqlparser::dialect::{PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::Parser;
use sqlparser_walk::walk_relations;
use subql::EventKind;
use subql::backend::{
    CdcEvent, Pg18, Postgres, RowKind, ScalarFamily, Value as PgValue, encode_value_key,
};
use subql::emit::{
    StorageClass, StorageEncoder, StorageError, StorageLayout, StorageType, WireTable,
    pgoutput_changeset_builder, pgoutput_patchset_builder,
};
use subql::patchset::SqliteAdapter;
use subql::reexec::{
    AsyncConnector, AsyncMode, AutoResolvingEngine, ReExecError, RowDelta, RowsUpdate, ScalarUpdate,
};
use subql::rlsish::Request;
use subql::visibility::PolicyReach;
use subql::{
    AggregateBootstrap, AggregateResultValue, AggregateValueChange, AggregateValueUpdate,
    AsyncSubscriptionDispatch, Checkpoint, ColumnId, DatabaseLike, DefaultIds, Incompatibility,
    MaintenanceTransition, NoRefusals, OpaqueCheckpoint, PgChangeEvent, PgDieselDatabase,
    SubscriptionEngine, SubscriptionId, SubscriptionRequest, TableId, TableLike, Tier,
    catalog_helpers,
};

use crate::catalog_shapes::CatalogShapes;
use crate::drift::{RefusedSet, weakens_identity};
use crate::kind_grants::NotGranted;
use crate::reexec::ReadBudget;

use crate::oplog::ChangeRecord;

use diesel_async::AsyncPgConnection;
use subql::patchset::PgAdapter;

/// The wire `Value` flavor a parsed upload carries: owned text and blobs.
type WireValue = Value<String, Vec<u8>>;
/// Aggregate value update pinned to connetto's PostgreSQL version and default id set.
type AggUpdate = AggregateValueUpdate<DefaultIds, Pg18>;
/// Scalar re-execution update pinned to connetto's PostgreSQL version and default id set.
type ScalarUpd = ScalarUpdate<DefaultIds, Pg18, subql::PgCommitPosition>;
/// Re-executed rows update pinned to connetto's PostgreSQL version and default id set.
type RowsUpd = RowsUpdate<DefaultIds, Pg18, subql::PgCommitPosition>;
/// Row-level keyed delta pinned to connetto's PostgreSQL version and default id set.
type RowDlt = RowDelta<DefaultIds, Pg18, subql::PgCommitPosition>;
/// Read deliveries pinned to connetto's PostgreSQL version and default id set, failing
/// with the connector's error `E`.
type ResolvedReads<E> = subql::reexec::ResolvedReads<DefaultIds, Pg18, subql::PgCommitPosition, E>;
/// The wire patchset one event folds into.
type WirePatchSet = PatchSet<WireTable, String, Vec<u8>>;

/// Zstd level for bulk payloads. Level 3 is the library default: a sound size
/// versus speed tradeoff for patchset-sized blobs.
const ZSTD_LEVEL: i32 = 3;

/// A replay for at most this many consumers matches each alone, which costs no more than one shared match even when every subscriber it reaches is one of them.
const REPLAY_MATCH_EACH_MAX: usize = 4;

/// Failure surfaced by the materializer core.
#[derive(Debug, thiserror::Error)]
pub enum MaterializerError {
    /// The served catalog lacks a table or cannot name a column.
    #[error("unusable catalog: {0}")]
    Catalog(String),
    /// `subql` rejected a subscription registration.
    #[error(transparent)]
    Register(#[from] subql::RegisterError),
    /// `subql` could not dispatch a CDC event.
    #[error(transparent)]
    Dispatch(#[from] subql::DispatchError),
    /// A resume-cursor advance was non-monotonic.
    #[error(transparent)]
    Cursor(#[from] subql::AdvanceCursorError),
    /// Folding an event into an outbound patchset failed.
    #[error("patchset emission failed: {0}")]
    Emit(String),
    /// An uploaded diffset could not be parsed.
    #[error("mutation upload could not be parsed: {0}")]
    Parse(String),
    /// A mutation targeted a table that is not a writable entity.
    #[error("table `{0}` does not accept mutations")]
    NotWritable(String),
    /// A mutation referenced a table or column absent from the catalog.
    #[error("mutation references unknown schema element: {0}")]
    SchemaMismatch(String),
    /// A version-bearing update or delete arrived without the prior version
    /// value the conflict check needs (an insert-only patchset, or an update
    /// that omitted its old image).
    #[error("mutation on `{0}` lacks the prior version needed to detect conflicts")]
    MissingVersion(String),
    /// Applying an inbound diffset against the target failed.
    #[error(transparent)]
    Apply(#[from] diesel::result::Error),
    /// The apply refused the upload before any op ran, a drift-refused table
    /// among the ones it names.
    #[error(transparent)]
    Refused(subql::patchset::ApplyError),
    /// Zstd compression or decompression of a bulk payload failed.
    #[error(transparent)]
    Compression(#[from] std::io::Error),
    /// The client's SQLite-dialect subscription query could not be reverse
    /// translated to Postgres for `subql`.
    #[error("subscription query translation failed: {0}")]
    Translate(String),
    /// A client subscription reads a bookkeeping table the server settles
    /// writes into, which no client may read (R77 decision 11).
    #[error("subscription reads the server's bookkeeping table `{0}`")]
    BookkeepingRead(String),
    /// A client subscription names a deployment-private audit table.
    #[error("subscription reads the server's audit table `{0}`")]
    AuditRead(String),
    /// A client subscription reads a table the drift guard refused, whose
    /// live shape no longer matches the catalog (R107 decision 6).
    #[error("subscription reads the refused table `{0}`")]
    RefusedRead(String),
    /// A client subscription reads a column the caller's kind holds no
    /// `SELECT` on (R108).
    #[error("subscription reads what its caller's kind may not: {0:?}")]
    NotGranted(crate::kind_grants::NotGranted),
    /// A database read the engine drove through its connector failed for one
    /// subscription, carrying the class the session's three dispositions act
    /// on (R89 decision 1).
    #[error("re-execution read failed for subscription {subscription}: {detail}")]
    Read {
        /// The subscription whose triggered read failed.
        subscription: SubscriptionId,
        /// How the failure should be answered.
        class: crate::reexec::ReadFailure,
        /// The connector's failure text.
        detail: String,
    },
    /// A seed or re-read result the engine refused to install.
    #[error("result installation refused: {0}")]
    Install(String),
}

impl From<subql::patchset::ApplyError> for MaterializerError {
    fn from(err: subql::patchset::ApplyError) -> Self {
        match err {
            subql::patchset::ApplyError::Diesel(err) => Self::Apply(err),
            refused => Self::Refused(refused),
        }
    }
}

/// One matched, folded patch produced by [`Materializer::dispatch`].
///
/// Phase 2 shares one folded payload across every matched consumer (no
/// per-session authorization yet), so the bytes are cloned per consumer.
#[derive(Debug, Clone)]
pub struct MatchedPatch {
    /// Consumer the event notified. Maps back to a `(session, subscription)`
    /// in the session layer.
    pub consumer_id: u64,
    /// Zstd-compressed patchset bytes ready to frame as a bulk payload.
    pub payload_zstd: Vec<u8>,
    /// Resume cursor for this event, its commit position in `Checkpoint::to_opaque` form.
    pub cursor: Vec<u8>,
    /// Whether this payload is a synthesized departure notice: the row still
    /// exists and merely left this consumer's window. The session layer does
    /// not put one through the read filter, per R44.
    pub departure: bool,
    /// Whether the consumer kept the row in its window through an update
    /// that changed only columns its client copy hides, so the payload tells
    /// it nothing when it could also see the row before (R108 decision P4).
    pub unseen: bool,
}

/// A runtime version column: a column resolved by name at run time.
#[derive(Debug, Clone)]
pub struct RuntimeVersionColumn {
    name: String,
}

impl VersionColumn for RuntimeVersionColumn {
    fn name(&self) -> &str {
        &self.name
    }
}

/// A [`WritableCatalog`] declared at run time, layered over a DDL-parsed schema.
///
/// The schema (from the DDL) supplies column order and primary keys. This
/// declares, on top, which tables accept mutations and which of them carry a
/// version column, since neither is derivable from column shapes alone. Build it
/// with [`RuntimeWritableCatalog::builder`].
#[derive(Debug, Clone, Default)]
pub struct RuntimeWritableCatalog {
    writable: HashSet<String>,
    versions: HashMap<String, String>,
}

impl RuntimeWritableCatalog {
    /// Start declaring a runtime write policy.
    #[must_use]
    pub fn builder() -> RuntimeWritableCatalogBuilder {
        RuntimeWritableCatalogBuilder::default()
    }
}

impl WritableCatalog for RuntimeWritableCatalog {
    type Version = RuntimeVersionColumn;

    fn is_writable(&self, table: &str) -> bool {
        self.writable.contains(table)
    }

    fn version_column(&self, table: &str) -> Option<RuntimeVersionColumn> {
        self.versions
            .get(table)
            .map(|name| RuntimeVersionColumn { name: name.clone() })
    }
}

/// Builder for [`RuntimeWritableCatalog`].
#[derive(Debug, Clone, Default)]
pub struct RuntimeWritableCatalogBuilder {
    inner: RuntimeWritableCatalog,
}

impl RuntimeWritableCatalogBuilder {
    /// Declare `table` writable with no version column of its own. Its version
    /// lives in an ancestor whose op the same changeset carries.
    #[must_use]
    pub fn writable(mut self, table: impl Into<String>) -> Self {
        self.inner.writable.insert(table.into());
        self
    }

    /// Declare `table` writable and carrying its own version column named
    /// `version_column`. Version-bearing updates and deletes on this table are
    /// conflict-checked against that column.
    #[must_use]
    pub fn versioned(
        mut self,
        table: impl Into<String>,
        version_column: impl Into<String>,
    ) -> Self {
        let table = table.into();
        self.inner.writable.insert(table.clone());
        self.inner.versions.insert(table, version_column.into());
        self
    }

    /// Finish building.
    #[must_use]
    pub fn build(self) -> RuntimeWritableCatalog {
        self.inner
    }
}

/// The write one op performs, carrying the row versions its verb is judged on.
///
/// The owned mirror of subql's `RowWrite`, which the write question is asked
/// through. Owned because a plan outlives the upload it was parsed from, and
/// shaped the same way for the same reason: a replacement is judged on two
/// versions, and pairing a verb with the wrong number of images is not
/// representable.
///
/// The column sets are the ones the statements the write runs name, so a
/// policy answering column privileges answers what the database will check.
/// The apply's `INSERT` names granted columns and its `UPDATE` sets only the
/// columns that change. Its `WHERE` reads the key, and the conflict probe
/// reads the version column beside it.
#[derive(Debug, Clone)]
pub(crate) enum PlannedWrite {
    /// Creating the row.
    Insert {
        /// The row as it will be.
        new: Vec<PgValue<Postgres>>,
        /// The columns the `INSERT` names.
        assigned: Vec<ColumnId>,
    },
    /// Replacing the row.
    ///
    /// A column the upload left out of both slots stays absent from each image
    /// until the session fills it from the stored row before judging the write.
    Update {
        /// The row as it is, from the old slots.
        old: Vec<PgValue<Postgres>>,
        /// The row as it will be, the changed columns over the old ones.
        new: Vec<PgValue<Postgres>>,
        /// The columns the `SET` assigns.
        assigned: Vec<ColumnId>,
        /// The columns the write reads.
        read: Vec<ColumnId>,
        /// The columns the upload left out of both slots, sorted.
        untouched: Vec<ColumnId>,
    },
    /// Removing the row.
    Delete {
        /// The row as it is.
        old: Vec<PgValue<Postgres>>,
        /// The columns the write reads.
        read: Vec<ColumnId>,
    },
}

/// One op parsed from a mutation upload, ready for the session write path.
#[derive(Debug, Clone)]
pub(crate) struct PlannedOp {
    /// Catalog id of the target table, naming the row the write check asks
    /// about.
    pub table_id: TableId,
    /// The write, and the row versions its verb is judged on.
    pub write: PlannedWrite,
    /// Present when this op must be conflict-checked (a version-bearing update
    /// or delete).
    pub conflict: Option<PlannedConflict>,
}

/// The read needed to detect a stale-version conflict for one op.
#[derive(Debug, Clone)]
pub(crate) struct PlannedConflict {
    /// Table carrying the version column.
    pub table: String,
    /// The table's catalog columns as a `SELECT` list, each one the writer's
    /// client copy hides read as `NULL`, which the conflicting row's re-read
    /// projects.
    pub select_list: Arc<str>,
    /// Version column name.
    pub version_column: String,
    /// The version column's catalog id, which the probe reads.
    pub version_id: ColumnId,
    /// The prior version value the client based its edit on.
    pub basis: WireValue,
    /// Primary-key column names, in order.
    pub pk_columns: Vec<String>,
    /// Primary-key values matching `pk_columns`.
    pub pk_values: Vec<WireValue>,
}

/// The parsed, schema-resolved ops of one mutation upload.
#[derive(Debug, Clone)]
pub(crate) struct WritePlan {
    /// Ops in upload order.
    pub ops: Vec<PlannedOp>,
    /// Per catalog table name, the columns its inserts left out that the
    /// caller's kind may read, compared with the stored row after the apply.
    pub insert_comparisons: HashMap<String, Vec<ColumnId>>,
    /// The upload in the catalog's shape, which the apply runs, when it names
    /// a table generating a column.
    pub catalog_shaped: Option<Vec<u8>>,
}

/// The current server row for a conflicting op.
#[derive(Debug, Clone)]
pub(crate) struct ServerRow {
    /// The current version value, rendered as text.
    pub version: String,
    /// The current row as a JSON object.
    pub row_json: String,
}

/// Outcome of probing one op for a stale-version conflict.
#[derive(Debug, Clone)]
pub(crate) enum ConflictProbe {
    /// The client's basis matches the current server version. Safe to apply.
    Clear,
    /// The basis is stale, or the row is gone. Carries the current row when it
    /// still exists.
    Stale(Option<ServerRow>),
}

/// The products of registering a client's SQLite-dialect subscription: the
/// classified registration plus the Postgres translation and binds it
/// registered.
///
/// Every later server-side read of the subscription query, the snapshot
/// above all, must use [`pg_sql`](Self::pg_sql) with
/// [`binds`](Self::binds): the client dialect never reaches a Postgres parser
/// or connection.
pub struct SqliteRegistration {
    /// The classified registration.
    pub registration: Registration,
    /// The subscription query reverse translated to Postgres, as a read runs
    /// it on the database.
    pub pg_sql: String,
    /// The client's binds as the Postgres values `pg_sql`'s placeholders take.
    pub binds: Vec<PgValue<Postgres>>,
}

/// Outcome of registering a subscription.
pub enum Registration {
    /// A row subscription the engine maintains directly, keyed for CDC routing.
    Row(SubscriptionId),
    /// A server-computed subscription: any tier whose answer the client cannot
    /// derive from replica rows. Aggregates grouped and ungrouped, extremes,
    /// and captured row-shaped reads all classify here, differing only in how
    /// their first answer is produced ([`SeedPlan`]).
    Computed(ComputedCapture),
}

impl Registration {
    /// The engine-assigned identity of either kind of registration.
    #[must_use]
    pub fn subscription_id(&self) -> SubscriptionId {
        match self {
            Self::Row(subscription) => *subscription,
            Self::Computed(capture) => capture.subscription_id,
        }
    }
}

/// A server-computed subscription awaiting its first answer.
pub struct ComputedCapture {
    /// Engine-assigned identity, one id space with row subscriptions.
    pub subscription_id: SubscriptionId,
    /// Consumer that registered it.
    pub consumer_id: u64,
    /// How the first answer is produced.
    pub seed: SeedPlan,
    /// Whether every read answers as the registering caller (R85), so a change
    /// of what that caller holds needs the subscription registered again.
    pub per_viewer: bool,
}

/// How a computed subscription's first answer is produced.
pub enum SeedPlan {
    /// An in-process fold (grouped or not): the session runs the bootstrap
    /// through its own connector outside the materializer lock, then installs
    /// the decoded rows with [`Materializer::install_fold_seed`]. The engine
    /// buffers changes that land during the read and reconciles them against
    /// the seed's stream position.
    Fold {
        /// Runnable seed query with per-column decode kinds. Zero
        /// `group_columns` means one seed row, an ungrouped total.
        bootstrap: AggregateBootstrap,
    },
    /// A scalar extreme (`MIN`/`MAX`): the session runs the read through its
    /// own connector under the subscribing caller's tier (R81 decision 2, a
    /// slow seed delays the caller who asked and nobody else) and installs
    /// the value with [`Materializer::install_scalar`]. Later triggered
    /// re-reads ride the engine's connector under the shared bound.
    Scalar {
        /// Bound query for the initial value, the same statement and binds
        /// later triggers run.
        query: subql::reexec::BoundQuery<Pg18>,
        /// Decode hint for the scalar result.
        kind: ScalarFamily,
    },
    /// A grouped extreme or a row read tier: the engine bootstraps it through
    /// its own connector inside [`Materializer::bootstrap_computed`].
    Snapshot,
}

/// The result of dispatching one CDC event, owed in full to its consumers even when `failure` is set.
pub struct Dispatched {
    /// Row patches to fan out to matched consumers.
    pub patches: Vec<MatchedPatch>,
    /// Matched consumers left without a patch because the event holds a value
    /// the replica cannot store. The session asks the row verdict and ends the
    /// ones it reaches.
    pub refused: Vec<u64>,
    /// Server-computed results that moved: fold deltas per group, replaced
    /// scalar extremes, re-read row answers, and keyed row changes, each
    /// already shaped for the wire.
    pub computed: Vec<ComputedChange>,
    /// Computed subscriptions whose cells could not be encoded.
    pub computed_refused: Vec<SubscriptionId>,
    /// Membership moves this event caused: a subscription's answer changed
    /// because a relationship row moved, or because a term seed reread found
    /// the subscriber's set changed, never because a row it reads changed
    /// (R27). Empty for every event until a membership term is registered.
    pub narrowings: Vec<TermMove>,
    /// What the oplog keeps for this event, its compressed patch included, or
    /// `None` when the event's table is absent from the catalog.
    pub record: Option<ChangeRecord>,
    /// The failure that stopped the queued reads, which stay queued for [`Materializer::resolve_reads`].
    pub failure: Option<MaterializerError>,
    /// The reads subql ended for good, whose subscriptions the engine no
    /// longer holds.
    pub stopped: Vec<EndedRead>,
}

/// A matched consumer and whether the row left its window rather than changing in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PatchTarget {
    consumer_id: u64,
    departure: bool,
    /// The update kept the row in the consumer's window.
    kept: bool,
}

/// An event's wire encodings, the fold built before the engine applies it so a
/// compression failure applies nothing.
struct Encoded {
    /// The compressed patchset every matched consumer shares and the oplog keeps.
    payload: Vec<u8>,
    /// The compressed departure notice, for an update only, since only an update moves a row out of a window.
    departure: Option<Vec<u8>>,
    /// The patchset for each distinct set of columns a partial reader's
    /// client copy shows of the event's table (R108 decision P2).
    narrowed: Vec<NarrowedPayload>,
}

/// One event's patchset as a client copy showing only `columns` receives it.
struct NarrowedPayload {
    /// Sorted.
    columns: Arc<[ColumnId]>,
    /// Compressed.
    bytes: Vec<u8>,
    /// The event is an update changing only columns outside `columns`.
    unseen: bool,
}

/// What one drain of the queued reads delivered, and the failure that
/// stopped it.
pub struct Drained {
    /// Every answer the drain installed before it stopped.
    pub computed: Vec<ComputedChange>,
    /// Computed subscriptions whose cells could not be encoded.
    pub computed_refused: Vec<SubscriptionId>,
    /// The failure that stopped the drain. Retryable reads stay queued.
    pub failure: Option<MaterializerError>,
    /// The reads subql ended for good, whose subscriptions the engine no
    /// longer holds.
    pub stopped: Vec<EndedRead>,
    /// Membership moves the term seed rereads of the drain found.
    pub narrowings: Vec<TermMove>,
}

/// A computed subscription whose read subql ended for good.
pub struct EndedRead {
    /// The subscription subql unregistered.
    pub subscription: SubscriptionId,
    /// The class of the failure that ended it.
    pub class: crate::reexec::ReadFailure,
    /// The failure, for the log.
    pub detail: String,
}

/// One server-computed result movement, ready to frame on the wire.
pub struct ComputedChange {
    /// The subscription whose answer moved.
    pub subscription_id: SubscriptionId,
    /// Consumer that owns it.
    pub consumer_id: u64,
    /// The typed movement in select order.
    pub change: AggregateChange,
}

/// The engine the materializer hosts: subql's auto-resolving wrapper in async
/// mode, which owns trigger servicing, per-subscription debounce, key
/// batching, and paging, driving `C` for every database read. The lock-held
/// read this implies is a recorded measured-risk item whose exit is
/// `docs/upstream-subql-nonblocking-read-tier-drive.md`.
type Engine<C> = AutoResolvingEngine<PgChangeEvent, DefaultIds, AsyncMode<C>>;

/// The connector shape the materializer drives: connetto's budget rides the
/// per-registration auth context, so every read the engine issues is bounded
/// by the tier of the caller who registered the subscription (R81).
pub trait ReadConnector:
    AsyncConnector<
        Version = Pg18,
        Checkpoint = subql::PgCommitPosition,
        AuthContext = crate::reexec::ConnettoReadSetup,
        Error: core::fmt::Display + crate::reexec::FailedRead + Send,
    > + Send
    + Sync
{
}

impl<C> ReadConnector for C where
    C: AsyncConnector<
            Version = Pg18,
            Checkpoint = subql::PgCommitPosition,
            AuthContext = crate::reexec::ConnettoReadSetup,
            Error: core::fmt::Display + crate::reexec::FailedRead + Send,
        > + Send
        + Sync
{
}

/// Hosts one `subql` engine over a Postgres-flavored catalog on the pgoutput
/// vehicle ([`PgChangeEvent`], the `pg_walstream` event type both matching and
/// emission consume), plus the write policy the mutation path consults.
pub struct Materializer<W = RuntimeWritableCatalog, C = crate::reexec::NoConnector>
where
    W: WritableCatalog,
    C: ReadConnector,
{
    engine: Engine<C>,
    /// The served catalog the process shares, of which the engine owns a
    /// copy. Emission, apply, and write planning read it directly rather
    /// than through the engine.
    catalog: Arc<PgDieselDatabase>,
    /// Every catalog table's columns, shared with the session, which reads
    /// them without the materializer's lock.
    shapes: Arc<CatalogShapes>,
    write: W,
    /// The deployment's caller mapping: how the client's local caller function
    /// (the no-arg SQLite function R40 registers) reverse translates into
    /// `current_setting('app.user_id', true)`, so a membership subquery reaches
    /// Postgres as SQL the classifier reads. `None` for a deployment serving no
    /// membership term, where a subscription never names the caller.
    caller: Option<CallerMappings>,
    audit_tables: Vec<(TableId, &'static str)>,
    storage_layouts: HashMap<SubscriptionId, StorageLayout>,
    computed_columns: HashMap<SubscriptionId, Vec<ColumnType>>,
    storage_encoder: StorageEncoder,
    /// The tables refused while this process runs, which the apply path, the
    /// subscribe gate and the ingest loop all consult.
    refused: RefusedSet,
    reach: Option<Arc<dyn RulesReach>>,
    /// The tables each registered subscription reads, for tearing down every
    /// subscription a refusal reaches.
    reads: HashMap<SubscriptionId, Vec<TableId>>,
    rules_generation: u64,
    rules_snapshots: HashMap<SubscriptionId, u64>,
    /// What each caller kind's role holds on every served table, read from
    /// the last live database the server followed. `None` before one is
    /// followed or for a deployment mapping no caller, where the database
    /// alone answers.
    grants: Option<crate::kind_grants::KindGrants>,
    /// The row subscriptions whose caller's kind shows some table only in
    /// part, by consumer, each with its subscription and that kind.
    partial_readers: HashMap<u64, (SubscriptionId, CallerKind)>,
    /// The deployment read rules are judged by, which a durable compiler needs too.
    deployment: Option<Box<Deployment>>,
    /// The access rules last followed, applied to each durable compiler.
    followed_rules: Option<FollowedRules>,
}

/// Applies the access rules a materializer last followed to a durable compiler.
type FollowedRules = Arc<dyn Fn(&mut crate::durable::DurableCompiler) + Send + Sync>;

/// The caller a subscription is planned for.
#[derive(Clone, Copy, Debug)]
pub struct RequestCaller<'a> {
    /// The kind whose role the subscription reads as.
    pub kind: CallerKind,
    /// The caller settings used for this registration.
    pub request: &'a Request,
}

/// How the client's caller functions reverse translate into the session
/// settings the server binds, under the deployment description the client
/// build translated them with.
#[derive(Clone, Debug)]
pub struct CallerMappings {
    /// Boxed, since the options are some 650 bytes and every materializer
    /// carries them inside the server's assembly future.
    options: Box<Pg2SqliteOptions>,
    /// The role each kind's reads run as, which subql plans each membership
    /// term for.
    kind_roles: KindRoles,
}

impl CallerMappings {
    /// The caller functions for the deployment's roles and settings.
    ///
    /// # Errors
    ///
    /// As [`connetto_translate::deployment`].
    pub fn of(
        reader_role: &str,
        kind_roles: &KindRoles,
        unset: connetto_core::auth::UnsetSettings,
    ) -> Result<Self, connetto_translate::SchemaError> {
        Ok(Self {
            options: Box::new(connetto_translate::query_options(
                reader_role,
                kind_roles,
                unset,
            )?),
            kind_roles: kind_roles.clone(),
        })
    }

    /// The replica function standing for `setting`.
    fn function(&self, setting: &str) -> Option<&str> {
        self.options
            .find_session_variable(setting)
            .map(|mapping| mapping.sqlite_function.as_str())
    }
}

impl Materializer<RuntimeWritableCatalog> {
    /// Assemble a materializer over the served catalog, starting with an
    /// empty write policy and no re-execution connector.
    #[cfg(feature = "test-seams")]
    #[must_use]
    pub fn builder(catalog: Arc<PgDieselDatabase>) -> MaterializerBuilder {
        Self::builder_seam(catalog)
    }

    /// The crate-internal half of the same assembly, for the production
    /// paths that stay in this crate.
    #[cfg(not(feature = "test-seams"))]
    #[must_use]
    pub(crate) fn builder(catalog: Arc<PgDieselDatabase>) -> MaterializerBuilder {
        Self::builder_seam(catalog)
    }

    fn builder_seam(catalog: Arc<PgDieselDatabase>) -> MaterializerBuilder {
        MaterializerBuilder {
            catalog,
            declared: None,
            write: RuntimeWritableCatalog::default(),
            deployment: None,
            caller: None,
            connector: crate::reexec::NoConnector,
            audit_tables: &[],
            reach: None,
        }
    }
}

impl<W: WritableCatalog, C: ReadConnector> Materializer<W, C> {
    fn build(builder: MaterializerBuilder<W, C>) -> Result<Self, MaterializerError> {
        let MaterializerBuilder {
            catalog,
            declared,
            write,
            deployment,
            caller,
            connector,
            audit_tables,
            reach,
        } = builder;
        let mut shapes = CatalogShapes::of(&catalog)
            .map_err(|err| MaterializerError::Catalog(err.to_string()))?;
        if let Some(caller) = &caller {
            shapes = shapes.showing(
                &catalog,
                declared.as_deref().unwrap_or(&catalog),
                &caller.kind_roles,
            );
        }
        let mut private_tables = Vec::with_capacity(audit_tables.len());
        for name in audit_tables {
            let id = catalog_helpers::table_id::<Postgres>(&catalog, name).ok_or_else(|| {
                MaterializerError::Catalog(format!("audit table {name} has no catalog declaration"))
            })?;
            private_tables.push((id, *name));
        }
        if let Some(marker) =
            catalog_helpers::table_id::<Postgres>(&catalog, crate::epoch::POLICY_CHANGES_TABLE)
        {
            private_tables.push((marker, crate::epoch::POLICY_CHANGES_TABLE));
        }
        for name in [
            "connetto_sync_events",
            "connetto_sync_event_writes",
            "connetto_sync_event_downloads",
        ] {
            if let Some(identity) = catalog_helpers::table_id::<Postgres>(&catalog, name) {
                private_tables.push((identity, name));
            }
        }
        let mut engine = SubscriptionEngine::new(PgDieselDatabase::clone(&catalog));
        if let Some(deployment) = &deployment {
            engine = engine.with_deployment(deployment.clone());
        }
        Ok(Self {
            engine: AutoResolvingEngine::new(engine, AsyncMode::new(connector)),
            catalog,
            shapes: Arc::new(shapes),
            write,
            caller,
            audit_tables: private_tables,
            storage_layouts: HashMap::new(),
            computed_columns: HashMap::new(),
            storage_encoder: StorageEncoder::new(),
            refused: RefusedSet::default(),
            reach,
            reads: HashMap::new(),
            rules_generation: 0,
            rules_snapshots: HashMap::new(),
            grants: None,
            partial_readers: HashMap::new(),
            deployment: deployment.map(Box::new),
            followed_rules: None,
        })
    }

    /// A compiler for the durable engine over the same catalog, deployment and followed access rules as this materializer's engine.
    pub(crate) fn durable_compiler(&self) -> crate::durable::DurableCompiler {
        let mut compiler = SubscriptionEngine::new(PgDieselDatabase::clone(&self.catalog));
        if let Some(deployment) = &self.deployment {
            compiler = compiler.with_deployment(Deployment::clone(deployment));
        }
        if let Some(follow) = &self.followed_rules {
            follow(&mut compiler);
        }
        compiler
    }

    /// Register a subscription from `caller`'s SQLite-dialect `SELECT` and its
    /// bind values.
    ///
    /// The query is reverse translated to Postgres against this materializer's
    /// catalog with its `?` and `?N` placeholders mapped to `$N`, and the
    /// binds ride the registration natively as the typed subql values their
    /// placeholders take, so no bind value is ever rendered into SQL text. The
    /// client speaks its native SQLite dialect, the same one it runs against
    /// its local replica, and the server owns translation because it owns the
    /// schema. The returned [`SqliteRegistration`] carries the translation and
    /// the binds for every later consumer of the query, the snapshot read
    /// above all.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Translate`] when the SQLite query does not parse
    /// or cannot be translated, and [`MaterializerError::Register`] when
    /// `subql` rejects the SELECT or the binds do not pair with its
    /// placeholders.
    pub fn register_sqlite(
        &mut self,
        consumer_id: u64,
        caller: RequestCaller<'_>,
        sqlite_sql: &str,
        binds: &[SqliteValue],
        budget: ReadBudget,
    ) -> Result<SqliteRegistration, MaterializerError> {
        let translated = self.translate_subscription(sqlite_sql, Some(caller.kind))?;
        let binds = translated.binds(binds);
        let registration = self.register_translated(
            consumer_id,
            Some(caller),
            &translated.sql,
            &binds,
            None,
            budget,
            None,
        )?;
        Ok(SqliteRegistration {
            registration,
            pg_sql: translated.read_sql,
            binds,
        })
    }

    /// Reverse translate one SQLite-dialect `SELECT` into the Postgres SQL
    /// that `subql` parses, using this materializer's catalog for
    /// schema-aware translation. Placeholders translate as syntax, values
    /// never enter the SQL: SQLite `?` and `?N` become Postgres `$N`, with
    /// bare `?` numbered by SQLite's own assignment rule. A row query from a
    /// caller of `kind` reads the columns that kind's client copy shows.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Translate`] when the query does not parse as a
    /// single SQLite statement or cannot be reverse translated (a named
    /// parameter form such as `:name` is one such case), and
    /// [`MaterializerError::NotGranted`] when `kind`'s client copy cannot
    /// hold the rows it asks for.
    pub fn translate_subscription(
        &self,
        sqlite_sql: &str,
        kind: Option<CallerKind>,
    ) -> Result<TranslatedQuery, MaterializerError> {
        let ReversedStatement {
            mut statement,
            parameters,
        } = translate_select(&self.catalog, self.caller.as_ref(), sqlite_sql)?;
        if let Some(error) = private_relations(&statement, &self.catalog, &self.audit_tables) {
            return Err(error);
        }
        let shape = crate::subscription_shape::classify(self.catalog.as_ref(), &statement);
        let version = |table| {
            let name = catalog_helpers::table_name::<Pg18>(&self.catalog, table)?;
            let version = self.write.version_column(&name)?;
            catalog_helpers::column_id::<Postgres>(&self.catalog, table, version.name())
        };
        widen_column_subset(&self.catalog, &self.shapes, &mut statement, kind, version)
            .map_err(MaterializerError::NotGranted)?;
        Ok(TranslatedQuery::new(statement, parameters, shape))
    }

    /// The durable request for the translated waking query `pg_sql` with `binds`, read as `caller` and stating `seed`, whose read rule subql folds into its filter (R101).
    ///
    /// The query is refused exactly as a live subscription of it by the same caller would be, which a registration tried and withdrawn at once settles.
    ///
    /// # Errors
    ///
    /// [`MaterializerError`] when the query reads a refused table, reads what the caller's kind may not, or does not register.
    pub(crate) fn durable_request(
        &mut self,
        consumer_id: u64,
        caller: RequestCaller<'_>,
        pg_sql: &str,
        binds: &[PgValue<Postgres>],
        seed: TermSeed,
    ) -> Result<SubscriptionRequest<DefaultIds, Pg18>, MaterializerError> {
        let reads = read_tables(&self.catalog, pg_sql);
        if let Some(name) = reads
            .iter()
            .filter_map(|id| catalog_helpers::table_name::<Pg18>(&self.catalog, *id))
            .find(|name| self.refused.refuses(name))
        {
            return Err(MaterializerError::RefusedRead(name));
        }
        let request = seeded(
            self.request(consumer_id, Some(caller), pg_sql)
                .binds(binds.to_vec()),
            Some(seed),
        );
        let registered = self.register_request(
            consumer_id,
            request.clone(),
            ReadBudget::new(core::time::Duration::from_secs(5)),
            Some((caller.kind, reads.as_slice())),
        )?;
        self.unregister(registered.subscription_id());
        Ok(request)
    }

    /// The client-dialect name of the deployment's identity function, or
    /// `None` for a deployment serving no membership term.
    #[must_use]
    pub fn caller_function(&self) -> Option<&str> {
        self.caller
            .as_ref()
            .and_then(|caller| caller.function(connetto_core::auth::DEFAULT_USER_SETTING))
    }

    /// The client-dialect name of the deployment's subject-set function, or
    /// `None` when it binds no subject set.
    #[must_use]
    pub fn subject_set_function(&self) -> Option<&str> {
        self.caller
            .as_ref()
            .and_then(|caller| caller.function(connetto_core::auth::DEFAULT_LINK_IDS_SETTING))
    }
}

/// Assembles one [`Materializer`]. The served catalog goes on
/// [`Materializer::builder`], and the write policy, the translation pieces,
/// and the re-execution connector go on setters.
pub struct MaterializerBuilder<W = RuntimeWritableCatalog, C = crate::reexec::NoConnector>
where
    W: WritableCatalog,
    C: ReadConnector,
{
    catalog: Arc<PgDieselDatabase>,
    declared: Option<Arc<PgDieselDatabase>>,
    write: W,
    deployment: Option<Deployment>,
    caller: Option<CallerMappings>,
    connector: C,
    audit_tables: &'static [&'static str],
    reach: Option<Arc<dyn RulesReach>>,
}

impl<W: WritableCatalog, C: ReadConnector> MaterializerBuilder<W, C> {
    /// The writable tables and their version columns.
    #[must_use]
    pub fn with_write_catalog<T: WritableCatalog>(self, write: T) -> MaterializerBuilder<T, C> {
        let Self {
            catalog,
            declared,
            deployment,
            caller,
            connector,
            audit_tables,
            reach,
            ..
        } = self;
        MaterializerBuilder {
            catalog,
            declared,
            write,
            deployment,
            caller,
            connector,
            audit_tables,
            reach,
        }
    }

    /// The catalog the replica schema is translated from, the served one
    /// otherwise.
    #[must_use]
    pub fn with_declared(mut self, declared: Arc<PgDieselDatabase>) -> Self {
        self.declared = Some(declared);
        self
    }

    /// The deployment used to plan subscriptions.
    #[must_use]
    pub fn with_deployment(mut self, deployment: Deployment) -> Self {
        self.deployment = Some(deployment);
        self
    }

    /// The caller mapping reverse translation rewrites the client's local
    /// caller function with.
    #[must_use]
    pub fn with_caller(mut self, caller: CallerMappings) -> Self {
        self.caller = Some(caller);
        self
    }

    /// Keep the deployment's audit tables private to internal registrations.
    #[must_use]
    pub fn with_audit_schema<A: crate::audit::ConnettoAuditSchema>(mut self) -> Self {
        self.audit_tables = A::TABLES;
        self
    }

    /// The policy reach shared with authorization.
    #[must_use]
    pub fn with_policy_reach<P: PolicyReach + Send + Sync + 'static>(
        mut self,
        reach: Arc<P>,
    ) -> Self {
        self.reach = Some(reach);
        self
    }

    /// The connector the engine's computed tiers read through.
    #[must_use]
    pub fn with_read_connector<T: ReadConnector>(self, connector: T) -> MaterializerBuilder<W, T> {
        let Self {
            catalog,
            declared,
            write,
            deployment,
            caller,
            audit_tables,
            reach,
            ..
        } = self;
        MaterializerBuilder {
            catalog,
            declared,
            write,
            deployment,
            caller,
            connector,
            audit_tables,
            reach,
        }
    }

    /// Build the materializer.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Catalog`] when the catalog lacks an audit table
    /// or cannot name a table's columns.
    pub fn build(self) -> Result<Materializer<W, C>, MaterializerError> {
        Materializer::<W, C>::build(self)
    }
}

/// A client's SQLite-dialect query reverse translated into Postgres, with
/// what each of its placeholders takes.
#[derive(Debug, Clone)]
pub struct TranslatedQuery {
    /// The Postgres statement subql registers, each SQLite bind index kept as
    /// `$N`, whose type subql infers from what it meets.
    pub sql: String,
    /// The Postgres statement a read runs on the database, each `$N` whose
    /// bind is text Postgres does not compare with its column cast to the
    /// column's type, since a bind reaches Postgres already typed.
    pub read_sql: String,
    /// What `$N` takes, keyed by `N`, for each placeholder pg2sqlite could
    /// pair with one column.
    pub parameters: BTreeMap<u32, ParameterType>,
    /// The answer layout the query has over the served catalog.
    pub shape: SubscriptionShape,
}

impl TranslatedQuery {
    /// The translation of `statement`, whose placeholders take `parameters`
    /// and whose answer has `shape`.
    pub(crate) fn new(
        statement: Statement,
        parameters: BTreeMap<u32, ParameterType>,
        shape: SubscriptionShape,
    ) -> Self {
        let sql = statement.to_string();
        let mut read = statement;
        cast_text_parameters(&mut read, &parameters);
        Self {
            sql,
            read_sql: read.to_string(),
            parameters,
            shape,
        }
    }

    /// The client's `binds` as the Postgres values `sql`'s placeholders take.
    ///
    /// A client binds a value in the shape its replica stores it, so a bind
    /// meeting a column the replica stores differently is read back: sixteen
    /// bytes for a `uuid`, an integer of minor units for a `NUMERIC` and an
    /// integer for a `boolean`. A text bind the statement casts keeps its
    /// text. Every other bind keeps its wire type, and one that does not read
    /// back is left for the engine or the database to refuse.
    #[must_use]
    pub fn binds(&self, binds: &[SqliteValue]) -> Vec<PgValue<Postgres>> {
        (1..)
            .zip(binds)
            .map(|(number, bind)| pg_bind(bind, self.parameters.get(&number)))
            .collect()
    }
}

/// `bind` as the Postgres value it stands for in the column `parameter`
/// meets.
fn pg_bind(bind: &SqliteValue, parameter: Option<&ParameterType>) -> PgValue<Postgres> {
    let storage = parameter.map(|parameter| &parameter.storage);
    let data_type = parameter.map(|parameter| &parameter.data_type);
    match (bind, storage, data_type) {
        (SqliteValue::Blob(bytes), Some(ColumnStorage::UuidBlob), _) => {
            crate::pk::uuid_from_blob(bytes)
        }
        (SqliteValue::Integer(units), Some(ColumnStorage::MinorUnits { scale }), _) => {
            crate::pk::decimal_from_minor_units(*units, *scale)
        }
        (SqliteValue::Integer(value), _, Some(DataType::Bool | DataType::Boolean)) => {
            PgValue::Bool(*value != 0)
        }
        (SqliteValue::Null, ..) => PgValue::Null,
        (SqliteValue::Integer(value), ..) => PgValue::Int(*value),
        (SqliteValue::Real(value), ..) => PgValue::Float(*value),
        (SqliteValue::Text(value), ..) => PgValue::String(value.clone()),
        (SqliteValue::Blob(bytes), ..) => PgValue::Bytes(bytes.clone()),
    }
}

/// Casts each `$N` of `statement` whose column the replica stores as text
/// but Postgres compares only with its own type, an enum, a domain, a
/// temporal, an interval, a JSON or a text `uuid`, to that column's type, so
/// the text the client binds reads as the column's value.
fn cast_text_parameters(statement: &mut Statement, parameters: &BTreeMap<u32, ParameterType>) {
    let _: core::ops::ControlFlow<()> = sqlparser_walk::walk_expressions_mut(statement, |expr| {
        if let Expr::Value(value) = expr
            && let SqlValue::Placeholder(token) = &value.value
            && let Some(parameter) = token
                .strip_prefix('$')
                .and_then(|number| number.parse().ok())
                .and_then(|number: u32| parameters.get(&number))
            && matches!(
                parameter.storage,
                ColumnStorage::Direct | ColumnStorage::UuidText
            )
            && matches!(
                parameter.data_type,
                DataType::Custom(..)
                    | DataType::Date
                    | DataType::Time(..)
                    | DataType::Timestamp(..)
                    | DataType::Interval { .. }
                    | DataType::JSON
                    | DataType::JSONB
                    | DataType::Uuid
            )
        {
            let placeholder = core::mem::replace(expr, Expr::value(SqlValue::Null));
            *expr = Expr::Cast {
                kind: CastKind::Cast,
                expr: Box::new(placeholder),
                data_type: parameter.data_type.clone(),
                format: None,
            };
        }
        core::ops::ControlFlow::Continue(())
    });
}

/// One term's seed: the compared columns and the value rows the caller's
/// subjects currently match, each row carrying the subject that grants it, one
/// value per subject column, and then one cell per column in the stated order.
pub type TermValueRows = (Vec<String>, Vec<subql::StatedTermRow<Pg18>>);

/// What a term registration is seeded with: the value a caller comparison
/// admits, the subjects a membership subquery matches the caller by, and the
/// values each compared column currently admits, read from the membership
/// table as the caller.
#[derive(Clone)]
pub struct TermSeed {
    /// The one value a caller comparison admits, typed at the compared
    /// column's kind (see [`typed_subscriber`]), and `None` when no term
    /// compares the caller. One value rather than a set, because the
    /// registered SQL compares one session value, so a union there would
    /// deliver rows the source query does not.
    pub subscriber: Option<PgValue<Postgres>>,
    /// One row per share link the caller holds, its `namespace_id` and `id`
    /// in the order the deployment declares `app.link_ids`'s fields. A
    /// membership row naming any of them admits rows, so a link left out
    /// admits fewer rows than the query itself returns.
    pub subject_rows: Vec<Vec<PgValue<Postgres>>>,
    /// Per term, its columns and value rows.
    pub term_values: Vec<TermValueRows>,
}

/// Build one subject value at the subject column's own scalar kind.
///
/// `TermKey::String` and `TermKey::Uuid` are different variants inside subql's
/// lookup, so a string subject against a column of another kind admits nobody
/// in silence. `None` refuses the term instead: a subject that cannot be read
/// at the column's kind cannot be a member.
#[must_use]
pub fn typed_subscriber(identity: &str, kind: ScalarFamily) -> Option<PgValue<Postgres>> {
    match kind {
        ScalarFamily::String => Some(PgValue::String(identity.to_owned())),
        ScalarFamily::Uuid => uuid::Uuid::parse_str(identity)
            .ok()
            .map(|uuid| PgValue::Uuid(uuid.into_bytes().into())),
        ScalarFamily::Int => identity.parse().ok().map(PgValue::Int),
        _ => None,
    }
}

/// Resolve subql's narrowing ids to catalog names, so the session builds the
/// affected-rows reads without holding the materializer lock (R27). The
/// table keeps its id too, which the session's reads index by.
fn term_moves(db: &PgDieselDatabase, narrowings: &[subql::TermNarrowing<Pg18>]) -> Vec<TermMove> {
    narrowings
        .iter()
        .map(|narrowing| TermMove {
            sub_id: narrowing.subscription,
            table_id: narrowing.table,
            table: catalog_helpers::table_name::<Pg18>(db, narrowing.table).unwrap_or_default(),
            pairs: narrowing
                .columns
                .iter()
                .zip(&narrowing.values)
                .map(|(column, value)| {
                    (
                        catalog_helpers::column_name::<Pg18>(db, narrowing.table, *column)
                            .unwrap_or_default(),
                        value.clone(),
                    )
                })
                .collect(),
            entered: narrowing.entered,
        })
        .collect()
}

/// One membership move [`Materializer::dispatch`] reported, with subql's ids
/// resolved to catalog names so the session can build the affected-rows reads
/// without holding the materializer lock.
pub struct TermMove {
    /// The engine subscription whose answer moved.
    pub sub_id: SubscriptionId,
    /// The subscribed table's catalog id.
    pub table_id: TableId,
    /// The subscribed table, by catalog name.
    pub table: String,
    /// The compared columns and the value each now matches or stopped
    /// matching, pairwise in the filter's order. A composite membership key
    /// moves as a whole tuple, so the affected-rows read must constrain on
    /// every pair or it re-reads on half a key.
    pub pairs: Vec<(String, PgValue<Postgres>)>,
    /// Whether the tuple entered.
    pub entered: bool,
}

/// The subscription's own SELECT with `AND <column> = <value>` conjoined per
/// moved pair, so the rest of the filter still applies to a moved row (R27
/// decision 2) and a composite membership key constrains on every column.
///
/// Each value rides as a SQL literal built from the AST, never by string
/// interpolation, and the query's `$N` placeholders are untouched, so the
/// subscription's own binds still pair. `None` for an empty pair list and
/// when a value's kind has no literal, which subql's term keys exclude at
/// registration.
#[must_use]
pub fn narrowed_sql(pg_sql: &str, pairs: &[(String, PgValue<Postgres>)]) -> Option<String> {
    if pairs.is_empty() {
        return None;
    }
    let mut statements = Parser::parse_sql(&PostgreSqlDialect {}, pg_sql).ok()?;
    let [Statement::Query(query)] = statements.as_mut_slice() else {
        return None;
    };
    let SetExpr::Select(select) = query.body.as_mut() else {
        return None;
    };
    for (column, value) in pairs {
        let narrowing = Expr::BinaryOp {
            left: Box::new(Expr::Identifier(sqlparser::ast::Ident::with_quote(
                '"', column,
            ))),
            op: BinaryOperator::Eq,
            right: Box::new(value_literal(value)?),
        };
        select.selection = Some(match select.selection.take() {
            Some(existing) => Expr::BinaryOp {
                left: Box::new(Expr::Nested(Box::new(existing))),
                op: BinaryOperator::And,
                right: Box::new(narrowing),
            },
            None => narrowing,
        });
    }
    Some(statements[0].to_string())
}

/// One term value as a SQL literal expression. Every kind subql admits as a
/// term key renders: temporal, interval and uuid kinds ride as quoted strings,
/// which PostgreSQL casts against the compared column, and bytes as `\x`
/// bytea input. `Missing`, `Null`, floats and json are not term keys.
fn value_literal(value: &PgValue<Postgres>) -> Option<Expr> {
    use sqlparser::ast::Value as AstValue;
    let literal = match value {
        PgValue::Bool(b) => AstValue::Boolean(*b),
        PgValue::Int(i) => AstValue::Number(i.to_string(), false),
        PgValue::Decimal(d) => AstValue::Number(d.to_string(), false),
        PgValue::String(s) => AstValue::SingleQuotedString(s.clone()),
        PgValue::Uuid(u) => AstValue::SingleQuotedString(u.to_string()),
        PgValue::Timestamp(t) => AstValue::SingleQuotedString(t.to_string()),
        PgValue::TimestampTz(t) => AstValue::SingleQuotedString(t.to_string()),
        PgValue::Date(d) => AstValue::SingleQuotedString(d.to_string()),
        PgValue::Time(t) => AstValue::SingleQuotedString(t.to_string()),
        PgValue::Interval(i) => AstValue::SingleQuotedString(i.to_string()),
        PgValue::Bytes(bytes) => {
            use core::fmt::Write;
            let mut hex = String::with_capacity(bytes.len() * 2 + 2);
            hex.push_str("\\x");
            for byte in bytes {
                let _ = write!(hex, "{byte:02x}");
            }
            AstValue::SingleQuotedString(hex)
        }
        PgValue::Missing
        | PgValue::Null
        | PgValue::Float(_)
        | PgValue::Json(_)
        | PgValue::Jsonb(_) => return None,
        // Postgres teaches subql no custom scalars, so the variant's payload
        // is uninhabited and this arm exists only to be total.
        PgValue::Custom(never) => match *never {},
    };
    Some(Expr::Value(literal.into()))
}

/// Whether `table` is a bot registry table a client writes (R91), the codes
/// and the installations.
///
/// connetto appends the registry tables to every schema, so a deployment's
/// writable catalog never names them. These are still admitted as mutation
/// targets, and their rows are gated by the deployment's rules and the cap.
/// A bot and its list are written by the server alone and stay refused.
fn registry_table(table: &str) -> bool {
    connetto_core::bots::CLIENT_WRITTEN_REGISTRY_TABLES.contains(&table)
}

impl<W, C> Materializer<W, C>
where
    W: WritableCatalog,
    C: ReadConnector,
{
    /// The served catalog this materializer matches against.
    ///
    /// The visibility seam reads column values off a change event across an
    /// await, so it shares the catalog instead of holding the materializer's
    /// mutex.
    pub const fn catalog(&self) -> &Arc<PgDieselDatabase> {
        &self.catalog
    }

    /// Every catalog table's columns, which the session reads by table id
    /// without the materializer's lock.
    pub(crate) const fn shapes(&self) -> &Arc<CatalogShapes> {
        &self.shapes
    }

    /// Plan under the caller's request and track the columns its read policy reads.
    fn request(
        &self,
        consumer_id: u64,
        requester: Option<RequestCaller<'_>>,
        sql: &str,
    ) -> SubscriptionRequest<DefaultIds, Pg18> {
        let mut request = SubscriptionRequest::new(consumer_id, sql);
        let Some(requester) = requester else {
            return request;
        };
        if let Some(table) = narrowed_table(&self.catalog, &self.shapes, sql, requester.kind) {
            let names = self.shapes.shape(table).column_names();
            let columns = self
                .reach
                .as_ref()
                .and_then(|reach| reach.policy_columns(table, requester.request));
            let tracked = match columns {
                Some(columns) => names
                    .iter()
                    .zip(0..)
                    .filter(|(_, column)| columns.contains(column))
                    .map(|(name, _)| name.clone())
                    .collect(),
                None => names.to_vec(),
            };
            request = request.tracked_columns(tracked);
        }
        request.request(requester.request.clone())
    }

    /// Register an internal subscription with the default read budget.
    ///
    /// A row subscription returns [`Registration::Row`] with its
    /// [`SubscriptionId`]. Every other accepted shape returns
    /// [`Registration::Computed`], whose [`SeedPlan`] says how the first
    /// answer is produced.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Register`] when `subql` rejects the SELECT.
    pub fn register(
        &mut self,
        consumer_id: u64,
        select_sql: &str,
    ) -> Result<Registration, MaterializerError> {
        self.register_request(
            consumer_id,
            self.request(consumer_id, None, select_sql),
            ReadBudget::new(core::time::Duration::from_secs(5)),
            None,
        )
    }

    /// Observes a courier receipt, which the engine matches from the change stream.
    ///
    /// # Errors
    /// Returns an error when the query cannot be registered.
    pub fn register_courier_receipt(
        &mut self,
        consumer_id: u64,
        writer: i64,
        sequence: i64,
        budget: ReadBudget,
    ) -> Result<Registration, MaterializerError> {
        self.register_translated(
            consumer_id,
            None,
            crate::audit::SyncStore::COURIER_RECEIPT_FILTER_SQL,
            &[PgValue::Int(writer), PgValue::Int(sequence)],
            None,
            budget,
            None,
        )
    }

    /// Register one built [`SubscriptionRequest`], classifying the engine's
    /// tier into a [`Registration`]. `budget` bounds every database read the
    /// engine will ever run for this subscription, and `reader` names the
    /// caller's kind and the tables the statement reads, whose privileges the
    /// registration is checked against.
    fn register_request(
        &mut self,
        consumer_id: u64,
        request: SubscriptionRequest<DefaultIds, Pg18>,
        budget: ReadBudget,
        reader: Option<(CallerKind, &[TableId])>,
    ) -> Result<Registration, MaterializerError> {
        self.register_request_with(
            consumer_id,
            request,
            crate::reexec::ConnettoReadSetup::of(budget),
            reader,
        )
    }

    /// Register one built request under a supplied read setup, classifying the
    /// engine's tier into a [`Registration`]. The setup is stored as the
    /// subscription's auth context and re-presented to the connector on every
    /// read, which is what carries a per-viewer identity (R85).
    ///
    /// A registration reading a column the caller's kind holds no `SELECT` on
    /// is withdrawn and refused, since `PostgreSQL` would refuse its reads.
    fn register_request_with<R>(
        &mut self,
        consumer_id: u64,
        request: R,
        setup: crate::reexec::ConnettoReadSetup,
        reader: Option<(CallerKind, &[TableId])>,
    ) -> Result<Registration, MaterializerError>
    where
        R: subql::RegistrationRequest<DefaultIds, Pg18>,
    {
        let registered = self.engine.register(request, setup)?;
        if let (Some((kind, tables)), Some(grants)) = (reader, &self.grants)
            && let Err(refusal) = tables.iter().try_for_each(|table| {
                grants.read(kind, *table, registered.columns_read.get(*table))
            })
        {
            self.engine
                .unregister_subscription(registered.subscription_id);
            return Err(MaterializerError::NotGranted(refusal));
        }
        let subscription_id = registered.subscription_id;
        let needs_layout = match &registered.tier {
            Tier::InProcess(served) => served.aggregate_bootstrap.is_some(),
            Tier::Scalar { .. } | Tier::GroupedScalar { .. } => true,
            Tier::KeyedRows { .. } | Tier::WholeRows { .. } => false,
        };
        if needs_layout
            && !registered
                .storage_layout
                .as_ref()
                .is_some_and(fold_layout_complete)
        {
            self.engine.unregister_subscription(subscription_id);
            return Err(MaterializerError::Install(
                "computed select list cannot be laid out".to_owned(),
            ));
        }
        if let Some(layout) = registered.storage_layout {
            self.computed_columns.insert(
                subscription_id,
                layout
                    .outputs()
                    .iter()
                    .map(|output| {
                        output.map_or(ColumnType::Any, |storage| match storage.storage_class() {
                            StorageClass::Integer => ColumnType::Integer,
                            StorageClass::Real => ColumnType::Real,
                            StorageClass::Text => ColumnType::Text,
                            StorageClass::Blob => ColumnType::Blob,
                        })
                    })
                    .collect(),
            );
            self.storage_layouts.insert(subscription_id, layout);
        }
        self.rules_snapshots
            .insert(subscription_id, self.rules_generation);
        Ok(match registered.tier {
            Tier::InProcess(served) => match served.aggregate_bootstrap {
                Some(bootstrap) => Registration::Computed(ComputedCapture {
                    subscription_id,
                    consumer_id,
                    seed: SeedPlan::Fold { bootstrap },
                    per_viewer: false,
                }),
                None => Registration::Row(subscription_id),
            },
            Tier::Scalar { query, column_kind } => Registration::Computed(ComputedCapture {
                subscription_id,
                consumer_id,
                seed: SeedPlan::Scalar {
                    query,
                    kind: column_kind,
                },
                per_viewer: false,
            }),
            Tier::GroupedScalar { .. } | Tier::KeyedRows { .. } | Tier::WholeRows { .. } => {
                Registration::Computed(ComputedCapture {
                    subscription_id,
                    consumer_id,
                    seed: SeedPlan::Snapshot,
                    per_viewer: false,
                })
            }
        })
    }

    /// Install a scalar extreme's seed value, read by the session through its
    /// own connector under the subscribing caller's tier.
    ///
    /// Returns `None` when a change the read missed removed its answer, so the
    /// caller reads again.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Install`] when the subscription is unknown or is
    /// not a scalar read.
    pub fn install_scalar(
        &mut self,
        subscription_id: SubscriptionId,
        value: PgValue<Postgres>,
        fence: Option<subql::PgSnapshotFence>,
    ) -> Result<Option<ComputedChange>, MaterializerError> {
        let installed = subql::Install::install(
            &mut self.engine,
            subscription_id,
            subql::ScalarInstall {
                value,
                checkpoint: None,
                fence,
            },
        )
        .map_err(|err| MaterializerError::Install(err.to_string()))?;
        let subql::reexec::ScalarInstalled::Value(update) = installed else {
            return Ok(None);
        };
        self.scalar_change(update.subscription_id, update.consumer_id, &update.value)
            .map(Some)
    }

    /// Drop a subscription of any tier by its engine id. Returns whether it
    /// existed. One call for rows, folds, and read tiers alike: the wrapper
    /// resolves whichever registry holds the id (U7).
    pub fn unregister(&mut self, sub_id: SubscriptionId) -> bool {
        self.reads.remove(&sub_id);
        self.rules_snapshots.remove(&sub_id);
        self.storage_layouts.remove(&sub_id);
        self.computed_columns.remove(&sub_id);
        self.partial_readers
            .retain(|_, (subscription, _)| *subscription != sub_id);
        self.engine.unregister_subscription(sub_id)
    }

    /// The tables this process refused, shared with the ingest loop that
    /// refuses them and the guard each connect builds.
    #[must_use]
    pub fn refused(&self) -> &RefusedSet {
        &self.refused
    }

    /// Refuse `table` for `reasons`, with every table whose policy reads it
    /// when its replica identity weakened (R107 decision 10), answering the
    /// names refused by this call.
    ///
    /// A table already refused is left as it is, so a reconnect re-reporting
    /// it answers nothing.
    pub fn refuse_table(&self, table: TableId, reasons: Vec<Incompatibility>) -> Vec<String> {
        let readers: Vec<TableId> = if weakens_identity(&reasons) {
            self.policy_readers(table).collect()
        } else {
            Vec::new()
        };
        let mut refused = Vec::new();
        let mut refuse = |id: TableId, reasons: Vec<Incompatibility>| {
            if let Some(name) = catalog_helpers::table_name::<Pg18>(&self.catalog, id)
                && self.refused.insert(&name, reasons)
            {
                refused.push(name);
            }
        };
        for reader in readers {
            refuse(reader, reasons.clone());
        }
        refuse(table, reasons);
        refused
    }

    /// The subscriptions reading any of `tables`, by the names the catalog
    /// stores.
    #[must_use]
    pub fn subscriptions_reading(&self, tables: &[String]) -> Vec<SubscriptionId> {
        let ids: Vec<TableId> = tables
            .iter()
            .filter_map(|name| {
                catalog_helpers::table_id_for_name::<Postgres>(
                    &self.catalog,
                    TargetName::new(name, true),
                )
            })
            .collect();
        self.reads
            .iter()
            .filter(|(_, reads)| reads.iter().any(|read| ids.contains(read)))
            .map(|(sub_id, _)| *sub_id)
            .collect()
    }

    /// Replace the access rules under the dispatch gate.
    pub(crate) fn follow_access_rules(&mut self, rules: Arc<PgDieselDatabase>) {
        self.follow_grants(&rules);
        self.followed_rules = Some(Arc::new({
            let rules = Arc::clone(&rules);
            move |compiler: &mut crate::durable::DurableCompiler| {
                compiler.follow_access_rules(Arc::clone(&rules));
            }
        }));
        self.engine.follow_access_rules(rules);
        self.rules_generation = self.rules_generation.wrapping_add(1);
    }

    /// Read what each caller kind's role holds from `live`, which every later
    /// subscription and write is checked against.
    pub(crate) fn follow_grants(&mut self, live: &PgDieselDatabase) {
        self.grants = self.caller.as_ref().map(|caller| {
            crate::kind_grants::KindGrants::of(&self.catalog, live, &caller.kind_roles)
        });
    }

    /// The first op of `plan` a caller of `kind` holds no privilege for.
    pub(crate) fn write_not_granted(
        &self,
        plan: &WritePlan,
        kind: CallerKind,
    ) -> Option<crate::kind_grants::NotGranted> {
        let grants = self.grants.as_ref()?;
        plan.ops
            .iter()
            .find_map(|op| grants.write(kind, op.table_id, &op.write).err())
    }

    /// Registrations whose initial read belongs to an earlier generation.
    pub(crate) fn older_rules_snapshots(&self) -> Vec<SubscriptionId> {
        self.rules_snapshots
            .iter()
            .filter(|(_, generation)| **generation != self.rules_generation)
            .map(|(subscription, _)| *subscription)
            .collect()
    }

    /// Track a replacement read without overwriting an older registration generation.
    pub(crate) fn begin_rules_snapshot(&mut self, subscription: SubscriptionId) {
        self.rules_snapshots
            .entry(subscription)
            .or_insert(self.rules_generation);
    }

    /// Finish an initial read and report whether its rules changed.
    pub(crate) fn finish_rules_snapshot(&mut self, subscription: SubscriptionId) -> bool {
        self.rules_snapshots
            .remove(&subscription)
            .is_some_and(|generation| generation != self.rules_generation)
    }

    fn policy_readers(&self, table: TableId) -> impl Iterator<Item = TableId> + '_ {
        self.catalog
            .tables()
            .zip(0..)
            .filter_map(move |(_, candidate)| {
                (candidate != table
                    && self
                        .reach
                        .as_ref()
                        .is_some_and(|reach| reach.read_by(candidate).contains(&table)))
                .then_some(candidate)
            })
    }

    /// Include every policy reader reached transitively by these tables.
    pub(crate) fn rules_reach(&self, tables: &[String]) -> Vec<String> {
        let mut reached = tables.to_vec();
        let mut index = 0;
        while index < reached.len() {
            if let Some(table) = catalog_helpers::table_id_for_name::<Postgres>(
                &self.catalog,
                TargetName::new(&reached[index], true),
            ) {
                for reader in self.policy_readers(table) {
                    if let Some(name) = catalog_helpers::table_name::<Pg18>(&self.catalog, reader)
                        && !reached.contains(&name)
                    {
                        reached.push(name);
                    }
                }
            }
            index += 1;
        }
        reached
    }

    /// Install a fold's seed rows, read by the session through its own
    /// connector outside the materializer lock.
    ///
    /// The engine buffers changes dispatched while the read was in flight and
    /// judges each against the read's `fence`, so a change the read already
    /// holds is not counted twice and one it missed is not lost.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Install`] when the engine refuses the rows: an
    /// unknown or already-seeded subscription, a malformed row, an unordered
    /// read, or too many changes buffered during it.
    pub fn install_fold_seed(
        &mut self,
        subscription_id: SubscriptionId,
        rows: Vec<Vec<PgValue<Postgres>>>,
        fence: Option<subql::PgSnapshotFence>,
    ) -> Result<FoldSeeded, MaterializerError> {
        let output = subql::Install::install(
            &mut self.engine,
            subscription_id,
            subql::AggregateSeedInstall { rows, fence },
        )
        .map_err(|err| MaterializerError::Install(err.to_string()))?;
        Self::log_transitions(&output.transitions);
        Ok(FoldSeeded {
            changes: output
                .updates
                .into_iter()
                .map(|update| self.aggregate_change(update))
                .collect::<Result<_, _>>()?,
            needs_snapshot: !output.triggers.is_empty(),
        })
    }

    /// Produce a computed subscription's first answer through the engine's own
    /// connector: the scalar read, the grouped seed, or the whole row answer,
    /// depending on the registered tier. Also the recovery read after a
    /// demotion ([`FoldSeeded::needs_snapshot`]).
    ///
    /// Returns no changes when the subscription raced an unregister.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Read`] when the connector refuses or the database
    /// fails, [`MaterializerError::Install`] when the engine refuses the
    /// result.
    pub async fn bootstrap_computed(
        &mut self,
        subscription_id: SubscriptionId,
        consumer_id: u64,
    ) -> Result<Vec<ComputedChange>, MaterializerError> {
        let Some(result) = self
            .engine
            .snapshot(subscription_id)
            .await
            .map_err(reexec_error)?
        else {
            return Ok(Vec::new());
        };
        Ok(match result {
            subql::reexec::SnapshotResult::Scalar(value, _) => {
                vec![self.scalar_change(subscription_id, consumer_id, &value)?]
            }
            subql::reexec::SnapshotResult::GroupedAggregate { updates, .. } => updates
                .into_iter()
                .map(|update| self.aggregate_change(update))
                .collect::<Result<_, _>>()?,
            subql::reexec::SnapshotResult::Rows { columns, rows, .. } => {
                self.computed_columns
                    .entry(subscription_id)
                    .or_insert_with(|| vec![ColumnType::Any; columns.len()]);
                vec![self.replace_rows(subscription_id, consumer_id, &rows)?]
            }
            // The enum is non_exhaustive upstream: a tier this build does not
            // know cannot be delivered, so it refuses rather than sending a
            // shape the wire has no meaning for.
            other => {
                return Err(MaterializerError::Install(format!(
                    "unknown snapshot result shape: {other:?}"
                )));
            }
        })
    }

    /// The declared storage classes for a computed answer.
    pub fn computed_columns(&self, subscription_id: SubscriptionId) -> Option<Vec<ColumnType>> {
        self.computed_columns.get(&subscription_id).cloned()
    }

    /// The source storage type for one select position.
    fn storage_type(
        &self,
        subscription_id: SubscriptionId,
        position: usize,
    ) -> Option<StorageType> {
        self.storage_layouts
            .get(&subscription_id)
            .and_then(|layout| layout.outputs().get(position))
            .copied()
            .flatten()
    }

    /// Report an unencodable computed cell.
    fn storage_failure(subscription_id: SubscriptionId, error: &StorageError) -> MaterializerError {
        tracing::error!(subscription_id, %error, "computed cell encoding failed");
        MaterializerError::Install(error.to_string())
    }

    /// Encode one select-order row.
    fn encode_row(
        &self,
        subscription_id: SubscriptionId,
        row: &[PgValue<Postgres>],
    ) -> Result<Vec<SqliteValue>, MaterializerError> {
        row.iter()
            .enumerate()
            .map(|(position, value)| {
                self.storage_encoder
                    .value(value, self.storage_type(subscription_id, position))
                    .map(sqlite_value)
                    .map_err(|error| Self::storage_failure(subscription_id, &error))
            })
            .collect()
    }

    /// Encode a whole answer.
    fn replace_rows(
        &self,
        subscription_id: SubscriptionId,
        consumer_id: u64,
        rows: &[Vec<PgValue<Postgres>>],
    ) -> Result<ComputedChange, MaterializerError> {
        Ok(ComputedChange {
            subscription_id,
            consumer_id,
            change: AggregateChange::Replace {
                rows: rows
                    .iter()
                    .map(|row| self.encode_row(subscription_id, row))
                    .collect::<Result<_, _>>()?,
            },
        })
    }

    /// Encode a scalar answer.
    fn scalar_change(
        &self,
        subscription_id: SubscriptionId,
        consumer_id: u64,
        value: &PgValue<Postgres>,
    ) -> Result<ComputedChange, MaterializerError> {
        Ok(ComputedChange {
            subscription_id,
            consumer_id,
            change: AggregateChange::Replace {
                rows: vec![self.encode_row(subscription_id, std::slice::from_ref(value))?],
            },
        })
    }

    /// One wire-shaped change from an engine aggregate movement.
    fn aggregate_change(&self, update: AggUpdate) -> Result<ComputedChange, MaterializerError> {
        let subscription_id = update.subscription;
        let change = match update.change {
            AggregateValueChange::Remove => match update.group {
                Some(group) => AggregateChange::Remove { key: group.key },
                None => AggregateChange::Replace { rows: Vec::new() },
            },
            AggregateValueChange::Set(value) => {
                let layout = self.storage_layouts.get(&subscription_id).ok_or_else(|| {
                    MaterializerError::Install("missing computed storage layout".to_owned())
                })?;
                let position = layout.aggregate().ok_or_else(|| {
                    MaterializerError::Install("missing aggregate position".to_owned())
                })?;
                let mut row = vec![SqliteValue::Null; layout.outputs().len()];
                row[position] = match value {
                    AggregateResultValue::Folded(value) => self
                        .storage_encoder
                        .aggregate(&value, layout.outputs()[position]),
                    AggregateResultValue::Scalar(value) => self
                        .storage_encoder
                        .value(&value, layout.outputs()[position]),
                }
                .map(sqlite_value)
                .map_err(|error| Self::storage_failure(subscription_id, &error))?;
                match update.group {
                    Some(group) => {
                        if group.values.len() != layout.groups().len() {
                            return Err(MaterializerError::Install(
                                "group storage layout mismatch".to_owned(),
                            ));
                        }
                        for (value, position) in group.values.iter().zip(layout.groups()) {
                            if let Some(position) = position {
                                row[*position] = self
                                    .storage_encoder
                                    .value(value, layout.outputs()[*position])
                                    .map(sqlite_value)
                                    .map_err(|error| {
                                        Self::storage_failure(subscription_id, &error)
                                    })?;
                            }
                        }
                        AggregateChange::Upsert {
                            key: group.key,
                            row,
                        }
                    }
                    None => AggregateChange::Replace { rows: vec![row] },
                }
            }
        };
        Ok(ComputedChange {
            subscription_id,
            consumer_id: update.consumer,
            change,
        })
    }

    /// Log tier transitions: the demotion decision (R30) is server-visible
    /// only, so a subscription that outgrew its fold budget keeps answering
    /// while the operator sees why it now costs reads.
    fn log_transitions(transitions: &[MaintenanceTransition]) {
        for transition in transitions {
            crate::counters::add(&crate::counters::TIER_TRANSITIONS, 1);
            tracing::info!(
                subscription = transition.subscription_id,
                from = ?transition.from,
                to = ?transition.to.kind(),
                reason = ?transition.reason,
                "subscription changed maintenance tier"
            );
        }
    }

    /// Dispatch one CDC event into row patches, computed-result changes and the
    /// record the oplog keeps.
    ///
    /// The event folds once into a compressed patchset, shared across the
    /// matched consumers and kept in the record, so a catchup sends the same
    /// bytes later instead of folding it again. The fold runs before the
    /// engine applies the event, and when the event holds a value the replica
    /// cannot store, the callers the row verdict would have sent are refused
    /// and the record keeps the event with no payload. The engine applies the
    /// event exactly once per call, and what fails after that rides in the
    /// result, so recovering it never applies the event again.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Dispatch`] when the engine cannot apply the event,
    /// and [`MaterializerError::Compression`] when the event's patchset cannot
    /// be compressed, before anything is applied.
    pub async fn dispatch(
        &mut self,
        event: &PgChangeEvent,
    ) -> Result<Dispatched, MaterializerError> {
        // Folded before the engine applies, so a compression failure leaves nothing applied.
        // An event the replica cannot store is no failure here, it owes no patch.
        let encoded = match self.encode(event) {
            Ok(encoded) => Some(encoded),
            Err(MaterializerError::Emit(_)) => None,
            Err(err) => return Err(err),
        };
        let identity = self.event_identity(event);
        // The drain is the only way to the in-process half, which is what
        // keeps one delivery path for every computed movement (R82). Whole-row
        // captures, scalar extremes and keyed rows arrive as the read half,
        // everything the fold answered without a round trip as the other.
        // Every read that answered reaches the sink even when a sibling fails.
        let mut reads = ResolvedReads::<C::Error>::default();
        let settled = self
            .engine
            .consumers(event)
            .await
            .map_err(MaterializerError::Dispatch)?
            .resolve(|delivery| reads.push(delivery))
            .await;
        let notifications = settled.dispatched;
        let failure = settled.reads.err().map(reexec_error);
        let stopped = stopped_reads(&mut reads);
        Self::log_transitions(&reads.transitions);
        Self::log_transitions(&notifications.transitions);

        let (computed, computed_refused) = self.computed_changes(
            notifications.aggregate_updates,
            reads.aggregate_updates,
            notifications.scalar_updates,
            reads.scalar_updates,
            reads.rows_updates,
            reads.row_deltas,
        );

        let engine = &notifications.engine;
        // A consumer the engine reports as deleted on an UPDATE did not lose
        // the row, the row left its window. On a DELETE the same list means the
        // row is genuinely gone, which is what makes the event kind the
        // discriminant rather than the list alone.
        let departing: HashSet<u64> = if matches!(event.kind(), EventKind::Update) {
            engine.deleted().iter().copied().collect()
        } else {
            HashSet::new()
        };
        let mut consumers: Vec<u64> = Vec::new();
        consumers.extend_from_slice(engine.inserted());
        consumers.extend_from_slice(engine.updated());
        consumers.extend_from_slice(engine.deleted());
        consumers.sort_unstable();
        consumers.dedup();
        // A consumer the update keeps in its window, reported updated and not
        // inserted, already holds the row (R108 decision P4).
        let kept: HashSet<u64> = if matches!(event.kind(), EventKind::Update) {
            engine
                .updated()
                .iter()
                .filter(|consumer| !engine.inserted().contains(consumer))
                .copied()
                .collect()
        } else {
            HashSet::new()
        };
        let matched: Vec<PatchTarget> = consumers
            .into_iter()
            .map(|consumer_id| PatchTarget {
                consumer_id,
                departure: departing.contains(&consumer_id),
                kept: kept.contains(&consumer_id),
            })
            .collect();
        // No fold, no patch. The session asks the row verdict and ends the
        // callers it reaches, and the record keeps the event as a marker.
        let (patches, refused) = match &encoded {
            Some(encoded) => (self.patches_for(event, &matched, encoded), Vec::new()),
            None => (
                Vec::new(),
                matched.iter().map(|target| target.consumer_id).collect(),
            ),
        };
        let record = identity.map(|(table, pk)| match encoded {
            Some(encoded) => ChangeRecord::new(table, pk, event.clone(), encoded.payload),
            None => ChangeRecord::marker(table, pk, event.clone()),
        });

        let mut narrowings = term_moves(&self.catalog, notifications.engine.narrowings());
        narrowings.extend(term_moves(&self.catalog, &reads.narrowings));

        Ok(Dispatched {
            patches,
            refused,
            computed,
            computed_refused,
            narrowings,
            record,
            failure,
            stopped,
        })
    }

    /// Drain the reads an earlier dispatch left queued, without applying any event.
    pub async fn resolve_reads(&mut self) -> Drained {
        let mut reads = ResolvedReads::<C::Error>::default();
        let failure = self
            .engine
            .resolve(|delivery| reads.push(delivery))
            .await
            .err()
            .map(reexec_error);
        Self::log_transitions(&reads.transitions);
        let stopped = stopped_reads(&mut reads);
        let (computed, computed_refused) = self.computed_changes(
            Vec::new(),
            reads.aggregate_updates,
            Vec::new(),
            reads.scalar_updates,
            reads.rows_updates,
            reads.row_deltas,
        );
        Drained {
            computed,
            computed_refused,
            failure,
            stopped,
            narrowings: term_moves(&self.catalog, &reads.narrowings),
        }
    }

    /// Queue a seed reread for every membership term whose member policies
    /// may read the clock, for the next [`resolve_reads`](Self::resolve_reads),
    /// and answer how many it queued.
    pub fn requeue_clock_terms(&mut self) -> usize {
        self.engine.requeue_clock_terms()
    }

    /// One event's patchset and its compressed bytes.
    fn fold(&self, event: &PgChangeEvent) -> Result<(WirePatchSet, Vec<u8>), MaterializerError> {
        let folded = pgoutput_patchset_builder(&self.catalog, std::slice::from_ref(event.change()))
            .map_err(|err| MaterializerError::Emit(format!("{err}")))?;
        let payload = compress(&self.shapes.wire_patch(&folded)?)?;
        Ok((folded, payload))
    }

    /// Every encoding the event's matched consumers can need.
    ///
    /// The departure notice carries a table and a primary key and nothing
    /// consumer-specific, so one notice serves every consumer that lost the row.
    fn encode(&self, event: &PgChangeEvent) -> Result<Encoded, MaterializerError> {
        let (folded, payload) = self.fold(event)?;
        let departure = if matches!(event.kind(), EventKind::Update) {
            self.departure_patchset(&folded)?
                .map(|bytes| compress(&bytes))
                .transpose()?
        } else {
            None
        };
        let mut narrowed: Vec<NarrowedPayload> = Vec::new();
        // A delete carries only the key, which every copy shows.
        if !self.partial_readers.is_empty() && !matches!(event.kind(), EventKind::Delete) {
            let table = event.table_id(&self.catalog);
            let changed = Self::fully_imaged_changes(event, &self.catalog, table);
            for kind in CallerKind::ALL {
                if let Some(shown) = self.shapes.shown(kind, table)
                    && !narrowed.iter().any(|payload| payload.columns == *shown)
                {
                    let bytes = compress(&self.shapes.wire_patch(&narrow(&folded, shown)?)?)?;
                    let unseen = changed.as_ref().is_some_and(|changed| {
                        changed
                            .iter()
                            .all(|column| shown.binary_search(column).is_err())
                    });
                    narrowed.push(NarrowedPayload {
                        columns: Arc::clone(shown),
                        bytes,
                        unseen,
                    });
                }
            }
        }
        Ok(Encoded {
            payload,
            departure,
            narrowed,
        })
    }

    /// The columns of `table` that `event` changes, when it is an update
    /// carrying the whole previous image, so every column is known changed
    /// or not. [`None`] for anything else, for an update changing nothing,
    /// and for one naming a column the catalog does not know.
    fn fully_imaged_changes(
        event: &PgChangeEvent,
        catalog: &PgDieselDatabase,
        table: TableId,
    ) -> Option<Vec<ColumnId>> {
        let pg_walstream::EventType::Update {
            old_data: Some(old),
            new_data,
            replica_identity: pg_walstream::ReplicaIdentity::Full,
            ..
        } = &event.change().event_type
        else {
            return None;
        };
        // A column the new image leaves out is an unchanged TOAST value.
        let changed = new_data
            .iter()
            .filter(|(name, value)| old.get(name) != Some(*value))
            .map(|(name, _)| {
                catalog_helpers::column_id_for_name::<Postgres>(catalog, table, name, true)
            })
            .collect::<Option<Vec<ColumnId>>>()?;
        (!changed.is_empty()).then_some(changed)
    }

    /// The compressed patchset `event` folds to, every column outside
    /// `shown` set to `NULL`, as a catch-up sends it to a client copy
    /// showing only `shown` (R108 decision P7).
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Emit`] when the event cannot be folded, and
    /// [`MaterializerError::Compression`] on a compression failure.
    pub(crate) fn narrowed_patch(
        &self,
        event: &PgChangeEvent,
        shown: &[ColumnId],
    ) -> Result<Vec<u8>, MaterializerError> {
        let (folded, _) = self.fold(event)?;
        Ok(compress(
            &self.shapes.wire_patch(&narrow(&folded, shown)?)?,
        )?)
    }

    /// The columns `consumer`'s client copy shows of `event`'s table, when it
    /// shows only some.
    pub(crate) fn shown_to(
        &self,
        event: &PgChangeEvent,
        consumer: u64,
    ) -> Option<&Arc<[ColumnId]>> {
        let (_, kind) = self.partial_readers.get(&consumer)?;
        self.shapes.shown(*kind, event.table_id(&self.catalog))
    }

    /// The patch each matched consumer receives, sharing one payload per
    /// distinct set of columns its client copy shows.
    fn patches_for(
        &self,
        event: &PgChangeEvent,
        matched: &[PatchTarget],
        encoded: &Encoded,
    ) -> Vec<MatchedPatch> {
        let cursor = event.position().to_opaque().0;
        // Fallible only in theory: usize to u64 cannot lose on any
        // supported pointer width, and a counter saturates rather than
        // panics regardless.
        let payload_len = u64::try_from(encoded.payload.len()).unwrap_or(u64::MAX);
        matched
            .iter()
            .map(|target| {
                let narrowed = self.shown_to(event, target.consumer_id).and_then(|shown| {
                    encoded
                        .narrowed
                        .iter()
                        .find(|payload| payload.columns == *shown)
                });
                let bytes = match (target.departure, encoded.departure.as_ref()) {
                    (true, Some(notice)) => notice,
                    _ => narrowed.map_or(&encoded.payload, |payload| &payload.bytes),
                };
                crate::counters::add(&crate::counters::FANOUT_PAYLOAD_BYTES, payload_len);
                MatchedPatch {
                    consumer_id: target.consumer_id,
                    payload_zstd: bytes.clone(),
                    cursor: cursor.clone(),
                    departure: target.departure && encoded.departure.is_some(),
                    unseen: target.kept
                        && !target.departure
                        && narrowed.is_some_and(|payload| payload.unseen),
                }
            })
            .collect()
    }

    /// Build the computed-result changes from a dispatch's immediate results
    /// plus the connector reads that the dispatch resolved.
    fn computed_changes(
        &self,
        aggregate_updates: Vec<AggUpdate>,
        resolved_aggregate: Vec<AggUpdate>,
        scalar_updates: Vec<ScalarUpd>,
        resolved_scalar: Vec<ScalarUpd>,
        rows_updates: Vec<RowsUpd>,
        row_deltas: Vec<RowDlt>,
    ) -> (Vec<ComputedChange>, Vec<SubscriptionId>) {
        let mut computed = Vec::new();
        let mut refused = Vec::new();
        let mut collect =
            |subscription_id, result: Result<ComputedChange, MaterializerError>| match result {
                Ok(change) => computed.push(change),
                Err(error) => {
                    tracing::error!(subscription_id, %error, "computed answer encoding failed");
                    refused.push(subscription_id);
                }
            };
        for update in aggregate_updates.into_iter().chain(resolved_aggregate) {
            collect(update.subscription, self.aggregate_change(update));
        }
        for update in scalar_updates.into_iter().chain(resolved_scalar) {
            collect(
                update.subscription_id,
                self.scalar_change(update.subscription_id, update.consumer_id, &update.value),
            );
        }
        for (subscription_id, result) in self.rows_changes(rows_updates) {
            collect(subscription_id, result);
        }
        for delta in row_deltas {
            let result = (|| {
                let key = encode_value_key::<Pg18>(&delta.key).ok_or_else(|| {
                    MaterializerError::Install("computed row key cannot be encoded".to_owned())
                })?;
                let change = match delta.row {
                    Some(row) => AggregateChange::Upsert {
                        key,
                        row: self.encode_row(delta.subscription_id, &row)?,
                    },
                    None => AggregateChange::Remove { key },
                };
                Ok(ComputedChange {
                    subscription_id: delta.subscription_id,
                    consumer_id: delta.consumer_id,
                    change,
                })
            })();
            collect(delta.subscription_id, result);
        }
        refused.sort_unstable();
        refused.dedup();
        computed.retain(|change| refused.binary_search(&change.subscription_id).is_err());
        (computed, refused)
    }

    /// Collapse re-read pages into one full-result change per subscription.
    ///
    /// Pages of one re-read share a generation and arrive in delivery order
    /// within one engine call, and a higher generation replaces a lower, so
    /// only the newest generation per subscription survives and its pages
    /// concatenate into one wire frame: the wire's full-result replacement is
    /// atomic where a paged delivery would show a half-replaced answer. A
    /// generation whose read failed before its final page is dropped, and its
    /// retry delivers a higher one.
    fn rows_changes(
        &self,
        updates: Vec<RowsUpd>,
    ) -> Vec<(SubscriptionId, Result<ComputedChange, MaterializerError>)> {
        /// One subscription's newest re-read, its pages concatenated.
        struct PendingRows {
            consumer_id: u64,
            generation: u64,
            complete: bool,
            columns: Vec<String>,
            rows: Vec<Vec<PgValue<Postgres>>>,
        }
        let mut latest: HashMap<u64, PendingRows> = HashMap::new();
        for update in updates {
            let entry = latest
                .entry(update.subscription_id)
                .or_insert_with(|| PendingRows {
                    consumer_id: update.consumer_id,
                    generation: update.generation,
                    complete: false,
                    columns: Vec::new(),
                    rows: Vec::new(),
                });
            if update.generation > entry.generation {
                *entry = PendingRows {
                    consumer_id: update.consumer_id,
                    generation: update.generation,
                    complete: false,
                    columns: Vec::new(),
                    rows: Vec::new(),
                };
            }
            if entry.columns.is_empty() {
                entry.columns = update.columns;
            }
            entry.rows.extend(update.rows);
            entry.complete = !update.more;
        }
        latest
            .into_iter()
            .filter(|(_, pending)| pending.complete)
            .map(|(subscription_id, pending)| {
                (
                    subscription_id,
                    self.replace_rows(subscription_id, pending.consumer_id, &pending.rows),
                )
            })
            .collect()
    }

    /// Build the oplog record for a CDC event, encoding its patch.
    ///
    /// The record [`dispatch`](Self::dispatch) logs, for a caller that logs an
    /// event without dispatching it. Resolves the table name and a stable
    /// primary-key encoding from the catalog once, so the oplog and the catchup
    /// auth filter carry them without a second catalog pass. `Ok(None)` when the
    /// event's table is absent from the catalog.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Emit`] when the event cannot be folded, and
    /// [`MaterializerError::Compression`] on a compression failure.
    pub fn oplog_record(
        &self,
        event: &PgChangeEvent,
    ) -> Result<Option<ChangeRecord>, MaterializerError> {
        let Some((table, pk)) = self.event_identity(event) else {
            return Ok(None);
        };
        Ok(Some(ChangeRecord::new(
            table,
            pk,
            event.clone(),
            self.encode_patch(event)?,
        )))
    }

    /// Whether a logged event reaches one consumer on replay, and if so
    /// whether as a departure.
    ///
    /// `None` when the event never matched this consumer, `Some(true)` when an
    /// update moved the row out of its window. Matches this consumer's row
    /// subscriptions read-only, so it folds no aggregates, fires no
    /// re-execution triggers, and moves no membership or activity state. A
    /// departure is recomputed here rather than stored: matching is a pure
    /// function of the event's row images, so replay classifies the same way
    /// the live path did.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Dispatch`] when the event cannot be matched.
    pub fn replay_match(
        &mut self,
        event: &PgChangeEvent,
        consumer_id: u64,
    ) -> Result<Option<bool>, MaterializerError> {
        let match_ = self.engine.matches_consumer(event, consumer_id)?;
        let departing = matches!(event.kind(), EventKind::Update) && match_.deleted();
        let matched = match_.inserted() || match_.updated() || match_.deleted();
        Ok(matched.then_some(departing))
    }

    /// Which of `consumers` a logged event reaches on replay, each with whether
    /// as a departure, in ascending consumer order.
    ///
    /// A few consumers are matched each through [`replay_match`](Self::replay_match),
    /// more through one read-only evaluation of the event through the table's
    /// index for every consumer it reaches. Neither folds aggregates, fires
    /// re-execution triggers or moves membership or activity, so a replay in
    /// any order leaves the engine as it found it.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Dispatch`] when the event cannot be matched.
    pub fn replay_matches(
        &mut self,
        event: &PgChangeEvent,
        consumers: &HashSet<u64>,
    ) -> Result<Vec<(u64, bool)>, MaterializerError> {
        if consumers.len() <= REPLAY_MATCH_EACH_MAX {
            let mut matched = Vec::with_capacity(consumers.len());
            for &consumer in consumers {
                if let Some(departing) = self.replay_match(event, consumer)? {
                    matched.push((consumer, departing));
                }
            }
            matched.sort_unstable_by_key(|&(consumer, _)| consumer);
            return Ok(matched);
        }
        let reached = self.engine.match_rows(event)?;
        let update = matches!(event.kind(), EventKind::Update);
        let mut matched: std::collections::BTreeMap<u64, bool> = std::collections::BTreeMap::new();
        for &consumer in reached.inserted().iter().chain(reached.updated()) {
            if consumers.contains(&consumer) {
                matched.entry(consumer).or_insert(false);
            }
        }
        for &consumer in reached.deleted() {
            if consumers.contains(&consumer) {
                matched.insert(consumer, update);
            }
        }
        Ok(matched.into_iter().collect())
    }

    /// The compressed departure notice for the row `event` moved out of a
    /// window, the same bytes the live path sends a departing consumer.
    ///
    /// [`None`] when the event folds to no operation.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Emit`] when the event cannot be folded, and
    /// [`MaterializerError::Compression`] on a compression failure.
    pub fn departure_notice(
        &self,
        event: &PgChangeEvent,
    ) -> Result<Option<Vec<u8>>, MaterializerError> {
        let built = pgoutput_patchset_builder(&self.catalog, std::slice::from_ref(event.change()))
            .map_err(|err| MaterializerError::Emit(format!("{err}")))?;
        Ok(self
            .departure_patchset(&built)?
            .map(|bytes| compress(&bytes))
            .transpose()?)
    }

    /// Fold one event into a compressed patchset, the catchup delivery payload.
    ///
    /// Identical to the row payload [`dispatch`](Self::dispatch) produces on the
    /// live path, so a replayed patch is indistinguishable from a live one.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Emit`] when the event cannot be folded, and
    /// [`MaterializerError::Compression`] on a compression failure.
    pub fn encode_patch(&self, event: &PgChangeEvent) -> Result<Vec<u8>, MaterializerError> {
        Ok(self.fold(event)?.1)
    }

    /// A patchset carrying one delete for the row `built` describes, marked
    /// indirect.
    ///
    /// Indirect is the session format's own flag and this is the convention
    /// R44 puts on it: a server-synthesized indirect delete means the row left
    /// this subscription's window rather than being removed. The client applies
    /// it only when no surviving subscription still covers the row. A
    /// client-captured changeset keeps the flag's native trigger-caused
    /// meaning, which nothing here reads.
    ///
    /// Reads the table and key off the builder subql already filled, so the key
    /// is the very one the ordinary payload will carry. Deriving it from the
    /// event's typed values instead would mean a second mapping from Postgres
    /// values to storage classes, and a departure whose key disagreed with the
    /// row it must match would delete nothing.
    ///
    /// The bytes are the same for every consumer that lost the same row, so
    /// this is built once per event and cloned, exactly as the ordinary payload
    /// is.
    fn departure_patchset(
        &self,
        built: &PatchSet<WireTable, String, Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, MaterializerError> {
        let Some(op) = built.iter().next() else {
            return Ok(None);
        };
        let departure = PatchSet::<WireTable, String, Vec<u8>>::new()
            .delete(PatchDelete::new(op.table().clone(), op.primary_key()).indirect(true));
        Ok(Some(self.shapes.wire_patch(&departure)?))
    }

    /// A compressed patchset carrying one plain delete for the row `event`
    /// changed, keyed by the image the caller holds.
    ///
    /// This is what a caller who may no longer see the row receives (R6). It is
    /// deliberately not the event's own patch, which for an update carries the
    /// new row values the caller has just lost the right to read, and
    /// deliberately not the departure notice, which the client discards
    /// whenever a sibling subscription still covers the row.
    ///
    /// **The key comes from the changeset rather than the patchset, and that is
    /// the point of building a second fold here.** A patchset update stores the
    /// key it will apply against, which the pgoutput digest fills from the new
    /// image, while a changeset update stores the row identity old-first. A
    /// caller holds the row under the old key, so an update that moved the
    /// primary key would otherwise be withdrawn by a key nothing on the device
    /// matches, and the row would stay.
    ///
    /// [`None`] when the event folds to no operation, which today means a
    /// truncate.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Emit`] when the event cannot be folded, and
    /// [`MaterializerError::Compression`] on a compression failure.
    pub(crate) fn withdrawal_patch(
        &self,
        event: &PgChangeEvent,
    ) -> Result<Option<Vec<u8>>, MaterializerError> {
        let built = pgoutput_changeset_builder(&self.catalog, std::slice::from_ref(event.change()))
            .map_err(|err| MaterializerError::Emit(format!("{err}")))?;
        let Some(op) = built.iter().next() else {
            return Ok(None);
        };
        let withdrawal = PatchSet::<WireTable, String, Vec<u8>>::new()
            .delete(PatchDelete::new(op.table().clone(), op.primary_key()));
        Ok(Some(compress(&self.shapes.wire_patch(&withdrawal)?)?))
    }

    /// The `(table, primary-key bytes)` identity of a CDC event, which its
    /// oplog record stores. Primary-key columns are read from the event's PK
    /// image and encoded by [`crate::pk`].
    fn event_identity(&self, event: &PgChangeEvent) -> Option<(String, Vec<u8>)> {
        let db = &self.catalog;
        let table_id = event.table_id(db);
        let index = usize::try_from(table_id).ok()?;
        let table = db.table_by_id(index)?.table_name().to_owned();
        let mut values = Vec::new();
        for col in event.pk_columns(db) {
            values.push(event.value_at(db, RowKind::Pk, col).ok()?);
        }
        Some((table, crate::pk::encode(&values)))
    }

    /// Advance the resume cursor for `(session_id, sub_id)`.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Cursor`] when the advance would rewind the cursor.
    pub fn advance_cursor(
        &mut self,
        session_id: u64,
        sub_id: SubscriptionId,
        cursor: &[u8],
    ) -> Result<(), MaterializerError> {
        self.engine
            .advance_cursor(session_id, sub_id, OpaqueCheckpoint(cursor.to_vec()))?;
        Ok(())
    }

    /// Parse a Zstd-compressed mutation upload from a caller of `kind` into
    /// schema-resolved ops.
    ///
    /// Classifies each op, extracts its primary key and, for version-bearing
    /// updates and deletes, the read that detects a stale-version conflict.
    /// An insert's `NULL` in a column `kind` holds no `INSERT` on is left
    /// unassigned (R108 decision 8). Rejects a mutation whose target table is
    /// not writable, whose table shape disagrees with the wire's, or an
    /// update or delete uploaded as a patchset (patchsets carry no prior
    /// image, so a conflict cannot be detected).
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Compression`] when the payload does not decompress,
    /// [`MaterializerError::Parse`] when the bytes are not a diffset,
    /// [`MaterializerError::NotWritable`], [`MaterializerError::SchemaMismatch`],
    /// or [`MaterializerError::MissingVersion`].
    pub(crate) fn plan_write(
        &self,
        payload_zstd: &[u8],
        kind: CallerKind,
    ) -> Result<WritePlan, MaterializerError> {
        let bytes = decompress(payload_zstd)?;
        let parse = |bytes: &[u8]| {
            ParsedDiffSet::parse(bytes).map_err(|err| MaterializerError::Parse(format!("{err}")))
        };
        let uploaded = parse(&bytes)?;
        match &uploaded {
            ParsedDiffSet::Changeset(diff) => {
                for op in diff.iter() {
                    self.admit_upload(op.table())?;
                }
            }
            ParsedDiffSet::Patchset(diff) => {
                for op in diff.iter() {
                    let table = op.table();
                    match op {
                        PatchsetOp::Insert { .. } => self.admit_upload(table)?,
                        // A patchset carries no prior image, so an update or
                        // delete cannot be conflict-checked. Fail closed.
                        PatchsetOp::Update { .. } | PatchsetOp::Delete { .. } => {
                            self.write_target(table.name())?;
                            return Err(MaterializerError::MissingVersion(table.name().clone()));
                        }
                    }
                }
            }
        }
        let catalog_shaped = self.shapes.catalog_upload(&uploaded)?;
        let parsed = match &catalog_shaped {
            Some(widened) => parse(widened)?,
            None => uploaded,
        };
        let mut ops = Vec::new();
        match parsed {
            ParsedDiffSet::Changeset(diff) => {
                for op in diff.iter() {
                    ops.push(self.plan_changeset_op(&op)?);
                }
            }
            ParsedDiffSet::Patchset(diff) => {
                for op in diff.iter() {
                    ops.push(self.plan_patchset_op(&op)?);
                }
            }
        }
        let mut insert_comparisons = HashMap::new();
        for op in &mut ops {
            self.leave_generated(op);
            if let Some(grants) = &self.grants
                && matches!(op.write, PlannedWrite::Insert { .. })
            {
                let primary_key = self.read_columns(op.table_id, None)?;
                let columns = grants.unassign_ungranted_insert_columns(
                    kind,
                    op.table_id,
                    &primary_key,
                    &mut op.write,
                );
                if !columns.is_empty()
                    && grants.read(kind, op.table_id, Some(&primary_key)).is_ok()
                    && let Some(table) =
                        catalog_helpers::table_name::<Pg18>(&self.catalog, op.table_id)
                {
                    insert_comparisons.entry(table).or_insert(columns);
                }
            }
            if let Some(conflict) = &mut op.conflict {
                conflict.select_list = Arc::clone(self.shapes.select_list_for(kind, op.table_id));
            }
        }
        Ok(WritePlan {
            ops,
            insert_comparisons,
            catalog_shaped,
        })
    }

    /// Refuse an upload op on `table` unless a client may write the table and
    /// the upload carries it as the wire does.
    fn admit_upload(&self, table: &TableSchema<String>) -> Result<(), MaterializerError> {
        let name = table.name();
        self.write_target(name)?;
        let table_id = self.table_id(name)?;
        self.require_upload_shape(name, table_id, table)
    }

    /// `op` reading none of the columns its table generates, which the
    /// upload left out and Postgres computes, so each is absent from every
    /// row image and never assigned.
    fn leave_generated(&self, op: &mut PlannedOp) {
        let generated = self.shapes.generated(op.table_id);
        if generated.is_empty() {
            return;
        }
        let missing = |row: &mut Vec<PgValue<Postgres>>| {
            for &position in generated {
                row[position] = PgValue::Missing;
            }
        };
        match &mut op.write {
            PlannedWrite::Insert { new, assigned } => {
                missing(new);
                assigned.retain(|column| generated.binary_search(&usize::from(*column)).is_err());
            }
            PlannedWrite::Delete { old, .. } => missing(old),
            // An update's untouched slots already read absent and unassigned.
            PlannedWrite::Update { .. } => {}
        }
    }

    /// Resolve `table` in the catalog, or report the schema mismatch.
    fn table_id(&self, table: &str) -> Result<TableId, MaterializerError> {
        catalog_helpers::table_id::<Postgres>(&self.catalog, table)
            .ok_or_else(|| MaterializerError::SchemaMismatch(table.to_owned()))
    }

    /// Whether a client may write `table` at all, judged before its op is planned.
    fn write_target(&self, table: &str) -> Result<(), MaterializerError> {
        if self.table_id(table).is_ok_and(|identity| {
            self.audit_tables.iter().any(|(private, name)| {
                *private == identity
                    && (*name == crate::epoch::POLICY_CHANGES_TABLE
                        || matches!(
                            *name,
                            "connetto_sync_events"
                                | "connetto_sync_event_writes"
                                | "connetto_sync_event_downloads"
                        ))
            })
        }) {
            return Err(MaterializerError::NotWritable(table.to_owned()));
        }
        if !self.write.is_writable(table) && !registry_table(table) {
            return Err(MaterializerError::NotWritable(table.to_owned()));
        }
        match subql::RefusalView::refusal(&self.refused, table) {
            Some(reasons) => Err(MaterializerError::Refused(
                subql::patchset::ApplyError::RefusedTable {
                    table: table.to_owned(),
                    reasons,
                },
            )),
            None => Ok(()),
        }
    }

    /// The upload's table shape against the wire's, one arity and one key
    /// each. A column the live table gained after the catalog was built is a
    /// shape the catalog does not know, and it is refused as a schema
    /// mismatch rather than an out-of-range apply failure.
    fn require_upload_shape(
        &self,
        table: &str,
        table_id: TableId,
        schema: &TableSchema<String>,
    ) -> Result<(), MaterializerError> {
        if !self.shapes.fits_wire(table_id, schema) {
            return Err(MaterializerError::SchemaMismatch(table.to_owned()));
        }
        Ok(())
    }

    /// Plan one op of an upload [`Self::admit_upload`] admitted, rebuilt in
    /// the catalog's shape.
    fn plan_changeset_op(
        &self,
        op: &ChangesetOp<'_, TableSchema<String>, String, Vec<u8>>,
    ) -> Result<PlannedOp, MaterializerError> {
        let schema = op.table();
        let table = schema.name().clone();
        let table_id = self.table_id(&table)?;
        let db = self.catalog();
        let pk_values = op.primary_key();
        let (write, conflict) = match op {
            ChangesetOp::Insert { values, .. } => (
                PlannedWrite::Insert {
                    new: crate::pk::row_from_wire(db, table_id, values),
                    assigned: column_ids(&table, 0..values.len())?,
                },
                None,
            ),
            ChangesetOp::Update { values, .. } => {
                let conflict = self.plan_conflict(schema, &pk_values, |idx| {
                    values.get(idx).and_then(|cell| cell.0.clone())
                })?;
                let old = values
                    .iter()
                    .enumerate()
                    .map(|(ordinal, (old, _))| match old {
                        Some(value) => crate::pk::from_wire(
                            value,
                            crate::pk::wire_column(db, table_id, ordinal),
                        ),
                        None => PgValue::Missing,
                    })
                    .collect();
                let new = values
                    .iter()
                    .enumerate()
                    .map(
                        |(ordinal, (old, new))| match new.as_ref().or(old.as_ref()) {
                            Some(value) => crate::pk::from_wire(
                                value,
                                crate::pk::wire_column(db, table_id, ordinal),
                            ),
                            None => PgValue::Missing,
                        },
                    )
                    .collect();
                let assigned = column_ids(
                    &table,
                    values
                        .iter()
                        .enumerate()
                        .filter(|(_, pair)| pair.is_changed())
                        .map(|(ordinal, _)| ordinal),
                )?;
                let untouched = column_ids(
                    &table,
                    values
                        .iter()
                        .enumerate()
                        .filter(|(_, (old, new))| old.is_none() && new.is_none())
                        .map(|(ordinal, _)| ordinal),
                )?;
                let read = self.read_columns(table_id, conflict.as_ref())?;
                (
                    PlannedWrite::Update {
                        old,
                        new,
                        assigned,
                        read,
                        untouched,
                    },
                    conflict,
                )
            }
            ChangesetOp::Delete { old_values, .. } => {
                let conflict =
                    self.plan_conflict(schema, &pk_values, |idx| old_values.get(idx).cloned())?;
                let read = self.read_columns(table_id, conflict.as_ref())?;
                (
                    PlannedWrite::Delete {
                        old: crate::pk::row_from_wire(db, table_id, old_values),
                        read,
                    },
                    conflict,
                )
            }
        };
        Ok(PlannedOp {
            table_id,
            write,
            conflict,
        })
    }

    /// Plan one op of an upload [`Self::admit_upload`] admitted, rebuilt in
    /// the catalog's shape.
    fn plan_patchset_op(
        &self,
        op: &PatchsetOp<'_, TableSchema<String>, String, Vec<u8>>,
    ) -> Result<PlannedOp, MaterializerError> {
        let table = op.table().name().clone();
        match op {
            PatchsetOp::Insert { values, .. } => {
                let table_id = self.table_id(&table)?;
                Ok(PlannedOp {
                    table_id,
                    write: PlannedWrite::Insert {
                        new: crate::pk::row_from_wire(self.catalog(), table_id, values),
                        assigned: column_ids(&table, 0..values.len())?,
                    },
                    conflict: None,
                })
            }
            // A patchset carries no prior image, so an update or delete cannot
            // be conflict-checked. Fail closed.
            PatchsetOp::Update { .. } | PatchsetOp::Delete { .. } => {
                Err(MaterializerError::MissingVersion(table))
            }
        }
    }

    /// The columns an update or delete reads, the catalog key its `WHERE`
    /// matches and, when the op is conflict-checked, the version column the
    /// probe compares.
    fn read_columns(
        &self,
        table_id: TableId,
        conflict: Option<&PlannedConflict>,
    ) -> Result<Vec<ColumnId>, MaterializerError> {
        let mut read = catalog_helpers::primary_key_columns(&self.catalog, table_id)
            .map_err(|err| MaterializerError::Catalog(err.to_string()))?;
        read.extend(conflict.map(|conflict| conflict.version_id));
        Ok(read)
    }

    /// Build the conflict read for a version-bearing op, or `None` when the
    /// target carries no version column of its own. `basis` reads the prior
    /// value at a column index from the op's old image.
    fn plan_conflict(
        &self,
        schema: &TableSchema<String>,
        pk_values: &[WireValue],
        basis: impl Fn(usize) -> Option<WireValue>,
    ) -> Result<Option<PlannedConflict>, MaterializerError> {
        let table = schema.name();
        let Some(version) = self.write.version_column(table) else {
            return Ok(None);
        };
        let db = &self.catalog;
        let table_id = catalog_helpers::table_id::<Postgres>(db, table)
            .ok_or_else(|| MaterializerError::SchemaMismatch(table.to_owned()))?;
        let version_column = version.name().to_owned();
        let version_idx = catalog_helpers::column_id::<Postgres>(db, table_id, &version_column)
            .ok_or_else(|| MaterializerError::SchemaMismatch(version_column.clone()))?;
        let basis = basis(usize::from(version_idx))
            .ok_or_else(|| MaterializerError::MissingVersion(table.to_owned()))?;

        let pk_columns = schema
            .primary_key_columns()
            .map(|idx| column_name_at(db, table_id, idx))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Some(PlannedConflict {
            table: table.to_owned(),
            select_list: Arc::clone(self.shapes.select_list(table_id)),
            version_column,
            version_id: version_idx,
            basis,
            pk_columns,
            pk_values: pk_values.to_vec(),
        }))
    }

    /// Apply a client-uploaded [`MutationPatch`] against `conn`.
    ///
    /// The bare apply primitive: the session layer wraps it with authorization,
    /// conflict detection, and idempotency. Returns the number of rows the
    /// batch affected.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Compression`] when the payload does not decompress,
    /// [`MaterializerError::Apply`] when the diffset fails to parse or apply.
    pub fn apply_mutation(
        &self,
        patch: &MutationPatch,
        conn: &mut SqliteConnection,
    ) -> Result<usize, MaterializerError> {
        self.apply_diffset(&patch.patchset_zstd, conn)
    }

    /// Apply Zstd-compressed diffset bytes against `conn` through `subql`'s
    /// catalog-driven apply path.
    ///
    /// The shared apply primitive behind [`Self::apply_mutation`]. It also
    /// stands in for a client applying an outbound patch to its local replica,
    /// since the apply resolves table shapes from the shared catalog and is
    /// role-agnostic.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Compression`] when the payload does not decompress,
    /// [`MaterializerError::Catalog`] when the catalog adapter cannot be built,
    /// [`MaterializerError::Apply`] when the diffset fails to parse or apply.
    pub fn apply_diffset(
        &self,
        payload_zstd: &[u8],
        conn: &mut SqliteConnection,
    ) -> Result<usize, MaterializerError> {
        let bytes = decompress(payload_zstd)?;
        let adapter = SqliteAdapter::new(&self.catalog)
            .map_err(|e| MaterializerError::Catalog(e.to_string()))?;
        // No drift guard refuses tables on this path, so the view refuses none.
        Ok(subql::patchset::apply_diffset_bytes_with_catalog::<
            Pg18,
            _,
            _,
            _,
            _,
        >(
            &self.catalog, &bytes, &NoRefusals, conn, &adapter
        )?)
    }

    /// Apply a client-uploaded [`MutationPatch`] against an async Postgres
    /// connection through `subql`'s diesel-async apply path.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Compression`] when the payload does not decompress,
    /// [`MaterializerError::Apply`] when the diffset fails to parse or apply.
    pub async fn apply_mutation_async(
        &self,
        patch: &MutationPatch,
        conn: &mut AsyncPgConnection,
    ) -> Result<usize, MaterializerError> {
        self.apply_diffset_async(&patch.patchset_zstd, conn).await
    }

    /// Apply Zstd-compressed diffset bytes against an async Postgres connection.
    ///
    /// The async peer of [`Self::apply_diffset`], driven by `diesel-async` over
    /// a `subql` [`PgAdapter`]. No `spawn_blocking`: the reconstruct runs
    /// synchronously up front, then the future carries only the owned batch and
    /// the connection.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Compression`] when the payload does not decompress,
    /// [`MaterializerError::Catalog`] when the catalog adapter cannot be built,
    /// [`MaterializerError::Apply`] when the diffset fails to parse or apply.
    pub async fn apply_diffset_async(
        &self,
        payload_zstd: &[u8],
        conn: &mut AsyncPgConnection,
    ) -> Result<usize, MaterializerError> {
        let bytes = decompress(payload_zstd)?;
        let adapter =
            PgAdapter::new(&self.catalog).map_err(|e| MaterializerError::Catalog(e.to_string()))?;
        Ok(
            subql::patchset::apply_diffset_bytes_async_with_catalog::<Pg18, _, _, _, _>(
                &self.catalog,
                &bytes,
                &self.refused,
                conn,
                &adapter,
            )
            .await?,
        )
    }

    /// What each membership term this subscription names needs seeded, as
    /// subql itself describes it.
    ///
    /// Empty for a filter naming none, which is every filter until one is
    /// written. subql compiles the filter here through the same path
    /// `register` uses, so a term described is a term `register` accepts, and
    /// the seed query answered is the subquery's own text rather than SQL
    /// rebuilt from resolved names (R63).
    ///
    /// `subscriber` and `subject_rows` state the caller the registration will
    /// carry, and `caller` its bot list, because a complete classified read
    /// rule describes one more caller-reading term than the filter names, and
    /// with the caller unstated the rule keeps query-only matching.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Register`] for whatever `register` would answer
    /// short of the seed itself: a filter outside subql's shape, an aggregate
    /// over row-level security, or a relationship it cannot serve.
    pub fn describe_terms(
        &self,
        consumer_id: u64,
        caller: RequestCaller<'_>,
        pg_sql: &str,
        binds: &[PgValue<Postgres>],
        subscriber: Option<PgValue<Postgres>>,
        subject_rows: Vec<Vec<PgValue<Postgres>>>,
    ) -> Result<Vec<subql::term::TermDescription>, MaterializerError> {
        let mut request = self
            .request(consumer_id, Some(caller), pg_sql)
            .binds(binds.to_vec())
            .subject_rows(subject_rows);
        if let Some(subscriber) = subscriber {
            request = request.subscriber(subscriber);
        }
        self.engine
            .describe_terms(&request)
            .map_err(MaterializerError::Register)
    }

    /// Register a pre-translated Postgres `SELECT`, optionally seeded with the
    /// caller's subjects and the values its membership terms currently admit,
    /// planned for `caller`, or for no role when `caller` is `None`, a filter
    /// of connetto's own.
    ///
    /// The seed rides the registration itself because subql maintains the
    /// membership sets from the change stream only after it. A membership term
    /// registered with no subject is refused, a caller comparison registered
    /// with no value it admits is refused, and one registered without values
    /// admits nobody until a membership row changes.
    /// A registration seeded with membership values registers under `viewer`
    /// when there is one, because subql rereads a term's seed with the
    /// subscription's read setup, and that read must answer as the subscriber.
    ///
    /// An aggregate over a row-level-security table cannot share one fold
    /// across viewers, which subql refuses at registration. When `viewer`
    /// carries the caller's own read setup, the refusal is answered by
    /// re-registering with per-consumer database reads (R85): every read the
    /// engine runs for the subscription then executes under that viewer's
    /// identity, so each subscriber gets their own answer over the rows their
    /// policies grant. A registration with no viewer (an unidentified caller)
    /// keeps the refusal: there is nobody to read as. The retry is asked for
    /// by the refusal rather than by probing the catalog, so the shared fold
    /// fast path stays untouched for every table without row policies.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Register`] when `subql` rejects the SELECT, the
    /// binds, or the term.
    ///
    /// # Panics
    ///
    /// Does not panic in practice. The `viewer.expect` on the retry path is reached only when the `viewer.is_some()` match arm condition is true, which guarantees `viewer` is `Some`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the consumer, its caller, the query, its binds, the seed, the budget and the viewer are independent inputs of one registration"
    )]
    pub fn register_translated(
        &mut self,
        consumer_id: u64,
        caller: Option<RequestCaller<'_>>,
        pg_sql: &str,
        binds: &[PgValue<Postgres>],
        seed: Option<TermSeed>,
        budget: ReadBudget,
        viewer: Option<crate::reexec::ConnettoReadSetup>,
    ) -> Result<Registration, MaterializerError> {
        let reads = read_tables(&self.catalog, pg_sql);
        if let Some(name) = reads
            .iter()
            .filter_map(|id| catalog_helpers::table_name::<Pg18>(&self.catalog, *id))
            .find(|name| self.refused.refuses(name))
        {
            return Err(MaterializerError::RefusedRead(name));
        }
        let retry_seed = viewer.as_ref().and_then(|_| seed.clone());
        let rereads_seed = seed
            .as_ref()
            .is_some_and(|seed| !seed.term_values.is_empty());
        let request = self
            .request(consumer_id, caller, pg_sql)
            .binds(binds.to_vec());
        let reader = caller.map(|caller| (caller.kind, reads.as_slice()));
        let first = match viewer.as_ref().filter(|_| rereads_seed) {
            Some(setup) => self.register_request_with(
                consumer_id,
                seeded(request, seed),
                setup.clone(),
                reader,
            ),
            None => self.register_request(consumer_id, seeded(request, seed), budget, reader),
        };
        let registered = match first {
            Err(MaterializerError::Register(
                subql::RegisterError::AggregatorOnRlsTable { .. }
                | subql::RegisterError::RowCaptureOnRlsTable { .. },
            )) if viewer.is_some() => {
                let setup = viewer.expect("matched Some above");
                let request = self
                    .request(consumer_id, caller, pg_sql)
                    .binds(binds.to_vec());
                let mut registered = self.register_request_with(
                    consumer_id,
                    seeded(request, retry_seed).database_reads_per_consumer(),
                    setup,
                    reader,
                )?;
                if let Registration::Computed(capture) = &mut registered {
                    capture.per_viewer = true;
                }
                registered
            }
            other => other?,
        };
        let sub_id = registered.subscription_id();
        if let (Registration::Row(_), Some(caller)) = (&registered, caller)
            && self.shapes.shows_part(caller.kind)
        {
            self.partial_readers
                .insert(consumer_id, (sub_id, caller.kind));
        }
        self.reads.insert(sub_id, reads);
        Ok(registered)
    }
}

/// A fold's seed accepted: the initial values to deliver, and whether the
/// seed itself demoted the subscription (its groups already exceed the
/// budget), in which case [`Materializer::bootstrap_computed`] produces the
/// first whole answer instead.
pub struct FoldSeeded {
    /// Initial per-group values, wire-shaped.
    pub changes: Vec<ComputedChange>,
    /// Whether a demotion left the first answer to a follow-up read.
    pub needs_snapshot: bool,
}

/// The reads a drain ended for good, each classed as [`reexec_error`] classes
/// a failure, so the session ends each subscription as it ends a refused read.
fn stopped_reads<E>(reads: &mut ResolvedReads<E>) -> Vec<EndedRead>
where
    E: core::fmt::Display + crate::reexec::FailedRead,
{
    reads
        .stopped
        .drain(..)
        .map(|stopped| {
            let (class, detail) = match reexec_error(stopped.error) {
                MaterializerError::Read { class, detail, .. } => (class, detail),
                other => (crate::reexec::ReadFailure::Other, other.to_string()),
            };
            EndedRead {
                subscription: stopped.subscription_id,
                class,
                detail,
            }
        })
        .collect()
}

/// Map an engine drive failure onto the materializer's error, keeping the
/// dispatch-versus-read distinction and the failed subscription's identity,
/// which the session's refusal paths act on (R81 decision 3).
fn reexec_error<E>(err: ReExecError<E>) -> MaterializerError
where
    E: core::fmt::Display + crate::reexec::FailedRead,
{
    match err {
        ReExecError::Dispatch(err) => MaterializerError::Dispatch(err),
        ReExecError::Connector {
            subscription,
            error,
        } => MaterializerError::Read {
            subscription,
            class: error.read_failure(),
            detail: error.to_string(),
        },
        ReExecError::Cursor {
            subscription,
            error,
        } => MaterializerError::Read {
            subscription,
            // upstream's `#[non_exhaustive]` forces the catch-all, and a
            // cursor bookkeeping failure is one retry rather than an outage.
            class: match &error {
                subql::reexec::CursorError::Connector(inner) => inner.read_failure(),
                _ => crate::reexec::ReadFailure::Other,
            },
            detail: error.to_string(),
        },
        other => MaterializerError::Install(other.to_string()),
    }
}

/// Whether group and aggregate positions cover every select item.
fn fold_layout_complete(layout: &StorageLayout) -> bool {
    let Some(aggregate) = layout.aggregate() else {
        return false;
    };
    aggregate < layout.outputs().len()
        && layout
            .groups()
            .iter()
            .flatten()
            .all(|position| *position < layout.outputs().len())
        && (0..layout.outputs().len())
            .all(|position| position == aggregate || layout.groups().contains(&Some(position)))
}

/// Move an encoded storage cell onto the protocol.
fn sqlite_value(value: WireValue) -> SqliteValue {
    match value {
        Value::Null => SqliteValue::Null,
        Value::Integer(value) => SqliteValue::Integer(value),
        Value::Real(value) => SqliteValue::Real(value),
        Value::Text(value) => SqliteValue::Text(value),
        Value::Blob(value) => SqliteValue::Blob(value),
    }
}

/// The catalog target a relation names, preserving schema and quoting, or
/// `None` for a name no catalog table can carry.
fn relation_target(name: &sqlparser::ast::ObjectName) -> Option<TargetName<'_>> {
    let ident = name.0.last()?.as_ident()?;
    let target = TargetName::new(&ident.value, ident.quote_style.is_some());
    match name.0.as_slice() {
        [_] => Some(target),
        [schema, _] => {
            let schema = schema.as_ident()?;
            Some(target.with_schema(&schema.value, schema.quote_style.is_some()))
        }
        _ => None,
    }
}

/// `request` stating the caller and membership values `seed` carries, unchanged without one.
fn seeded(
    mut request: SubscriptionRequest<DefaultIds, Pg18>,
    seed: Option<TermSeed>,
) -> SubscriptionRequest<DefaultIds, Pg18> {
    if let Some(seed) = seed {
        if let Some(subscriber) = seed.subscriber {
            request = request.subscriber(subscriber);
        }
        request = request.subject_rows(seed.subject_rows);
        for (columns, rows) in seed.term_values {
            request = request.term_values(columns, rows);
        }
    }
    request
}

/// The catalog tables a Postgres `SELECT` names.
fn read_tables(catalog: &PgDieselDatabase, pg_sql: &str) -> Vec<TableId> {
    let Ok(statements) = Parser::parse_sql(&PostgreSqlDialect {}, pg_sql) else {
        return Vec::new();
    };
    let mut tables = Vec::new();
    let _ = walk_relations(&statements, |name| {
        if let Some(id) = relation_target(name)
            .and_then(|target| catalog_helpers::table_id_for_name::<Postgres>(catalog, target))
            && !tables.contains(&id)
        {
            tables.push(id);
        }
        core::ops::ControlFlow::<()>::Continue(())
    });
    tables
}

/// Resolve private reads to catalog identities, preserving schema and quoting.
fn private_relations(
    statement: &Statement,
    catalog: &PgDieselDatabase,
    audit_tables: &[(TableId, &'static str)],
) -> Option<MaterializerError> {
    match walk_relations(statement, |name| {
        let Some(ident) = name.0.last().and_then(|part| part.as_ident()) else {
            return core::ops::ControlFlow::Continue(());
        };
        if let Some(table) = crate::writer_schema::TABLES
            .iter()
            .copied()
            .chain(std::iter::once("device_enrolments"))
            .find(|table| ident.value.eq_ignore_ascii_case(table))
        {
            return core::ops::ControlFlow::Break(MaterializerError::BookkeepingRead(
                table.to_string(),
            ));
        }
        if let Some(id) = relation_target(name)
            .and_then(|target| catalog_helpers::table_id_for_name::<Postgres>(catalog, target))
            && let Some(table) = audit_tables.iter().find(|(audit_id, _)| *audit_id == id)
        {
            return core::ops::ControlFlow::Break(MaterializerError::AuditRead(table.1.to_owned()));
        }
        core::ops::ControlFlow::Continue(())
    }) {
        core::ops::ControlFlow::Break(table) => Some(table),
        core::ops::ControlFlow::Continue(()) => None,
    }
}

/// Reverse translate one SQLite-dialect statement into Postgres against
/// `catalog`, the SQLite caller functions mapped to the settings the server
/// binds. Placeholders translate as syntax, values never enter the SQL, and
/// the result says what each placeholder takes.
///
/// # Errors
///
/// [`MaterializerError::Translate`] when the text is not one SQLite statement
/// or does not reverse translate.
pub(crate) fn translate_select(
    catalog: &PgDieselDatabase,
    caller: Option<&CallerMappings>,
    sqlite_sql: &str,
) -> Result<ReversedStatement, MaterializerError> {
    let mut statements = Parser::parse_sql(&SQLiteDialect {}, sqlite_sql)
        .map_err(|err| MaterializerError::Translate(format!("{err}")))?;
    if statements.len() != 1 {
        return Err(MaterializerError::Translate(
            "expected exactly one SQL statement".to_owned(),
        ));
    }
    let statement = statements.remove(0);
    let unmapped;
    let options = if let Some(caller) = caller {
        &*caller.options
    } else {
        unmapped = Pg2SqliteOptions::default();
        &unmapped
    };
    let context = TranslationContext::new(options);
    statement
        .reverse_translate(catalog, &context)
        .map_err(|err| MaterializerError::Translate(format!("{err}")))
}

/// Rewrite a row query's select list to the columns of the table it reads
/// that the caller's client copy shows.
///
/// The replica holds the application's table as the caller's kind sees it,
/// so a subscription naming fewer columns still has to bring those whole
/// rows, or the left-out columns land empty and the changes to them alone
/// never arrive. The client runs the query as written against its replica,
/// which keeps the columns the caller asked for. Naming the catalog's
/// columns keeps the stored `SELECT` at the catalog's shape when the live
/// table gains a column, so the snapshot's inner query and the engine's
/// re-execution carry the catalog's column list.
///
/// For a `kind` whose copy shows every column, a list of plain columns
/// widens to the catalog's columns and a wildcard stays. For a `kind` whose
/// copy shows only some (R108 decision P10), a wildcard or a list of plain
/// columns it shows both narrow to the columns it shows. Aggregates,
/// groupings, `DISTINCT` and expressions keep their own list, and a table
/// the catalog cannot hold to one catalog entry keeps the wildcard.
///
/// # Errors
///
/// [`NotGranted::Named`] when a row query from `kind` names a column its
/// copy hides, or reads a table whose key or `version` column the copy
/// hides, since the copy could neither hold the rows nor tell them apart.
fn widen_column_subset(
    catalog: &PgDieselDatabase,
    shapes: &CatalogShapes,
    statement: &mut Statement,
    kind: Option<CallerKind>,
    version: impl Fn(TableId) -> Option<ColumnId>,
) -> Result<(), NotGranted> {
    let Statement::Query(query) = statement else {
        return Ok(());
    };
    let SetExpr::Select(select) = query.body.as_mut() else {
        return Ok(());
    };
    if !row_select(select) {
        return Ok(());
    }
    let plain = |expr: &Expr| match expr {
        Expr::Identifier(ident) => Some(ident.clone()),
        Expr::CompoundIdentifier(parts) => parts.last().cloned(),
        _ => None,
    };
    let named: Option<Vec<Ident>> = if select.projection.is_empty() {
        None
    } else {
        select
            .projection
            .iter()
            .map(|item| match item {
                SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, .. } => {
                    plain(expr)
                }
                SelectItem::Wildcard(_)
                | SelectItem::QualifiedWildcard(..)
                | SelectItem::ExprWithAliases { .. } => None,
            })
            .collect()
    };
    let wildcard = matches!(
        select.projection.as_slice(),
        [SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(..)]
    );
    if named.is_none() && !wildcard {
        return Ok(());
    }
    let table = single_table(catalog, select);
    let partial = kind
        .zip(table)
        .and_then(|(kind, table)| Some((kind, table, Arc::clone(shapes.shown(kind, table)?))));
    let Some((kind, table, shown)) = partial else {
        if named.is_some() {
            select.projection = match table {
                Some(table) if !shapes.shape(table).column_names().is_empty() => {
                    columns(shapes, table, None)
                }
                _ => vec![SelectItem::Wildcard(WildcardAdditionalOptions::default())],
            };
        }
        return Ok(());
    };
    let reads = |column: ColumnId| shown.binary_search(&column).is_ok();
    let names_shown = named.iter().flatten().all(|ident| {
        catalog_helpers::column_id_for_name::<Postgres>(
            catalog,
            table,
            &ident.value,
            ident.quote_style.is_some(),
        )
        .is_some_and(reads)
    });
    let mut identifying = shapes
        .shape(table)
        .primary_key_columns()
        .filter_map(|column| ColumnId::try_from(column).ok())
        .chain(version(table));
    if !names_shown || !identifying.all(reads) {
        return Err(NotGranted::Named {
            table: catalog_helpers::table_name::<Pg18>(catalog, table).unwrap_or_default(),
            kind,
        });
    }
    select.projection = columns(shapes, table, Some(&shown));
    Ok(())
}

/// Whether `select` delivers rows rather than a value per group or a set
/// of distinct values.
fn row_select(select: &Select) -> bool {
    let grouped = !matches!(&select.group_by, GroupByExpr::Expressions(exprs, mods)
        if exprs.is_empty() && mods.is_empty());
    let distinct = matches!(select.distinct, Some(Distinct::Distinct | Distinct::On(_)));
    !grouped && !distinct && select.having.is_none()
}

/// The table `pg_sql` reads when it is a row query projecting plain columns
/// of one table whose columns `kind`'s copy shows only some of, as
/// [`widen_column_subset`] leaves such a query.
fn narrowed_table(
    catalog: &PgDieselDatabase,
    shapes: &CatalogShapes,
    pg_sql: &str,
    kind: CallerKind,
) -> Option<TableId> {
    let statements = Parser::parse_sql(&PostgreSqlDialect {}, pg_sql).ok()?;
    let [Statement::Query(query)] = statements.as_slice() else {
        return None;
    };
    let SetExpr::Select(select) = query.body.as_ref() else {
        return None;
    };
    let plain = select
        .projection
        .iter()
        .all(|item| matches!(item, SelectItem::UnnamedExpr(Expr::Identifier(_))));
    if !row_select(select) || !plain {
        return None;
    }
    let table = single_table(catalog, select)?;
    shapes.shown(kind, table).map(|_| table)
}

trait RulesReach: Send + Sync {
    fn read_by(&self, table: TableId) -> Arc<[TableId]>;
    fn policy_columns(&self, table: TableId, request: &Request) -> Option<Arc<[ColumnId]>>;
}

impl<P: PolicyReach + Send + Sync> RulesReach for P {
    fn read_by(&self, table: TableId) -> Arc<[TableId]> {
        PolicyReach::read_by(self, table)
    }

    fn policy_columns(&self, table: TableId, request: &Request) -> Option<Arc<[ColumnId]>> {
        PolicyReach::policy_columns(self, table, request)
    }
}

/// The one table a select reads, when the catalog knows it.
fn single_table(catalog: &PgDieselDatabase, select: &Select) -> Option<TableId> {
    let [TableWithJoins { relation, joins }] = select.from.as_slice() else {
        return None;
    };
    if !joins.is_empty() {
        return None;
    }
    let TableFactor::Table { name, .. } = relation else {
        return None;
    };
    name.0
        .last()
        .and_then(ObjectNamePart::as_ident)
        .and_then(|ident| catalog_helpers::table_id::<Postgres>(catalog, &ident.value))
}

/// The catalog's columns of `table` as projection items in catalog order,
/// only those of `shown` when given.
fn columns(shapes: &CatalogShapes, table: TableId, shown: Option<&[ColumnId]>) -> Vec<SelectItem> {
    (0..)
        .zip(shapes.shape(table).column_names())
        .filter(|(column, _)| shown.is_none_or(|shown| shown.binary_search(column).is_ok()))
        .map(|(_, name): (ColumnId, _)| {
            SelectItem::UnnamedExpr(Expr::Identifier(Ident::with_quote('"', name.as_str())))
        })
        .collect()
}

/// `folded` with every column outside `shown` set to `NULL`, as a client
/// copy holding only `shown` stores the row (R108 decision P1). A delete
/// carries only the key and passes unchanged, and an update leaves the
/// columns it left undefined undefined.
///
/// # Errors
///
/// [`MaterializerError::Emit`] when an op names a column its table lacks.
fn narrow(folded: &WirePatchSet, shown: &[ColumnId]) -> Result<WirePatchSet, MaterializerError> {
    let keeps = |column: usize| {
        ColumnId::try_from(column).is_ok_and(|column| shown.binary_search(&column).is_ok())
    };
    let emit = |err: sqlite_diff_rs::Error| MaterializerError::Emit(err.to_string());
    let mut narrowed = WirePatchSet::new();
    for op in folded.iter() {
        narrowed = match op {
            PatchsetOp::Insert {
                table,
                values,
                indirect,
            } => {
                let mut insert = Insert::from(table.clone());
                for (column, value) in values.iter().enumerate() {
                    insert = if keeps(column) {
                        insert.set(column, value.clone())
                    } else {
                        insert.set_null(column)
                    }
                    .map_err(emit)?;
                }
                narrowed.insert(insert.indirect(indirect))
            }
            PatchsetOp::Update {
                table,
                pk,
                entries,
                indirect,
            } => {
                let mut update = Update::<_, PatchsetFormat, String, Vec<u8>>::from(table.clone());
                for (column, ((), new)) in entries.iter().enumerate() {
                    // The key rides beside the entries, and every copy shows it.
                    let key = table
                        .primary_key_index(column)
                        .and_then(|position| pk.get(position));
                    update = match (key, new) {
                        (Some(value), _) => update.set(column, value.clone()),
                        (None, Some(value)) if keeps(column) => update.set(column, value.clone()),
                        (None, Some(_)) => update.set_null(column),
                        (None, None) => Ok(update),
                    }
                    .map_err(emit)?;
                }
                narrowed.update(update.indirect(indirect))
            }
            PatchsetOp::Delete {
                table,
                pk,
                indirect,
            } => narrowed.delete(PatchDelete::new(table.clone(), pk.to_vec()).indirect(indirect)),
        };
    }
    Ok(narrowed)
}

/// `SELECT EXISTS(...)` row from Postgres, which yields a boolean.
#[derive(QueryableByName)]
struct PresentBool {
    #[diesel(sql_type = diesel::sql_types::Bool)]
    present: bool,
}

/// Probe one op for a stale-version conflict against a Postgres target. The
/// read runs under whatever RLS context the caller has set on `conn`.
///
/// # Errors
///
/// [`MaterializerError::Apply`] on a query failure, [`MaterializerError::Parse`]
/// when the read-back row is not valid JSON.
pub(crate) async fn probe_conflict_pg(
    conflict: &PlannedConflict,
    conn: &mut AsyncPgConnection,
) -> Result<ConflictProbe, MaterializerError> {
    let mut predicate: Vec<String> = conflict
        .pk_columns
        .iter()
        .enumerate()
        .map(|(index, col)| format!("{} = ${}", quote_ident(col), index + 1))
        .collect();
    predicate.push(format!(
        "{} = ${}",
        quote_ident(&conflict.version_column),
        conflict.pk_columns.len() + 1
    ));
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM {} WHERE {}) AS present",
        quote_ident(&conflict.table),
        predicate.join(" AND "),
    );
    let mut query = sql_query(sql).into_boxed::<diesel::pg::Pg>();
    for value in &conflict.pk_values {
        query = bind_value_pg(query, value);
    }
    query = bind_value_pg(query, &conflict.basis);
    let present: PresentBool = diesel_async::RunQueryDsl::get_result(query, conn).await?;
    if present.present {
        return Ok(ConflictProbe::Clear);
    }
    Ok(ConflictProbe::Stale(
        read_current_row_pg(conflict, conn).await?,
    ))
}

/// Read the current row for a conflict reply from Postgres, as a JSON object.
async fn read_current_row_pg(
    conflict: &PlannedConflict,
    conn: &mut AsyncPgConnection,
) -> Result<Option<ServerRow>, MaterializerError> {
    read_row_by_pk(
        conn,
        &conflict.select_list,
        &conflict.table,
        &conflict.version_column,
        &conflict.pk_columns,
        &conflict.pk_values,
    )
    .await
}

/// Read the row named by a primary key from Postgres, as a JSON object, the
/// current version rendered from the row itself. Projects `select_list`, the
/// catalog's columns, so a column the live table gained under the running
/// server never reaches the client. Raw SQL because the table is the
/// application's own and only known at runtime.
///
/// # Errors
///
/// [`MaterializerError::Apply`] on a query failure and
/// [`MaterializerError::Parse`] when the read-back row is not valid JSON.
async fn read_row_by_pk(
    conn: &mut AsyncPgConnection,
    select_list: &str,
    table: &str,
    version_column: &str,
    pk_columns: &[String],
    pk_values: &[WireValue],
) -> Result<Option<ServerRow>, MaterializerError> {
    let predicate: Vec<String> = pk_columns
        .iter()
        .enumerate()
        .map(|(index, col)| format!("{} = ${}", quote_ident(col), index + 1))
        .collect();
    let sql = format!(
        "SELECT row_to_json(r)::text AS row_json FROM (SELECT {select_list} FROM {} t WHERE {}) r LIMIT 1",
        quote_ident(table),
        predicate.join(" AND "),
    );
    let mut query = sql_query(sql).into_boxed::<diesel::pg::Pg>();
    for value in pk_values {
        query = bind_value_pg(query, value);
    }
    let rows: Vec<RowJson> = diesel_async::RunQueryDsl::load(query, conn).await?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(None);
    };
    let json: serde_json::Value = serde_json::from_str(&row.row_json)
        .map_err(|err| MaterializerError::Parse(format!("{err}")))?;
    let version = json
        .get(version_column)
        .map(json_scalar_to_string)
        .unwrap_or_default();
    Ok(Some(ServerRow {
        version,
        row_json: row.row_json,
    }))
}

/// The stored form of one wire value for a settled conflict outcome.
pub(crate) fn stored_value(value: &WireValue) -> crate::writer_schema::StoredValue {
    use crate::writer_schema::StoredValue;
    match value {
        Value::Integer(int) => StoredValue::Integer(*int),
        Value::Real(real) => StoredValue::Real(*real),
        Value::Text(text) => StoredValue::Text(text.clone()),
        Value::Blob(blob) => StoredValue::Blob(blob.clone()),
        Value::Null => StoredValue::Null,
    }
}

/// The wire value a stored conflict primary-key value binds as.
pub(crate) fn wire_value(value: &crate::writer_schema::StoredValue) -> WireValue {
    use crate::writer_schema::StoredValue;
    match value {
        StoredValue::Integer(int) => Value::Integer(*int),
        StoredValue::Real(real) => Value::Real(*real),
        StoredValue::Text(text) => Value::Text(text.clone()),
        StoredValue::Blob(blob) => Value::Blob(blob.clone()),
        StoredValue::Null => Value::Null,
    }
}

/// Read the current row for a re-answered settled conflict, fresh from
/// Postgres, under the RLS context the caller set on `conn`, projecting
/// `select_list`, the table's catalog columns.
pub(crate) async fn read_settled_conflict_row(
    conn: &mut AsyncPgConnection,
    select_list: &str,
    table: &str,
    version_column: &str,
    pk_columns: &[String],
    pk_values: &[crate::writer_schema::StoredValue],
) -> Result<Option<ServerRow>, MaterializerError> {
    let values: Vec<WireValue> = pk_values.iter().map(wire_value).collect();
    read_row_by_pk(
        conn,
        select_list,
        table,
        version_column,
        pk_columns,
        &values,
    )
    .await
}

/// Bind one wire value with the Postgres SQL type matching its variant.
fn bind_value_pg<'a>(
    query: BoxedSqlQuery<'a, diesel::pg::Pg, SqlQuery>,
    value: &WireValue,
) -> BoxedSqlQuery<'a, diesel::pg::Pg, SqlQuery> {
    match value {
        Value::Integer(int) => query.bind::<BigInt, _>(*int),
        Value::Real(real) => query.bind::<Double, _>(*real),
        Value::Text(text) => query.bind::<Text, _>(text.clone()),
        Value::Blob(blob) => query.bind::<Binary, _>(blob.clone()),
        Value::Null => query.bind::<Nullable<Text>, _>(None::<String>),
    }
}

/// `SELECT json_object(...)` row.
#[derive(QueryableByName)]
struct RowJson {
    #[diesel(sql_type = Text)]
    row_json: String,
}

/// Render a JSON scalar as the text the wire form expects.
fn json_scalar_to_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// Resolve a column name by ordinal index.
fn column_name_at(
    db: &PgDieselDatabase,
    table_id: u32,
    index: usize,
) -> Result<String, MaterializerError> {
    let column_id =
        u16::try_from(index).map_err(|_| MaterializerError::SchemaMismatch(index.to_string()))?;
    catalog_helpers::column_name::<Pg18>(db, table_id, column_id)
        .ok_or_else(|| MaterializerError::SchemaMismatch(format!("column {index}")))
}

/// The catalog column ids of `table`'s columns at `ordinals`.
fn column_ids(
    table: &str,
    ordinals: impl IntoIterator<Item = usize>,
) -> Result<Vec<ColumnId>, MaterializerError> {
    ordinals
        .into_iter()
        .map(|ordinal| {
            ColumnId::try_from(ordinal)
                .map_err(|_| MaterializerError::SchemaMismatch(format!("{table} column {ordinal}")))
        })
        .collect()
}

/// Zstd-compress a raw bulk payload at the materializer's standard level.
///
/// Reuses one compression context per thread. A fresh context clears its
/// tables on every call, which on a patch-sized payload costs about fifteen
/// times the compression itself.
///
/// # Errors
///
/// Propagates the underlying [`std::io::Error`].
pub(crate) fn compress(bytes: &[u8]) -> std::io::Result<Vec<u8>> {
    thread_local! {
        static COMPRESSOR: std::cell::RefCell<Option<zstd::bulk::Compressor<'static>>> =
            const { std::cell::RefCell::new(None) };
    }
    crate::counters::add(&crate::counters::PATCH_COMPRESSIONS, 1);
    COMPRESSOR.with_borrow_mut(|slot| {
        let compressor = match slot {
            Some(compressor) => compressor,
            None => slot.insert(zstd::bulk::Compressor::new(ZSTD_LEVEL)?),
        };
        compressor.compress(bytes)
    })
}

/// Zstd-decompress a bulk payload.
///
/// # Errors
///
/// Propagates the underlying [`std::io::Error`].
pub(crate) fn decompress(payload_zstd: &[u8]) -> std::io::Result<Vec<u8>> {
    zstd::decode_all(payload_zstd)
}

#[cfg(test)]
mod registry_write_tests {
    //! Which of connetto's bot registry tables a client mutation may target.

    use super::registry_table;

    /// A client writes its registration codes and its installations, so the
    /// write path admits those whatever the deployment's write policy names.
    #[test]
    fn the_client_written_registry_tables_are_admitted() {
        for table in [
            "connetto_registration_codes",
            "connetto_installations",
            "connetto_installation_optional_tables",
        ] {
            assert!(registry_table(table), "{table} is written by a client");
        }
    }

    /// Only the server writes a bot and its list, at registration. A client
    /// mutation on either would let a permissive deployment rule forge a bot
    /// or widen its list, so the write path refuses them.
    #[test]
    fn the_server_written_registry_tables_are_refused() {
        for table in ["connetto_bots", "connetto_bot_lists"] {
            assert!(
                !registry_table(table),
                "{table} is written by the server only"
            );
        }
    }
}

#[cfg(test)]
mod widen_tests {
    //! Which subscription shapes the server widens to the catalog's columns.

    use connetto_core::{CallerKind, KindRoles};
    use subql::ColumnId;

    use sqlparser::dialect::PostgreSqlDialect;
    use sqlparser::parser::Parser;

    use super::{
        CallerMappings, Materializer, MaterializerError, RuntimeWritableCatalog,
        widen_column_subset,
    };
    use crate::catalog_shapes::CatalogShapes;
    use crate::kind_grants::NotGranted;

    const TABLES: &str = "CREATE TABLE docs (id INT PRIMARY KEY, title TEXT, owner TEXT); \
         CREATE TABLE pages (id INT PRIMARY KEY, label TEXT);";

    /// `sql` widened for `kind` against a catalog whose roles document
    /// declares `anon` and `authenticated` and ends with `grants`, `docs`
    /// carrying `version` as its version column.
    fn widened_as(
        grants: &str,
        sql: &str,
        kind: Option<CallerKind>,
        version: Option<ColumnId>,
    ) -> Result<String, NotGranted> {
        let catalog = connetto_test_harness::catalog(&format!(
            "{TABLES}\nCREATE ROLE anon NOLOGIN;\nCREATE ROLE authenticated NOLOGIN;\n{grants}"
        ));
        let mut statement = Parser::parse_sql(&PostgreSqlDialect {}, sql)
            .expect("the test SQL parses")
            .remove(0);
        let shapes = CatalogShapes::of(&catalog)
            .expect("the test catalog names its columns")
            .showing(&catalog, &catalog, KindRoles::defaults());
        widen_column_subset(&catalog, &shapes, &mut statement, kind, |_| version)?;
        Ok(statement.to_string())
    }

    fn widened(sql: &str) -> String {
        widened_as("", sql, None, None).expect("nothing is refused without a kind")
    }

    fn refused(kind: CallerKind) -> Result<String, NotGranted> {
        Err(NotGranted::Named {
            table: "docs".to_owned(),
            kind,
        })
    }

    const ANON_READS_ID_AND_TITLE: &str = "GRANT SELECT (id, title) ON docs TO anon;\n\
         GRANT SELECT ON docs TO authenticated;";

    /// Every column, or plain columns its copy shows, widen to the columns
    /// the kind's copy shows, while another kind keeps the whole table.
    #[test]
    fn a_row_query_widens_to_the_columns_the_kinds_copy_shows() {
        let anon = Some(CallerKind::Anon);
        assert_eq!(
            widened_as(ANON_READS_ID_AND_TITLE, "SELECT * FROM docs", anon, None),
            Ok("SELECT \"id\", \"title\" FROM docs".to_owned()),
        );
        assert_eq!(
            widened_as(
                ANON_READS_ID_AND_TITLE,
                "SELECT d.title FROM docs AS d WHERE d.id = $1",
                anon,
                None,
            ),
            Ok("SELECT \"id\", \"title\" FROM docs AS d WHERE d.id = $1".to_owned()),
        );
        assert_eq!(
            widened_as(
                ANON_READS_ID_AND_TITLE,
                "SELECT * FROM docs",
                Some(CallerKind::Authenticated),
                None,
            ),
            Ok("SELECT * FROM docs".to_owned()),
        );
    }

    /// A query naming a column the kind's copy hides is refused, as is a row
    /// query on a table whose key or version column the copy hides.
    #[test]
    fn a_row_query_the_kinds_copy_cannot_hold_is_refused() {
        let anon = Some(CallerKind::Anon);
        assert_eq!(
            widened_as(
                ANON_READS_ID_AND_TITLE,
                "SELECT id, owner FROM docs",
                anon,
                None
            ),
            refused(CallerKind::Anon),
        );
        assert_eq!(
            widened_as(
                "GRANT SELECT (title, owner) ON docs TO anon;",
                "SELECT * FROM docs",
                anon,
                None,
            ),
            refused(CallerKind::Anon),
        );
        assert_eq!(
            widened_as(ANON_READS_ID_AND_TITLE, "SELECT * FROM docs", anon, Some(2)),
            refused(CallerKind::Anon),
        );
    }

    /// A materializer finds the version column its write catalog names, so a
    /// row query holds where the kind's copy shows that column and is refused
    /// where the copy hides it.
    #[test]
    fn a_row_query_needs_the_declared_version_column_in_the_kinds_copy() {
        let translated = |version: &str| {
            Materializer::builder(connetto_test_harness::catalog(&format!(
                "{TABLES}\nCREATE ROLE anon NOLOGIN;\nCREATE ROLE authenticated NOLOGIN;\n\
                 {ANON_READS_ID_AND_TITLE}"
            )))
            .with_write_catalog(
                RuntimeWritableCatalog::builder()
                    .versioned("docs", version)
                    .build(),
            )
            .with_caller(
                CallerMappings::of(
                    "app_reader",
                    KindRoles::defaults(),
                    connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
                )
                .expect("the caller mapping holds"),
            )
            .build()
            .expect("the catalog builds")
            .translate_subscription("SELECT * FROM docs", Some(CallerKind::Anon))
        };
        assert_eq!(
            translated("title").expect("the copy shows `title`").sql,
            "SELECT \"id\", \"title\" FROM docs",
        );
        assert!(matches!(
            translated("owner"),
            Err(MaterializerError::NotGranted(NotGranted::Named { table, kind: CallerKind::Anon }))
                if table == "docs"
        ));
    }

    /// Plain columns, aliased or qualified by the table read, widen to the
    /// catalog's columns of the table read, in catalog order.
    #[test]
    fn a_plain_column_list_widens_to_the_catalogs_columns() {
        assert_eq!(
            widened("SELECT id, title FROM docs WHERE owner = $1"),
            "SELECT \"id\", \"title\", \"owner\" FROM docs WHERE owner = $1"
        );
        assert_eq!(
            widened("SELECT d.id AS i, d.title FROM docs AS d"),
            "SELECT \"id\", \"title\", \"owner\" FROM docs AS d"
        );
    }

    /// A select the catalog cannot hold to one catalog entry keeps the
    /// wildcard, since a partial list would drop columns from the rows.
    #[test]
    fn a_shape_the_catalog_cannot_hold_keeps_the_wildcard() {
        assert_eq!(widened("SELECT id FROM ghosts"), "SELECT * FROM ghosts");
        assert_eq!(
            widened("SELECT id FROM docs JOIN pages ON docs.id = pages.id"),
            "SELECT * FROM docs JOIN pages ON docs.id = pages.id"
        );
        // A from clause of more than one table names no single entry.
        assert_eq!(
            widened("SELECT id FROM docs, pages"),
            "SELECT * FROM docs, pages"
        );
        // A table the select reads through a subquery is not a plain table.
        assert_eq!(
            widened("SELECT n FROM (SELECT id AS n FROM docs) d"),
            "SELECT * FROM (SELECT id AS n FROM docs) d"
        );
    }

    /// A shape whose list is its result keeps it.
    #[test]
    fn aggregates_groupings_distinct_and_set_operations_keep_their_list() {
        for sql in [
            "SELECT COUNT(*) FROM docs",
            "SELECT owner, COUNT(*) FROM docs GROUP BY owner",
            "SELECT owner FROM docs GROUP BY owner HAVING COUNT(*) > 1",
            "SELECT DISTINCT title FROM docs",
            "SELECT DISTINCT ON (title) id FROM docs",
            "SELECT id + 1 FROM docs",
            "SELECT id FROM docs UNION SELECT id FROM pages",
            "INSERT INTO docs (id) VALUES (1)",
        ] {
            assert_eq!(widened(sql), sql, "{sql} keeps its own list");
        }
    }
}

#[cfg(test)]
mod followed_columns_tests {
    //! Which columns a partial reader's row subscription follows beside its
    //! own (R108 decision P11).

    use connetto_core::{CallerKind, KindRoles};
    use subql::{PgDieselDatabase, catalog_helpers};

    use super::{Postgres, narrowed_table};
    use crate::catalog_shapes::CatalogShapes;

    /// `anon` reads `id` and `title` of `docs`, `authenticated` all of it.
    const CATALOG: &str = "CREATE TABLE docs (id INT PRIMARY KEY, title TEXT, owner TEXT);\n\
         CREATE TABLE pages (id INT PRIMARY KEY, label TEXT);\n\
         CREATE SCHEMA app;\n\
         CREATE TABLE app.notes (id INT PRIMARY KEY, body TEXT);\n\
         CREATE ROLE anon NOLOGIN;\n\
         CREATE ROLE authenticated NOLOGIN;\n\
         GRANT SELECT (id, title) ON docs TO anon;\n\
         GRANT SELECT ON docs TO authenticated;";

    fn catalog() -> (std::sync::Arc<PgDieselDatabase>, CatalogShapes) {
        let catalog = connetto_test_harness::catalog(CATALOG);
        let shapes = CatalogShapes::of(&catalog)
            .expect("the test catalog names its columns")
            .showing(&catalog, &catalog, KindRoles::defaults());
        (catalog, shapes)
    }

    fn table(catalog: &PgDieselDatabase, schema: Option<&str>, name: &str) -> subql::TableId {
        let name = schema.map_or_else(|| name.to_owned(), |schema| format!("{schema}.{name}"));
        catalog_helpers::table_id::<Postgres>(catalog, &name).expect("a test table")
    }

    #[test]
    fn only_a_partial_readers_row_query_follows_policy_columns() {
        let (catalog, shapes) = catalog();
        let docs = table(&catalog, None, "docs");
        let narrowed = |sql: &str, kind| narrowed_table(&catalog, &shapes, sql, kind);
        assert_eq!(
            narrowed("SELECT \"id\", \"title\" FROM docs", CallerKind::Anon),
            Some(docs),
        );
        assert_eq!(
            narrowed("SELECT id, title FROM docs", CallerKind::Authenticated),
            None,
            "a kind reading the whole table follows its own columns",
        );
        for sql in [
            "SELECT COUNT(*) FROM docs",
            "SELECT DISTINCT title FROM docs",
            "SELECT id + 1 FROM docs",
            "SELECT id FROM docs UNION SELECT id FROM docs",
            "SELECT id FROM docs; SELECT title FROM docs",
            "SELECT id FROM pages",
            "not sql",
        ] {
            assert_eq!(narrowed(sql, CallerKind::Anon), None, "{sql}");
        }
    }
}

#[cfg(test)]
mod narrow_tests {
    //! What a client copy showing only some columns receives of a change.

    use std::sync::Arc;

    use pg_walstream::{ChangeEvent, ColumnValue, Lsn, ReplicaIdentity, RowData};
    use sqlite_diff_rs::{ParsedDiffSet, PatchsetOp, Value};
    use subql::emit::pgoutput_patchset_builder;

    use super::narrow;

    /// One cell a client receives, [`None`] for a column an update leaves undefined.
    type Cell = Option<Value<String, Vec<u8>>>;

    /// One row of `docs`, every column as text.
    fn row(id: &str, title: &str, owner: &str) -> RowData {
        let mut data = RowData::with_capacity(3);
        data.push(Arc::from("id"), ColumnValue::text(id));
        data.push(Arc::from("title"), ColumnValue::text(title));
        data.push(Arc::from("owner"), ColumnValue::text(owner));
        data
    }

    /// `change` folded, narrowed to `docs`' key and title, and read back as
    /// the key and the cells a client receives.
    fn narrowed(change: ChangeEvent) -> (Vec<Value<String, Vec<u8>>>, Vec<Cell>) {
        let catalog = connetto_test_harness::catalog(
            "CREATE TABLE docs (id INT PRIMARY KEY, title TEXT, owner TEXT);",
        );
        let folded = pgoutput_patchset_builder(&catalog, &[change]).expect("event folds");
        let bytes: Vec<u8> = narrow(&folded, &[0, 1]).expect("event narrows").build();
        let ParsedDiffSet::Patchset(patchset) = ParsedDiffSet::parse(&bytes).expect("parses")
        else {
            panic!("expected a patchset");
        };
        let operations: Vec<_> = patchset.iter().collect();
        let [operation] = operations.as_slice() else {
            panic!("expected one operation, got {operations:?}");
        };
        match operation {
            PatchsetOp::Insert { values, .. } => (
                vec![values[0].clone()],
                values.iter().cloned().map(Some).collect(),
            ),
            PatchsetOp::Update { pk, entries, .. } => (
                pk.to_vec(),
                entries.iter().map(|((), new)| new.clone()).collect(),
            ),
            PatchsetOp::Delete { pk, .. } => (pk.to_vec(), Vec::new()),
        }
    }

    /// An insert carries the shown columns and `NULL` in the hidden one.
    #[test]
    fn an_insert_hides_the_columns_the_copy_does_not_show() {
        let (key, cells) = narrowed(ChangeEvent::insert(
            "public",
            "docs",
            0,
            row("1", "draft", "alice"),
            Lsn::new(1),
        ));
        assert_eq!(key, [Value::Integer(1)]);
        assert_eq!(
            cells,
            [
                Some(Value::Integer(1)),
                Some(Value::Text("draft".to_owned())),
                Some(Value::Null),
            ]
        );
    }

    /// An update keeps its key, carries a shown column it changed, and sets
    /// a hidden column it changed to `NULL`.
    #[test]
    fn an_update_keeps_its_key_and_hides_what_the_copy_does_not_show() {
        let (key, cells) = narrowed(ChangeEvent::update(
            "public",
            "docs",
            0,
            Some(row("1", "draft", "alice")),
            row("1", "final", "bob"),
            ReplicaIdentity::Full,
            vec![Arc::from("id")],
            Lsn::new(1),
        ));
        assert_eq!(key, [Value::Integer(1)]);
        assert_eq!(cells[1], Some(Value::Text("final".to_owned())));
        assert_eq!(cells[2], Some(Value::Null));
    }
}

#[cfg(test)]
mod wire_contract {
    use super::{PgValue, Postgres, SqliteValue, StorageEncoder, sqlite_value};
    use sql_values::postgres::{
        PgDate, PgJsonb, PgNumeric, PgTime, PgTimestamp, PgTimestampTz, PgUuid,
    };
    use subql::{AggValue, NumericValue};

    #[test]
    fn storage_cells_cover_each_scalar_variant() {
        let encoder = StorageEncoder::new();
        assert!(encoder.value(&PgValue::<Postgres>::Missing, None).is_err());
        let uuid = PgUuid::parse("550e8400-e29b-41d4-a716-446655440000").expect("valid uuid");
        let date = PgDate::from_ymd(2020, 1, 2).expect("date");
        let time = PgTime::from_hms_micro(3, 4, 5, 0).expect("time");
        let timestamp = PgTimestamp::new(date, time).expect("timestamp");
        for (value, expected) in [
            (PgValue::<Postgres>::Null, SqliteValue::Null),
            (PgValue::Bool(true), SqliteValue::Integer(1)),
            (PgValue::Bool(false), SqliteValue::Integer(0)),
            (PgValue::Int(42), SqliteValue::Integer(42)),
            (PgValue::Float(1.5), SqliteValue::Real(1.5)),
            (
                PgValue::Float(f64::INFINITY),
                SqliteValue::Real(f64::INFINITY),
            ),
            (
                PgValue::Float(f64::NEG_INFINITY),
                SqliteValue::Real(f64::NEG_INFINITY),
            ),
            (PgValue::Float(f64::NAN), SqliteValue::Null),
            (
                PgValue::String("hi".to_owned()),
                SqliteValue::Text("hi".to_owned()),
            ),
            (
                PgValue::Bytes(b"hi".to_vec()),
                SqliteValue::Blob(b"hi".to_vec()),
            ),
            (
                PgValue::Bytes(vec![0xff, b'a']),
                SqliteValue::Blob(vec![0xff, b'a']),
            ),
            (
                PgValue::Uuid(uuid),
                SqliteValue::Blob(uuid.as_bytes().to_vec()),
            ),
            (
                PgValue::Timestamp(timestamp),
                SqliteValue::Text("2020-01-02 03:04:05.000000".to_owned()),
            ),
            (
                PgValue::TimestampTz(
                    PgTimestampTz::from_pg_micros(timestamp.pg_micros()).expect("timestamptz"),
                ),
                SqliteValue::Text("2020-01-02 03:04:05.000000+00:00".to_owned()),
            ),
            (
                PgValue::Date(date),
                SqliteValue::Text("2020-01-02".to_owned()),
            ),
            (
                PgValue::Time(time),
                SqliteValue::Text("03:04:05.000000".to_owned()),
            ),
            (
                PgValue::Json(serde_json::json!({"k": 1})),
                SqliteValue::Text("{\"k\":1}".to_owned()),
            ),
            (
                PgValue::Jsonb(PgJsonb::parse("{\"k\":1}").expect("jsonb")),
                SqliteValue::Text("{\"k\": 1}".to_owned()),
            ),
            (
                PgValue::Interval(interval()),
                SqliteValue::Text("1 day 02:03:04.5".to_owned()),
            ),
            (
                PgValue::Decimal(
                    PgNumeric::parse("123456789.1234567890123456789").expect("decimal"),
                ),
                SqliteValue::Text("123456789.1234567890123456789".to_owned()),
            ),
        ] {
            let stored = sqlite_value(encoder.value(&value, None).expect("storage cell"));
            assert_eq!(stored, expected, "storage cell of {value:?}");
        }
    }

    #[test]
    fn aggregate_cells_match_the_wire_contract() {
        let encoder = StorageEncoder::new();
        for (value, expected) in [
            (AggValue::CountStar(0), SqliteValue::Integer(0)),
            (AggValue::CountStar(1), SqliteValue::Integer(1)),
            (AggValue::CountColumn(0), SqliteValue::Integer(0)),
            (AggValue::CountColumn(42), SqliteValue::Integer(42)),
            (AggValue::Sum(None), SqliteValue::Null),
            (
                AggValue::Sum(Some(NumericValue::Integer(10))),
                SqliteValue::Integer(10),
            ),
            (
                AggValue::Sum(Some(NumericValue::Integer(9_007_199_254_740_993))),
                SqliteValue::Integer(9_007_199_254_740_993),
            ),
            (
                AggValue::Sum(Some(NumericValue::Decimal(
                    "123456789.1234567890123456789".parse().expect("decimal"),
                ))),
                SqliteValue::Text("123456789.1234567890123456789".to_owned()),
            ),
            (
                AggValue::Sum(Some(NumericValue::Double(10.0))),
                SqliteValue::Real(10.0),
            ),
            (
                AggValue::Sum(Some(NumericValue::Double(f64::INFINITY))),
                SqliteValue::Real(f64::INFINITY),
            ),
            (AggValue::Avg(None), SqliteValue::Null),
            (
                AggValue::Avg(Some(NumericValue::Decimal(
                    "15.0000000000000000".parse().expect("decimal"),
                ))),
                SqliteValue::Text("15.0000000000000000".to_owned()),
            ),
            (
                AggValue::Avg(Some(NumericValue::Double(15.0))),
                SqliteValue::Real(15.0),
            ),
            (
                AggValue::Sum(Some(NumericValue::Interval(interval()))),
                SqliteValue::Text("1 day 02:03:04.5".to_owned()),
            ),
            (
                AggValue::Avg(Some(NumericValue::Interval(interval()))),
                SqliteValue::Text("1 day 02:03:04.5".to_owned()),
            ),
            (AggValue::VarPop(Some(1.0)), SqliteValue::Real(1.0)),
            (AggValue::VarPop(None), SqliteValue::Null),
            (
                AggValue::VarPop(Some(f64::NEG_INFINITY)),
                SqliteValue::Real(f64::NEG_INFINITY),
            ),
            (AggValue::VarSamp(Some(2.0)), SqliteValue::Real(2.0)),
            (AggValue::VarSamp(None), SqliteValue::Null),
            (
                AggValue::VarSamp(Some(f64::INFINITY)),
                SqliteValue::Real(f64::INFINITY),
            ),
            (AggValue::StddevPop(Some(1.0)), SqliteValue::Real(1.0)),
            (AggValue::StddevPop(None), SqliteValue::Null),
            (AggValue::StddevSamp(Some(3.5)), SqliteValue::Real(3.5)),
            (AggValue::StddevSamp(None), SqliteValue::Null),
        ] {
            assert_eq!(
                sqlite_value(encoder.aggregate(&value, None).expect("storage cell")),
                expected
            );
        }
    }

    #[test]
    fn fold_layout_places_groups_in_select_order_and_unregister_drops_it() {
        let mut materializer = super::Materializer::builder(connetto_test_harness::catalog(
            "CREATE TABLE items (id BIGINT PRIMARY KEY, category UUID NOT NULL)",
        ))
        .build()
        .expect("catalog");
        let super::Registration::Computed(capture) = materializer
            .register(1, "SELECT COUNT(*), category FROM items GROUP BY category")
            .expect("computed registration")
        else {
            panic!("computed registration")
        };
        assert_eq!(
            materializer.computed_columns(capture.subscription_id),
            Some(vec![super::ColumnType::Integer, super::ColumnType::Blob])
        );
        let uuid = sql_values::postgres::PgUuid::parse("550e8400-e29b-41d4-a716-446655440000")
            .expect("uuid");
        let seeded = materializer
            .install_fold_seed(
                capture.subscription_id,
                vec![vec![PgValue::Uuid(uuid), PgValue::Int(4), PgValue::Int(4)]],
                None,
            )
            .expect("seed");
        let super::AggregateChange::Upsert { row, .. } = &seeded.changes[0].change else {
            panic!("group upsert")
        };
        assert_eq!(
            row,
            &[
                SqliteValue::Integer(4),
                SqliteValue::Blob(uuid.as_bytes().to_vec())
            ]
        );
        assert!(materializer.unregister(capture.subscription_id));
        assert!(
            materializer
                .computed_columns(capture.subscription_id)
                .is_none()
        );
        assert!(
            !materializer
                .storage_layouts
                .contains_key(&capture.subscription_id)
        );
    }

    #[test]
    fn an_uncovered_fold_projection_is_refused() {
        let mut materializer = super::Materializer::builder(connetto_test_harness::catalog(
            "CREATE TABLE items (id BIGINT PRIMARY KEY, category TEXT NOT NULL)",
        ))
        .build()
        .expect("catalog");
        assert!(
            materializer
                .register(
                    1,
                    "SELECT category, category, COUNT(*) FROM items GROUP BY category"
                )
                .is_err()
        );
    }

    fn interval() -> subql::backend::Interval {
        subql::backend::Interval::parse("1 day 02:03:04.5").expect("PostgreSQL interval input")
    }

    /// An interval term key narrows as the quoted text PostgreSQL casts to the column.
    #[test]
    fn an_interval_term_key_narrows_as_its_postgres_text() {
        assert_eq!(
            super::narrowed_sql(
                "SELECT * FROM shifts",
                &[("span".to_owned(), PgValue::<Postgres>::Interval(interval()))],
            )
            .as_deref(),
            Some("SELECT * FROM shifts WHERE \"span\" = '1 day 02:03:04.5'"),
        );
    }
}

#[cfg(test)]
fn deployment() -> Deployment {
    connetto_translate::deployment(
        connetto_test_harness::FIXTURE_READER,
        KindRoles::defaults(),
        connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
    )
    .expect("the deployment is valid")
}

#[cfg(test)]
fn test_request(identity: &str, bot_list: &str) -> Request {
    use crate::capability::{BindingSettings, CallerBinding};
    use connetto_core::auth::{AuthContext, Principal, Subject, VerifiedSession};

    let session = connetto_core::SessionId::from_uuid(uuid::Uuid::from_bytes([1; 16]));
    let mut principal: Principal = Principal::unidentified(session);
    principal
        .accept(Subject::Identity(VerifiedSession {
            context: AuthContext::new(connetto_test_harness::ids::user(identity)),
            session_id: session,
            bot_list: None,
        }))
        .expect("the identity is accepted");
    let mut request = CallerBinding::of(
        &principal,
        &BindingSettings::default().with_kind_roles(KindRoles::defaults().clone()),
    )
    .request();
    request
        .settings
        .insert(connetto_core::BOT_LIST_SETTING.into(), bot_list.into());
    request
}

#[cfg(test)]
fn person() -> RequestCaller<'static> {
    static REQUEST: std::sync::LazyLock<Request> =
        std::sync::LazyLock::new(|| test_request("alice", connetto_core::BOT_LIST_WILDCARD));
    RequestCaller {
        kind: CallerKind::Authenticated,
        request: &REQUEST,
    }
}

#[cfg(test)]
mod membership_term_tests {
    //! The term path at the materializer seam. subql owns classification, so
    //! what these pin is connetto's own share: the caller mapping reaches the
    //! reverse translation, the canonical shape extracts against the catalog,
    //! the subscriber is typed at the catalog's kind, and a term the seed
    //! cannot serve is refused rather than served half-way.

    use super::*;
    use std::sync::Arc;
    use subql::term::TermDescription;

    use subql::{ChangeEvent, PgCommitPosition, PgLsn, PgXid};

    #[test]
    fn a_follow_identifies_snapshots_registered_under_older_rules() {
        let mut materializer = Materializer::builder(connetto_test_harness::catalog(SCHEMA))
            .build()
            .expect("catalog");
        let subscription = materializer
            .register(1, "SELECT * FROM docs")
            .expect("registration")
            .subscription_id();
        let rules = connetto_test_harness::catalog(SCHEMA);
        materializer.follow_access_rules(rules);
        materializer.begin_rules_snapshot(subscription);
        assert_eq!(materializer.older_rules_snapshots(), vec![subscription]);
        assert!(materializer.finish_rules_snapshot(subscription));
        assert_eq!(
            materializer.older_rules_snapshots(),
            Vec::<SubscriptionId>::new()
        );
    }

    #[test]
    fn a_completed_snapshot_is_not_an_inflight_rules_race() {
        let mut materializer = Materializer::builder(connetto_test_harness::catalog(SCHEMA))
            .build()
            .expect("catalog");
        let subscription = materializer
            .register(1, "SELECT * FROM docs")
            .expect("registration")
            .subscription_id();
        assert!(!materializer.finish_rules_snapshot(subscription));
        let rules = connetto_test_harness::catalog(SCHEMA);
        materializer.follow_access_rules(rules);
        assert_eq!(
            materializer.older_rules_snapshots(),
            Vec::<SubscriptionId>::new()
        );
        materializer.begin_rules_snapshot(subscription);
        assert_eq!(
            materializer.older_rules_snapshots(),
            Vec::<SubscriptionId>::new()
        );
        let rules = connetto_test_harness::catalog(SCHEMA);
        materializer.follow_access_rules(rules);
        assert_eq!(materializer.older_rules_snapshots(), vec![subscription]);
        assert!(materializer.finish_rules_snapshot(subscription));
    }

    /// The motivating pair: a guarded table filtered through a membership.
    const SCHEMA: &str = "CREATE TABLE docs (id BIGINT PRIMARY KEY, project_id BIGINT NOT NULL);\nCREATE TABLE project_members (project_id BIGINT NOT NULL, user_id UUID NOT NULL, PRIMARY KEY (project_id, user_id));";

    /// The membership-shaped policy the deployment would carry on `docs`.
    const POLICIES: &str = "ALTER TABLE docs ENABLE ROW LEVEL SECURITY;\nCREATE POLICY docs_members ON docs FOR ALL USING (project_id IN (SELECT project_id FROM project_members WHERE user_id = current_setting('app.user_id', true)::uuid));";

    /// The client's own SQLite spelling of the motivating filter.
    const CLIENT_SQL: &str = "SELECT * FROM docs WHERE project_id IN (SELECT project_id FROM project_members WHERE user_id = current_app_user())";

    /// The reader role the test deployments create, and their roles document.
    const READER: &str = connetto_test_harness::FIXTURE_READER;
    const ROLES: &str = connetto_test_harness::FIXTURE_ROLES;

    fn materializer(caller: Option<CallerMappings>) -> Materializer {
        let builder = Materializer::builder(connetto_test_harness::catalog(&format!(
            "{SCHEMA}\n{ROLES}"
        )))
        .with_deployment(deployment());
        match caller {
            Some(caller) => builder.with_caller(caller),
            None => builder,
        }
        .build()
        .expect("the schema parses")
    }

    /// A materializer whose engine reads `policies` and the roles document
    /// beside the schema, as the server's own catalog does.
    fn materializer_over(policies: &str) -> Materializer {
        let deployment = deployment();
        Materializer::builder(connetto_test_harness::catalog(&format!(
            "{SCHEMA}\n{policies}\n{ROLES}"
        )))
        .with_deployment(deployment)
        .with_caller(mapping())
        .build()
        .expect("the catalog parses")
    }

    fn mapping() -> CallerMappings {
        CallerMappings::of(
            READER,
            KindRoles::defaults(),
            connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
        )
        .expect("the test deployment's description holds")
    }

    // The whole happy path at this seam: the caller rewrites, the canonical
    // shape extracts with the catalog's own kinds, and the seeded request
    // registers as a row subscription.
    #[test]
    fn a_seeded_membership_term_registers() {
        let mut mat = materializer(Some(mapping()));
        let pg_sql = mat
            .translate_subscription(CLIENT_SQL, None)
            .expect("the caller function reverse translates")
            .sql;
        assert!(
            pg_sql.contains("current_setting"),
            "the mapping must rewrite the caller, got {pg_sql}"
        );
        let terms = mat
            .describe_terms(1, person(), &pg_sql, &[], None, Vec::new())
            .expect("the canonical shape describes");
        let [term] = terms.as_slice() else {
            panic!("one canonical term describes, got {terms:?}");
        };
        let TermDescription::Membership(membership) = term else {
            panic!("expected a membership term");
        };
        assert_eq!(membership.pairs[0].column, "project_id");
        assert_eq!(
            membership.member_table,
            subql::catalog_helpers::StoredTableName {
                schema: Some("public".into()),
                name: "project_members".into(),
            }
        );
        assert_eq!(membership.pairs[0].member_key, "project_id");
        assert_eq!(membership.member_subjects.len(), 1);
        let subject_column = &membership.member_subjects[0];
        assert_eq!(subject_column.kind, ScalarFamily::Uuid);
        assert_eq!(subject_column.column, "user_id");
        assert!(
            membership.seed_sql.contains("project_members"),
            "the seed reads the membership table, got {}",
            membership.seed_sql
        );
        assert_eq!(
            membership.caller,
            subql::term::TermCaller::Identity,
            "this filter's subquery reads one session value"
        );
        let subject = typed_subscriber(&alice(), subject_column.kind)
            .expect("a uuid subject takes the fixture's identity");
        // Seeded from the subscriber, because the term says that is what its
        // own SQL reads. Handing it the subject set instead would admit rows
        // a key grants that this query never returns.
        let seed = TermSeed {
            subscriber: Some(subject.clone()),
            subject_rows: Vec::new(),
            term_values: vec![(
                vec![membership.pairs[0].column.clone()],
                vec![(vec![subject], vec![PgValue::Int(7)])],
            )],
        };
        let registration = match mat.register_translated(
            1,
            Some(person()),
            &pg_sql,
            &[],
            Some(seed),
            ReadBudget::new(core::time::Duration::from_secs(5)),
            None,
        ) {
            Ok(registration) => registration,
            Err(err) => panic!("the seeded term must register, got {err}"),
        };
        assert!(matches!(registration, Registration::Row(_)));
    }

    /// The motivating policies with the membership table under row-level
    /// security whose rules leave every role every row.
    fn open_members() -> String {
        format!(
            "{POLICIES}\nALTER TABLE project_members ENABLE ROW LEVEL SECURITY;\nCREATE POLICY project_members_open ON project_members FOR ALL USING (true) WITH CHECK (true);"
        )
    }

    /// The identity the term tests subscribe as.
    fn alice() -> String {
        connetto_test_harness::ids::user("alice").to_string()
    }

    /// The seed of subscriber [`alice`], a member of project 7.
    fn alice_seed() -> TermSeed {
        let subject =
            typed_subscriber(&alice(), ScalarFamily::Uuid).expect("the identity is a uuid");
        TermSeed {
            subscriber: Some(subject.clone()),
            subject_rows: Vec::new(),
            term_values: vec![(
                vec!["project_id".to_owned()],
                vec![(vec![subject], vec![PgValue::Int(7)])],
            )],
        }
    }

    // The term is planned for the role the caller's kind acts as, so a
    // membership table whose read rules leave that role every row serves the
    // term as a table without row-level security does.
    #[test]
    fn a_membership_table_open_to_the_reader_serves_the_term() {
        let unguarded = materializer_over(POLICIES);
        let mut guarded = materializer_over(&open_members());
        let pg_sql = guarded
            .translate_subscription(CLIENT_SQL, None)
            .expect("the caller function reverse translates")
            .sql;
        let expected = unguarded
            .describe_terms(1, person(), &pg_sql, &[], None, Vec::new())
            .expect("the term describes without row-level security");
        let described = guarded
            .describe_terms(1, person(), &pg_sql, &[], None, Vec::new())
            .unwrap_or_else(|err| panic!("an open membership table must serve, got {err}"));
        assert_eq!(described, expected);
        let registration = guarded
            .register_translated(
                1,
                Some(person()),
                &pg_sql,
                &[],
                Some(alice_seed()),
                ReadBudget::new(core::time::Duration::from_secs(5)),
                None,
            )
            .unwrap_or_else(|err| panic!("an open membership table must register, got {err}"));
        assert!(matches!(registration, Registration::Row(_)));
    }

    // A registration without a caller, one of connetto's own filters, states
    // no role, so subql refuses a term reading through row-level security even
    // where the rules leave every role every row.
    #[test]
    fn a_registration_without_a_caller_states_no_role() {
        let mut guarded = materializer_over(&open_members());
        let pg_sql = guarded
            .translate_subscription(CLIENT_SQL, None)
            .expect("the caller function reverse translates")
            .sql;
        match guarded.register_translated(
            1,
            None,
            &pg_sql,
            &[],
            Some(alice_seed()),
            ReadBudget::new(core::time::Duration::from_secs(5)),
            None,
        ) {
            Err(MaterializerError::Register(subql::RegisterError::MembershipTermRefused(_))) => {}
            Err(err) => panic!("the term must be refused for want of a role, got {err}"),
            Ok(_) => panic!("a term planned for no role registered through row-level security"),
        }
    }

    // subql requires the subscriber for any filter naming a term, which is
    // what makes an unrecognised shape safe: it registers unseeded and is
    // refused rather than served by one executor only.
    #[test]
    fn an_unseeded_term_is_refused_at_registration() {
        let mut mat = materializer(Some(mapping()));
        let pg_sql = mat
            .translate_subscription(CLIENT_SQL, None)
            .expect("translates")
            .sql;
        let refused = mat.register_translated(
            1,
            Some(person()),
            &pg_sql,
            &[],
            None,
            ReadBudget::new(core::time::Duration::from_secs(5)),
            None,
        );
        assert!(
            matches!(refused, Err(MaterializerError::Register(_))),
            "a term without a subscriber must be refused"
        );
    }

    // Hazard 1: the subscriber is built at the column's kind or not at all.
    #[test]
    fn the_subscriber_is_typed_at_the_columns_kind() {
        assert_eq!(
            typed_subscriber("alice", ScalarFamily::String),
            Some(PgValue::String("alice".to_owned()))
        );
        assert!(typed_subscriber("alice", ScalarFamily::Uuid).is_none());
        assert!(typed_subscriber("alice", ScalarFamily::Int).is_none());
        assert_eq!(
            typed_subscriber("42", ScalarFamily::Int),
            Some(PgValue::Int(42))
        );
        assert!(matches!(
            typed_subscriber("0193c8e5-1111-7abc-8def-000000000000", ScalarFamily::Uuid),
            Some(PgValue::Uuid(_))
        ));
        assert!(typed_subscriber("alice", ScalarFamily::Bytes).is_none());
    }

    // Without the deployment's mapping the client's caller function cannot
    // reach Postgres as anything it answers, so registration refuses loudly
    // instead of serving a filter one executor cannot run.
    #[test]
    fn without_the_mapping_the_caller_query_is_refused() {
        let mut mat = materializer(None);
        assert!(
            mat.register_sqlite(
                1,
                person(),
                CLIENT_SQL,
                &[],
                ReadBudget::new(core::time::Duration::from_secs(5))
            )
            .is_err(),
            "an unmapped caller function must refuse loudly"
        );
    }

    // Shapes outside the single-link form seed nothing. subql answers them
    // itself now, so this pins what it answers rather than what connetto's
    // own walk used to recognise (R63).
    #[test]
    fn a_non_canonical_shape_describes_no_term() {
        let mat = materializer(Some(mapping()));
        assert!(
            mat.describe_terms(
                1,
                person(),
                "SELECT * FROM docs WHERE project_id > 5",
                &[],
                None,
                Vec::new()
            )
            .expect("a literal comparison is an ordinary predicate")
            .is_empty(),
            "a comparison against a literal is not a membership subquery"
        );
        let joined = "SELECT * FROM docs WHERE project_id IN (SELECT pm.project_id FROM project_members pm JOIN docs d ON d.project_id = pm.project_id WHERE pm.user_id = current_setting('app.user_id', true)::uuid)";
        let described = mat.describe_terms(1, person(), joined, &[], None, Vec::new());
        assert!(
            matches!(described, Err(MaterializerError::Register(_))),
            "a subquery joining a second table is outside the shape subql compiles, \
             so it is refused rather than described, got {described:?}"
        );
    }
    const OWN_DDL: &str =
        "CREATE TABLE items (id BIGINT PRIMARY KEY, owner TEXT NOT NULL, label TEXT NOT NULL);";
    const OWN_POLICIES: &str = "ALTER TABLE items ENABLE ROW LEVEL SECURITY;\n\
         CREATE POLICY items_p ON items FOR ALL USING (\n\
         owner = current_setting('app.user_id', true)\n\
         );";
    const OWN_QUERY: &str = "SELECT * FROM items";

    /// A materializer over the catalog the server classifies, cap included.
    fn own_materializer() -> Materializer {
        let documents = connetto_translate::Documents::new(OWN_DDL, OWN_POLICIES, ROLES, READER);
        let deployment = deployment();
        let catalog = crate::schema::catalog::<crate::defaults::ConnettoDefaults>(documents)
            .expect("the cap generates");
        Materializer::builder(connetto_test_harness::catalog(&catalog))
            .with_deployment(deployment)
            .with_caller(mapping())
            .build()
            .expect("the catalog parses")
    }

    /// Register [`OWN_QUERY`] the way `register_subscription` does, seeding
    /// the caller once the rule's term describes.
    fn own_registration(
        mat: &mut Materializer,
        consumer_id: u64,
        identity: &str,
        bot_list: &str,
    ) -> Registration {
        let request = test_request(identity, bot_list);
        let caller = RequestCaller {
            kind: CallerKind::Authenticated,
            request: &request,
        };
        let subscriber = PgValue::String(connetto_test_harness::ids::user(identity).to_string());
        mat.describe_terms(
            consumer_id,
            caller,
            OWN_QUERY,
            &[],
            Some(subscriber.clone()),
            Vec::new(),
        )
        .expect("the query describes");
        let seed = Some(TermSeed {
            subscriber: Some(subscriber),
            subject_rows: Vec::new(),
            term_values: Vec::new(),
        });
        mat.register_translated(
            consumer_id,
            Some(caller),
            OWN_QUERY,
            &[],
            seed,
            ReadBudget::new(core::time::Duration::from_secs(5)),
            None,
        )
        .expect("the query registers")
    }

    /// The consumers one dispatched `items` insert by `owner` reaches, in order.
    async fn own_reached(mat: &mut Materializer, owner: &str) -> Vec<u64> {
        let dispatched = mat
            .dispatch(&own_event(owner))
            .await
            .expect("the dispatch runs");
        let mut consumers: Vec<u64> = dispatched
            .patches
            .iter()
            .map(|patch| patch.consumer_id)
            .collect();
        consumers.sort_unstable();
        consumers
    }

    fn own_event(owner: &str) -> PgChangeEvent {
        let mut data = pg_walstream::RowData::with_capacity(3);
        data.push(Arc::from("id"), pg_walstream::ColumnValue::text("1"));
        data.push(
            Arc::from("owner"),
            pg_walstream::ColumnValue::text(&connetto_test_harness::ids::user(owner).to_string()),
        );
        data.push(Arc::from("label"), pg_walstream::ColumnValue::text("x"));
        let change = ChangeEvent::insert("public", "items", 0, data, pg_walstream::Lsn::new(1));
        PgChangeEvent::new(change, PgCommitPosition::new(PgLsn(1), PgXid(1), 1))
    }

    /// A query naming no caller term folds the table's rule, the cap settled
    /// by each caller's bot list, and the dispatch then reaches only the
    /// callers the row admits. Without the fold the same registration is one
    /// shared predicate every insert matches, so every consumer below receives.
    #[tokio::test]
    async fn a_read_rule_folds_into_a_plain_query() {
        let mut mat = own_materializer();
        for (consumer_id, identity, bot_list) in [
            (1, "alice", "*"),
            (2, "bob", "*"),
            (3, "alice", "items:insert"),
            (4, "alice", "items:insert,items:read"),
        ] {
            let registration = own_registration(&mut mat, consumer_id, identity, bot_list);
            assert!(matches!(registration, Registration::Row(_)));
        }
        assert_eq!(
            own_reached(&mut mat, "alice").await,
            [1, 4],
            "the row admits alice and the bot of hers that lists the read"
        );
        assert_eq!(
            own_reached(&mut mat, "bob").await,
            [2],
            "the row names bob's identity"
        );
        assert!(
            own_reached(&mut mat, "carol").await.is_empty(),
            "the row admits no registered caller"
        );
    }

    /// The storm cell's exact subscription, a plain filter that names no caller
    /// term, registered the way `register_subscription` seeds a caller-identity
    /// term. The folded rule must still reach only the caller the row admits,
    /// which is what narrows the catch-up walk the storm is built of.
    #[tokio::test]
    async fn a_plain_filtered_query_folds_the_read_rule() {
        const QUERY: &str = "SELECT * FROM items WHERE id > 0";
        let mut mat = own_materializer();
        for (consumer_id, identity) in [(1, "user-0"), (2, "user-1")] {
            let request = test_request(identity, connetto_core::BOT_LIST_WILDCARD);
            let caller = RequestCaller {
                kind: CallerKind::Authenticated,
                request: &request,
            };
            let subscriber =
                PgValue::String(connetto_test_harness::ids::user(identity).to_string());
            let terms = mat
                .describe_terms(
                    consumer_id,
                    caller,
                    QUERY,
                    &[],
                    Some(subscriber.clone()),
                    Vec::new(),
                )
                .expect("the rule's term describes");
            assert!(
                !terms.is_empty(),
                "the rule describes its caller-reading term"
            );
            let seed = TermSeed {
                subscriber: Some(subscriber),
                subject_rows: Vec::new(),
                term_values: Vec::new(),
            };
            let registration = mat
                .register_translated(
                    consumer_id,
                    Some(caller),
                    QUERY,
                    &[],
                    Some(seed),
                    ReadBudget::new(core::time::Duration::from_secs(5)),
                    None,
                )
                .expect("the registration folds the rule");
            assert!(matches!(registration, Registration::Row(_)));
        }

        let dispatched = mat
            .dispatch(&own_event("user-0"))
            .await
            .expect("the dispatch runs");
        let consumers: Vec<u64> = dispatched
            .patches
            .iter()
            .map(|patch| patch.consumer_id)
            .collect();
        assert_eq!(consumers, [1], "the row admits user-0 alone");

        let dispatched = mat
            .dispatch(&own_event("user-1"))
            .await
            .expect("the dispatch runs");
        let consumers: Vec<u64> = dispatched
            .patches
            .iter()
            .map(|patch| patch.consumer_id)
            .collect();
        assert_eq!(consumers, [2], "the row admits user-1 alone");
    }
}

#[cfg(test)]
mod rows_update_merge_tests {
    //! How a re-read's pages merge into one full answer, and what a higher
    //! generation does to a lower one still pending.

    use super::{
        AggregateChange, Materializer, PgValue, Postgres, RowsUpd, SqliteValue, SubscriptionId,
    };

    /// One page of one subscription's re-read.
    fn page(
        subscription: SubscriptionId,
        generation: u64,
        column: &str,
        rows: Vec<PgValue<Postgres>>,
        more: bool,
    ) -> RowsUpd {
        RowsUpd {
            subscription_id: subscription,
            consumer_id: 1,
            generation,
            columns: vec![column.to_owned()],
            rows: rows.into_iter().map(|value| vec![value]).collect(),
            more,
            checkpoint: None,
        }
    }

    /// A higher generation starts a new answer, so the lower generation's
    /// pages never mix into the frame that goes out.
    #[test]
    fn a_newer_generation_replaces_the_pending_older_one() {
        let older = page(7, 5, "old", vec![PgValue::Int(1)], true);
        let newer = page(7, 9, "new", vec![PgValue::Int(2), PgValue::Int(3)], false);
        let materializer = Materializer::builder(connetto_test_harness::catalog(
            "CREATE TABLE items (id BIGINT PRIMARY KEY)",
        ))
        .build()
        .expect("catalog");
        let changes = materializer.rows_changes(vec![older, newer]);
        assert_eq!(
            changes.len(),
            1,
            "one full answer per subscription, the newest generation's"
        );
        assert_eq!(
            changes[0].1.as_ref().expect("encoded rows").change,
            AggregateChange::Replace {
                rows: vec![vec![SqliteValue::Integer(2)], vec![SqliteValue::Integer(3)]]
            },
        );
    }

    /// A generation that ends without its final page is dropped whole, even
    /// though the generation below it finished.
    #[test]
    fn a_newer_generation_with_no_final_page_delivers_nothing() {
        let older = page(7, 5, "old", vec![PgValue::Int(1)], false);
        let newer = page(7, 9, "new", vec![PgValue::Int(2)], true);
        let materializer = Materializer::builder(connetto_test_harness::catalog(
            "CREATE TABLE items (id BIGINT PRIMARY KEY)",
        ))
        .build()
        .expect("catalog");
        let changes = materializer.rows_changes(vec![older, newer]);
        assert!(
            changes.is_empty(),
            "the retry delivers the higher generation that supersedes it"
        );
    }

    #[test]
    fn a_storage_failure_refuses_only_its_subscription() {
        let materializer = Materializer::builder(connetto_test_harness::catalog(
            "CREATE TABLE items (id BIGINT PRIMARY KEY)",
        ))
        .build()
        .expect("catalog");
        let (changes, refused) = materializer.computed_changes(
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
            vec![
                page(7, 1, "value", vec![PgValue::Missing], false),
                page(8, 1, "value", vec![PgValue::Int(3)], false),
            ],
            Vec::new(),
        );
        assert_eq!(refused, [7]);
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].subscription_id, 8);
        assert_eq!(
            changes[0].change,
            AggregateChange::Replace {
                rows: vec![vec![SqliteValue::Integer(3)]]
            }
        );
    }
}

#[cfg(test)]
mod audit_privacy_tests {
    use super::*;
    use crate::audit::ConnettoAuditSchema;
    use crate::defaults::ConnettoAudit;

    const PRIVATE_DDL: &str = concat!(
        crate::connetto_audit_ddl!("UUID"),
        "CREATE TABLE private_receipts (id BIGINT PRIMARY KEY); \
         CREATE SCHEMA \"Audit.Space\"; \
         CREATE TABLE \"Audit.Space\".\"Receipt.Log\" (id BIGINT PRIMARY KEY);"
    );

    fn private_catalog(ddl: &str) -> MaterializerBuilder {
        MaterializerBuilder {
            audit_tables: &[
                "auth_events",
                "private_receipts",
                "\"Audit.Space\".\"Receipt.Log\"",
            ],
            ..Materializer::builder(connetto_test_harness::catalog(ddl))
        }
    }

    #[test]
    fn a_missing_audit_declaration_refuses_catalog_construction() {
        let result = private_catalog(ConnettoAudit::CATALOG_DDL).build();
        assert!(matches!(result, Err(MaterializerError::Catalog(_))));
    }

    #[test]
    fn policy_marker_subscriptions_are_private() {
        let materializer = Materializer::builder(connetto_test_harness::catalog(
            crate::schema::standard_schema(),
        ))
        .with_write_catalog(
            RuntimeWritableCatalog::builder()
                .writable(crate::epoch::POLICY_CHANGES_TABLE)
                .build(),
        )
        .build()
        .expect("marker catalog");
        assert!(matches!(
            materializer.translate_subscription("SELECT * FROM connetto_policy_changes", None),
            Err(MaterializerError::AuditRead(table))
                if table == crate::epoch::POLICY_CHANGES_TABLE
        ));
        assert!(matches!(
            materializer.write_target(crate::epoch::POLICY_CHANGES_TABLE),
            Err(MaterializerError::NotWritable(_))
        ));
    }

    #[test]
    fn audit_names_are_private_in_direct_and_nested_client_queries() {
        let mut materializer = private_catalog(&format!(
            "CREATE TABLE docs (id BIGINT PRIMARY KEY); \
             CREATE TABLE \"Receipt.Log\" (id BIGINT PRIMARY KEY); {PRIVATE_DDL}"
        ))
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(crate::reexec::NoConnector)
        .build()
        .expect("the catalog builds");
        for sql in [
            "SELECT * FROM private_receipts",
            "SELECT * FROM public.PRIVATE_RECEIPTS",
            "SELECT * FROM docs WHERE id IN (SELECT id FROM private_receipts)",
            "WITH receipts AS (SELECT * FROM private_receipts) SELECT * FROM receipts",
        ] {
            assert!(matches!(
                materializer.translate_subscription(sql, None),
                Err(MaterializerError::AuditRead(table)) if table == "private_receipts"
            ));
        }
        materializer
            .translate_subscription("SELECT * FROM docs", None)
            .expect("application tables remain readable");
        materializer
            .register_translated(
                1,
                None,
                "SELECT * FROM private_receipts",
                &[],
                None,
                ReadBudget::new(core::time::Duration::from_secs(5)),
                None,
            )
            .expect("internal registrations may read audit tables");
        for sql in [
            "SELECT * FROM \"Audit.Space\".\"Receipt.Log\"",
            "SELECT * FROM docs WHERE id IN (SELECT id FROM \"Audit.Space\".\"Receipt.Log\")",
        ] {
            assert!(matches!(
                materializer.translate_subscription(sql, None),
                Err(MaterializerError::AuditRead(table))
                    if table == "\"Audit.Space\".\"Receipt.Log\""
            ));
        }
        materializer
            .translate_subscription("SELECT * FROM \"Receipt.Log\"", None)
            .expect("the same leaf in the application schema is public");
        assert!(
            materializer
                .register_sqlite(
                    2,
                    person(),
                    "SELECT * FROM catalog.\"Audit.Space\".\"Receipt.Log\"",
                    &[],
                    ReadBudget::new(core::time::Duration::from_secs(5)),
                )
                .is_err(),
            "a catalog qualifier cannot expose private audit rows"
        );
    }

    #[test]
    fn default_audit_observations_are_internal_only() {
        let ddl = crate::schema::engine_ddl::<crate::defaults::ConnettoDefaults>(
            "CREATE TABLE docs (id BIGINT PRIMARY KEY);",
        );
        let mut materializer = Materializer::builder(connetto_test_harness::catalog(&ddl))
            .with_audit_schema::<ConnettoAudit>()
            .build()
            .expect("the catalog builds");
        let sql = "SELECT writer_id, seq FROM connetto_sync_event_writes \
                   WHERE operation = 'write_couriered' AND writer_id = 7 AND seq = 8";
        assert!(matches!(
            materializer.register_sqlite(
                1,
                person(),
                sql,
                &[],
                ReadBudget::new(core::time::Duration::from_secs(5)),
            ),
            Err(MaterializerError::AuditRead(table)) if table == "connetto_sync_event_writes"
        ));
        materializer
            .register_courier_receipt(2, 7, 8, ReadBudget::new(core::time::Duration::from_secs(5)))
            .expect("internal observation registers");
    }

    #[test]
    fn sync_events_stay_unwritable_when_the_write_catalog_lists_them() {
        let ddl = crate::schema::engine_ddl::<crate::defaults::ConnettoDefaults>(
            "CREATE TABLE docs (id BIGINT PRIMARY KEY);",
        );
        let materializer = Materializer::builder(connetto_test_harness::catalog(&ddl))
            .with_audit_schema::<ConnettoAudit>()
            .with_write_catalog(
                RuntimeWritableCatalog::builder()
                    .writable("connetto_sync_events")
                    .build(),
            )
            .build()
            .expect("the catalog builds");
        assert!(matches!(
            materializer.write_target("connetto_sync_events"),
            Err(MaterializerError::NotWritable(table)) if table == "connetto_sync_events"
        ));
    }
}

#[cfg(test)]
mod write_column_tests {
    use sqlite_diff_rs::{ChangeDelete, ChangeSet, ChangesetFormat, SimpleTable, Update};

    use super::*;

    const DDL: &str = "CREATE TABLE notes (id BIGINT PRIMARY KEY, body TEXT, edited_at TEXT);\n\
         CREATE TABLE tags (id BIGINT PRIMARY KEY, label TEXT);";

    fn materializer() -> Materializer {
        Materializer::builder(connetto_test_harness::catalog(DDL))
            .with_write_catalog(
                RuntimeWritableCatalog::builder()
                    .versioned("notes", "edited_at")
                    .writable("tags")
                    .build(),
            )
            .build()
            .expect("the catalog parses")
    }

    fn table(name: &str, columns: &[(&str, &str)]) -> SimpleTable {
        SimpleTable::new(name, columns, &[0])
    }

    fn text(value: &str) -> WireValue {
        Value::Text(value.to_owned())
    }

    fn plan(bytes: &[u8]) -> PlannedWrite {
        let payload = compress(bytes).expect("compress");
        let mut plan = materializer()
            .plan_write(&payload, connetto_core::CallerKind::Authenticated)
            .expect("the upload plans");
        assert_eq!(plan.ops.len(), 1);
        plan.ops.remove(0).write
    }

    fn notes() -> SimpleTable {
        table("notes", &[("id", ""), ("body", ""), ("edited_at", "")])
    }

    #[test]
    fn an_update_assigns_what_changes_and_reads_the_key_and_the_version() {
        let update = Update::<_, ChangesetFormat, String, Vec<u8>>::from(notes())
            .set(0, Value::Integer(1), Value::Integer(1))
            .expect("id")
            .set(1, text("old"), text("new"))
            .expect("body")
            .set(2, text("t0"), text("t1"))
            .expect("edited_at");
        let bytes = ChangeSet::<SimpleTable, String, Vec<u8>>::new()
            .update(update)
            .build();
        let PlannedWrite::Update { assigned, read, .. } = plan(&bytes) else {
            panic!("an update plans as an update");
        };
        assert_eq!(
            assigned,
            [1, 2],
            "the key did not move, so the SET leaves it out"
        );
        assert_eq!(
            read,
            [0, 2],
            "the WHERE reads the key and the probe the version"
        );
    }

    #[test]
    fn a_delete_reads_the_key_and_the_version() {
        let delete = ChangeDelete::from(notes())
            .set(0, Value::Integer(1))
            .expect("id")
            .set(1, text("body"))
            .expect("body")
            .set(2, text("t0"))
            .expect("edited_at");
        let bytes = ChangeSet::<SimpleTable, String, Vec<u8>>::new()
            .delete(delete)
            .build();
        let PlannedWrite::Delete { read, .. } = plan(&bytes) else {
            panic!("a delete plans as a delete");
        };
        assert_eq!(read, [0, 2]);
    }

    #[test]
    fn an_unversioned_update_reads_only_the_key() {
        let update = Update::<_, ChangesetFormat, String, Vec<u8>>::from(table(
            "tags",
            &[("id", ""), ("label", "")],
        ))
        .set(0, Value::Integer(1), Value::Integer(1))
        .expect("id")
        .set(1, text("a"), text("b"))
        .expect("label");
        let bytes = ChangeSet::<SimpleTable, String, Vec<u8>>::new()
            .update(update)
            .build();
        let PlannedWrite::Update { assigned, read, .. } = plan(&bytes) else {
            panic!("an update plans as an update");
        };
        assert_eq!(assigned, [1]);
        assert_eq!(read, [0], "no conflict probe runs without a version column");
    }
}

#[cfg(test)]
mod drift_refusal_tests {
    //! What a drift refusal does to the materializer: which tables it refuses,
    //! which registrations it reaches, and what a later registration meets.

    use super::*;

    const DDL: &str = "CREATE TABLE memberships (id BIGINT PRIMARY KEY, user_id TEXT);\n\
         CREATE TABLE docs (id BIGINT PRIMARY KEY, team BIGINT);\n\
         CREATE TABLE notes (id BIGINT PRIMARY KEY, body TEXT);";

    fn policy(extra: &str) -> Arc<subql::visibility::LocalPolicy<Request>> {
        let catalog = format!(
            "{DDL}\n{}\n\
             GRANT SELECT ON memberships, docs, notes TO authenticated;\n\
             ALTER TABLE docs ENABLE ROW LEVEL SECURITY;\n\
             CREATE POLICY docs_read ON docs USING (team IN (SELECT id FROM memberships));\n\
             {extra}",
            connetto_test_harness::FIXTURE_ROLES,
        );
        let database = connetto_test_harness::catalog(&catalog);
        Arc::new(subql::visibility::LocalPolicy::new(database, deployment()).expect("policies"))
    }

    /// The `docs` policy reads `memberships`.
    fn materializer() -> Materializer {
        Materializer::builder(connetto_test_harness::catalog(DDL))
            .with_policy_reach(policy(""))
            .build()
            .expect("the catalog parses")
    }

    fn id(materializer: &Materializer, name: &str) -> TableId {
        catalog_helpers::table_id::<Postgres>(&materializer.catalog, name).expect("a table")
    }

    fn sorted(mut names: Vec<String>) -> Vec<String> {
        names.sort();
        names
    }

    #[test]
    fn a_weakened_identity_refuses_the_tables_whose_policies_read_it() {
        let materializer = materializer();
        let weakened = vec![Incompatibility::IdentityWeakened {
            identity: subql::drift::ReplicaIdentity::Default,
        }];
        assert_eq!(
            sorted(materializer.refuse_table(id(&materializer, "memberships"), weakened)),
            ["docs", "memberships"],
            "a policy reading the weakened table can no longer be followed"
        );
        assert!(
            materializer
                .refuse_table(
                    id(&materializer, "docs"),
                    vec![Incompatibility::Unpublished]
                )
                .is_empty(),
            "a table already refused draws nothing"
        );
    }

    #[test]
    fn another_reason_refuses_the_table_alone() {
        let materializer = materializer();
        assert_eq!(
            materializer.refuse_table(
                id(&materializer, "memberships"),
                vec![Incompatibility::Unpublished]
            ),
            ["memberships"]
        );
        assert!(!materializer.refused().refuses("docs"));
    }

    #[test]
    fn a_rules_change_reaches_the_readers_of_its_readers_under_the_followed_rules() {
        let mut materializer = materializer();
        let rules = connetto_test_harness::catalog(DDL);
        materializer.reach = Some(policy(
            "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\n\
             CREATE POLICY notes_read ON notes USING (id IN (SELECT id FROM docs));",
        ));
        materializer.follow_access_rules(rules);
        assert_eq!(
            materializer.rules_reach(&["memberships".to_owned()]),
            ["memberships", "docs", "notes"]
        );
        assert_eq!(materializer.rules_reach(&["notes".to_owned()]), ["notes"]);
        assert_eq!(
            materializer.rules_reach(&["absent".to_owned()]),
            ["absent"],
            "a name the catalog cannot place reaches no reader"
        );
    }

    /// Register `sql` the way a session's subscribe does.
    fn subscribe(
        materializer: &mut Materializer,
        consumer_id: u64,
        sql: &str,
    ) -> Result<Registration, MaterializerError> {
        materializer.register_translated(
            consumer_id,
            Some(person()),
            sql,
            &[],
            None,
            ReadBudget::new(core::time::Duration::from_secs(5)),
            None,
        )
    }

    #[test]
    fn a_refusal_reaches_the_registrations_reading_the_table_and_bars_new_ones() {
        let mut materializer = materializer();
        let Ok(Registration::Row(docs)) = subscribe(&mut materializer, 1, "SELECT * FROM docs")
        else {
            panic!("docs registers as a row subscription");
        };
        let Ok(Registration::Row(notes)) = subscribe(&mut materializer, 2, "SELECT * FROM notes")
        else {
            panic!("notes registers as a row subscription");
        };
        let refused = materializer.refuse_table(
            id(&materializer, "docs"),
            vec![Incompatibility::Unpublished],
        );
        assert_eq!(materializer.subscriptions_reading(&refused), [docs]);
        assert!(materializer.unregister(docs));
        assert_eq!(
            materializer.subscriptions_reading(&refused),
            [] as [SubscriptionId; 0]
        );
        assert!(matches!(
            subscribe(&mut materializer, 3, "SELECT * FROM docs"),
            Err(MaterializerError::RefusedRead(table)) if table == "docs"
        ));
        assert!(materializer.unregister(notes));
    }
}
