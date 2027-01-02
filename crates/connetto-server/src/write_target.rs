//! The server's write target: where an authorized client mutation lands.
//!
//! A mutation applies to the source Postgres inside a transaction that first
//! sets `app.user_id`, so the database's Row-Level Security policies gate the
//! write: `USING` blocks touching invisible rows and `WITH CHECK` blocks
//! inserting or updating rows the user could not own. This is the enforced
//! production path, and writes flow back as CDC to every subscriber.
//!
//! [`PgWriteTarget`]'s commit path runs the conflict probe and the apply for one
//! upload and reports the outcome, leaving the wire reply to the session layer.

use core::marker::PhantomData;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

/// Fresh applies indexed by the low 32 bits of their PostgreSQL transaction ids.
pub(crate) type PendingWrites = parking_lot::Mutex<HashMap<u32, PendingWrite>>;

/// Writer sequences and the live connections already sent the mark ahead of
/// the transaction's first patch.
pub(crate) struct PendingWrite {
    pub writers: Vec<(i64, u64)>,
    pub delivered: HashSet<u64>,
}

impl PendingWrite {
    pub fn new(writers: Vec<(i64, u64)>) -> Self {
        Self {
            writers,
            delivered: HashSet::new(),
        }
    }
}

struct PendingRegistration<'a> {
    registry: &'a PendingWrites,
    transaction: Option<u32>,
    committed: bool,
}

impl<'a> PendingRegistration<'a> {
    const fn new(registry: &'a PendingWrites) -> Self {
        Self {
            registry,
            transaction: None,
            committed: false,
        }
    }

    async fn register(
        &mut self,
        connection: &mut AsyncPgConnection,
        settle: &SettleSpec,
    ) -> Result<(), diesel::result::Error> {
        // Diesel has no `xid8` cast, so this projection uses PostgreSQL's text conversion.
        let identifier = diesel::select(diesel::dsl::sql::<diesel::sql_types::BigInt>(
            "(pg_current_xact_id()::text::bigint & 4294967295)",
        ))
        .get_result::<i64>(connection)
        .await?;
        let identifier = u32::try_from(identifier)
            .map_err(|error| diesel::result::Error::DeserializationError(Box::new(error)))?;
        let mut writers = Vec::with_capacity(1 + usize::from(settle.original.is_some()));
        writers.push((settle.writer, settle.seq));
        if let Some((writer, sequence, _, _)) = settle.original
            && (writer, sequence) != (settle.writer, settle.seq)
        {
            writers.push((writer, sequence));
        }
        self.registry
            .lock()
            .insert(identifier, PendingWrite::new(writers));
        self.transaction = Some(identifier);
        Ok(())
    }
}

impl Drop for PendingRegistration<'_> {
    fn drop(&mut self) {
        if !self.committed
            && let Some(transaction) = self.transaction
        {
            self.registry.lock().remove(&transaction);
        }
    }
}

/// Diesel SQL function declarations for the file visibility check.
///
/// `connetto_visible_files` is a deployment contract: a SECURITY INVOKER
/// function that filters a bytea array to the subset the current caller may
/// see, so RLS policies evaluate under the caller's identity rather than the
/// admin's. `set_config` threads that identity in just before the call, inside
/// the same transaction so the setting stays in scope.
mod visibility {
    use diesel::sql_types::{Array, Bytea, Nullable};
    diesel::define_sql_function! {
        fn connetto_visible_files(file_ids: Array<Bytea>) -> Array<Bytea>;
    }
    diesel::define_sql_function! {
        fn connetto_file_owner(file_id: Bytea) -> Nullable<rosetta_uuid::sql_types::Uuid>;
    }
}

use std::sync::Arc;

use connetto_core::auth::Principal;
use connetto_core::messages::{ConflictRow, SuggestionOutcome, WriterSecret};
use diesel::OptionalExtension;
use diesel::pg::Pg;
use diesel::query_builder::{AstPass, Query, QueryFragment, QueryId};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use sqlite_diff_rs::{
    Adapter, ChangesetOp, ParsedDiffSet, PatchsetOp, SchemaWithPK, TableSchema, Value,
};
use subql::backend::Pg18;
use subql::patchset::{ApplyError, apply_diffset_bytes_async_with_catalog};
use subql::{NoRefusals, PgDieselDatabase, catalog_helpers};

use crate::capability::{BindingSettings, CallerBinding, ServiceRole, act_as};
use crate::schema::ConnettoSchema;
use crate::suggestions::{self, SuggestionRequest};
use crate::upload_binds::{UploadBind, UploadBinds};
use crate::writer_schema::{
    self, SettlePath, SettledOutcome, SettledRow, WriterRow, writer_secret_hash,
};

use crate::materializer::{
    ConflictProbe, MaterializerError, PlannedConflict, PlannedWrite, ServerRow, WritePlan,
    probe_conflict_pg,
};
/// The outcome of committing one mutation upload.
#[derive(Debug)]
pub(crate) enum WriteOutcome {
    /// The whole changeset applied.
    Applied,
    /// A version-bearing op found a stale or missing row. Carries the current
    /// server row for the conflict reply, absent when the row is gone, and
    /// the row locator the settle record re-answers a conflict from.
    Conflict {
        /// Table carrying the conflicting row.
        table: String,
        /// The server's copy of the row.
        server_row: Option<ConflictRow>,
        /// The version column the conflict checked.
        version_column: String,
        /// The primary key columns naming the row.
        pk_columns: Vec<String>,
        /// The primary key values naming the row, one per column.
        pk_values: Vec<crate::writer_schema::StoredValue>,
    },
    /// The write resolves to a first-seen settlement without another apply.
    Settled(Settlement),
}

/// The winning current or original record and its current-identity fork check.
#[derive(Debug)]
pub(crate) struct Settlement {
    pub(crate) row: SettledRow,
    pub(crate) forked: bool,
    /// Whether this call won the sequence, `false` when a standing record
    /// answered it.
    pub(crate) fresh: bool,
}

/// A failure while committing a mutation.
#[derive(Debug)]
pub(crate) enum WriteError {
    /// Row-Level Security refused the write, or fewer rows changed than the
    /// upload carried (rows the user cannot see).
    Unauthorized,
    /// A value an insert carried in a column the kind may not `INSERT`
    /// differs from the one the row stored.
    NotGranted { table: String },
    /// The changeset failed to parse or apply.
    Materializer(MaterializerError),
    /// A transaction or watermark storage failure that trying again cannot clear.
    Backend(String),
    /// The writer's frontier moved under this write, so the write re-races the settled record.
    Frontier,
    /// The database could not be reached or cut the connection, so the same write may succeed later.
    Transient(String),
}

impl WriteError {
    /// Human-readable detail for logging and error mapping.
    pub(crate) fn detail(&self) -> String {
        match self {
            Self::Unauthorized => "unauthorized".to_owned(),
            Self::NotGranted { table } => format!("insert values differ on {table}"),
            Self::Materializer(err) => err.to_string(),
            Self::Backend(detail) | Self::Transient(detail) => detail.clone(),
            Self::Frontier => "the writer's frontier moved".to_owned(),
        }
    }
}

impl From<diesel::result::Error> for WriteError {
    fn from(err: diesel::result::Error) -> Self {
        match crate::reexec::diesel_failure(&err) {
            crate::reexec::ReadFailure::Transient => Self::Transient(err.to_string()),
            crate::reexec::ReadFailure::Timeout
            | crate::reexec::ReadFailure::Deterministic
            | crate::reexec::ReadFailure::Other => Self::Backend(err.to_string()),
        }
    }
}

/// A pool that could not hand out a connection is an unreachable database.
fn pool_failure(err: impl core::fmt::Display) -> WriteError {
    WriteError::Transient(err.to_string())
}

/// The client sequence as the storage integer.
fn seq_storage(client_seq: u64) -> Result<i64, WriteError> {
    i64::try_from(client_seq)
        .map_err(|_| WriteError::Backend("client sequence overflows storage".to_owned()))
}

/// A settle's provenance original in the storage types, the writer, the
/// sequence, the entry hash and the predecessor.
type StoredOriginal = (i64, i64, [u8; 32], [u8; 32]);

/// A settle's provenance original, or `None` when the entry is its own
/// original or its sequence overflows storage.
fn original_of(settle: &SettleSpec) -> Result<Option<StoredOriginal>, WriteError> {
    settle
        .original
        .filter(|(writer, seq, _, _)| *writer != settle.writer || *seq != settle.seq)
        .map(|(writer, seq, hash, previous)| {
            seq_storage(seq).map(|seq| (writer, seq, hash, previous))
        })
        .transpose()
}

/// Build the conflict outcome for a stale op.
fn conflict_outcome(conflict: &PlannedConflict, row: Option<ServerRow>) -> WriteOutcome {
    WriteOutcome::Conflict {
        table: conflict.table.clone(),
        server_row: row.map(|row| ConflictRow {
            updated_at: row.version,
            row_json: row.row_json,
        }),
        version_column: conflict.version_column.clone(),
        pk_columns: conflict.pk_columns.clone(),
        pk_values: conflict
            .pk_values
            .iter()
            .map(crate::materializer::stored_value)
            .collect(),
    }
}

/// The accounts a couriered entry settles between, what the settle
/// transaction's notice row names and the `write_couriered` audit row reads
/// (R78 decisions 10 and 37).
pub(crate) struct CourierSettle {
    /// The courier's account.
    pub user_id: rosetta_uuid::Uuid,
    /// The courier's session, the audit row's `session` column.
    pub session: connetto_core::SessionId,
    /// The author's account.
    pub author: rosetta_uuid::Uuid,
    /// The author's device key, the writer the entry settles under.
    pub device_key: Vec<u8>,
}

/// One entry's settle instruction, what `commit` records once it applies.
pub(crate) struct SettleSpec {
    /// The writer the entry settles under.
    pub writer: i64,
    /// The entry's sequence for that writer.
    pub seq: u64,
    /// The entry's chain hash.
    pub entry_hash: [u8; 32],
    /// The chain head the entry hashed under.
    pub previous_hash: [u8; 32],
    /// The path that settles the entry.
    pub path: SettlePath,
    /// The original writer, sequence, entry hash and predecessor for shared settlement.
    pub original: Option<(i64, u64, [u8; 32], [u8; 32])>,
    /// The courier range that settles the entry, absent for the direct and
    /// restore paths.
    pub courier: Option<CourierSettle>,
}

/// A Postgres write target that applies under the caller's RLS context.
///
/// Holds the pool and the served catalog. `commit` applies the changeset through
/// subql's catalog-only entry point, so the catalog is shared by reference
/// across the apply `await` (`PgDieselDatabase` is `Sync`) with no per-write engine to
/// build.
pub struct PgWriteTarget<D> {
    pool: Pool<AsyncPgConnection>,
    catalog: Arc<PgDieselDatabase>,
    /// How a policy reads the caller.
    binding: BindingSettings,
    /// The deployment's writer schema, carried only in the type system so
    /// `commit` names its writer tables. `fn() -> D` keeps the target
    /// `Send`/`Sync` regardless of `D`.
    _writers: PhantomData<fn() -> D>,
}

/// Build a Postgres write target over a pool and the served catalog.
#[must_use]
pub fn pg_write_target<D: ConnettoSchema>(
    pool: Pool<AsyncPgConnection>,
    catalog: Arc<PgDieselDatabase>,
) -> PgWriteTarget<D> {
    PgWriteTarget {
        binding: BindingSettings::default(),
        pool,
        catalog,
        _writers: PhantomData,
    }
}

/// A failure inside the apply transaction, mapped to a [`WriteError`] after the
/// transaction resolves.
enum CommitError {
    Db(diesel::result::Error),
    Probe(MaterializerError),
    /// Fewer rows changed than the upload carried: RLS hid the rest.
    Denied,
    /// A value an insert carried in a column the kind may not `INSERT`
    /// differs from the one the row stored.
    NotGranted {
        table: String,
    },
    /// The frontier did not advance because it moved: the write must re-race the record.
    Frontier,
}

impl From<diesel::result::Error> for CommitError {
    fn from(err: diesel::result::Error) -> Self {
        Self::Db(err)
    }
}

impl From<ApplyError> for CommitError {
    fn from(err: ApplyError) -> Self {
        match err {
            ApplyError::Diesel(err) => Self::Db(err),
            refused => Self::Probe(MaterializerError::Refused(refused)),
        }
    }
}

/// Apply an upload's diffset bytes on `conn`, counting the rows it changed.
/// An insert leaves out every column `plan` left unassigned, and is refused
/// when a non-`NULL` value it carried in one `plan` compares differs from
/// the stored row.
///
/// No drift guard refuses tables on this path, so the view refuses none.
async fn apply_upload(
    catalog: &PgDieselDatabase,
    binds: &UploadBinds<'_>,
    plan: &WritePlan,
    bytes: &[u8],
    conn: &mut AsyncPgConnection,
) -> Result<usize, CommitError> {
    let unassigned = unassigned_columns(catalog, plan);
    let adapter = UnassignedColumns {
        inner: binds,
        unassigned: &unassigned,
    };
    let affected = apply_diffset_bytes_async_with_catalog::<Pg18, _, _, _, _>(
        catalog,
        bytes,
        &NoRefusals,
        conn,
        &adapter,
    )
    .await?;
    if !plan.insert_comparisons.is_empty() {
        let parsed = ParsedDiffSet::parse(bytes)
            .map_err(|error| CommitError::Probe(MaterializerError::Parse(error.to_string())))?;
        match parsed {
            ParsedDiffSet::Changeset(changeset) => {
                for operation in changeset.iter() {
                    if let ChangesetOp::Insert { table, values, .. } = operation {
                        compare_insert(table, values, plan, binds, conn).await?;
                    }
                }
            }
            ParsedDiffSet::Patchset(patchset) => {
                for operation in patchset.iter() {
                    if let PatchsetOp::Insert { table, values, .. } = operation {
                        compare_insert(table, values, plan, binds, conn).await?;
                    }
                }
            }
        }
    }
    Ok(affected)
}

/// The diffset the apply of `plan` runs, its upload rebuilt in the catalog's
/// shape or else `payload_zstd` as it was uploaded.
fn applied_bytes<'plan>(
    plan: &'plan WritePlan,
    payload_zstd: &[u8],
) -> Result<Cow<'plan, [u8]>, WriteError> {
    if let Some(bytes) = &plan.catalog_shaped {
        return Ok(Cow::Borrowed(bytes));
    }
    crate::materializer::decompress(payload_zstd)
        .map(Cow::Owned)
        .map_err(|err| WriteError::Backend(format!("decompress: {err}")))
}

/// The column ordinals each table's inserts in `plan` leave unassigned,
/// sorted, keyed by the table's catalog name.
fn unassigned_columns(catalog: &PgDieselDatabase, plan: &WritePlan) -> HashMap<String, Vec<usize>> {
    let mut unassigned: HashMap<String, Vec<usize>> = HashMap::new();
    for op in &plan.ops {
        let PlannedWrite::Insert { new, assigned } = &op.write else {
            continue;
        };
        if assigned.len() == new.len() {
            continue;
        }
        let Some(table) = catalog_helpers::table_name::<Pg18>(catalog, op.table_id) else {
            continue;
        };
        let left_out = unassigned.entry(table).or_default();
        for ordinal in 0..new.len() {
            if !assigned
                .iter()
                .any(|column| usize::from(*column) == ordinal)
                && let Err(at) = left_out.binary_search(&ordinal)
            {
                left_out.insert(at, ordinal);
            }
        }
    }
    unassigned
}

/// The catalog's Postgres adapter, leaving out of an insert each column the
/// write plan left unassigned, so the row takes the column's default and the
/// caller's role needs no `INSERT` on it (R108 decision 8).
struct UnassignedColumns<'plan, 'db> {
    inner: &'plan UploadBinds<'db>,
    unassigned: &'plan HashMap<String, Vec<usize>>,
}

impl<S, B> Adapter<Pg, S, B> for UnassignedColumns<'_, '_>
where
    S: AsRef<str> + Sync,
    B: AsRef<[u8]> + Sync,
{
    fn column_name(&self, table_name: &str, column_index: usize) -> &str {
        Adapter::<Pg, S, B>::column_name(self.inner, table_name, column_index)
    }

    fn bind<'value>(
        &self,
        table_name: &str,
        column_index: usize,
        value: &'value Value<S, B>,
    ) -> diesel::QueryResult<UploadBind<'value>> {
        self.inner.bind(table_name, column_index, value)
    }

    fn omits_from_insert(
        &self,
        table_name: &str,
        column_index: usize,
        _value: &Value<S, B>,
    ) -> bool {
        self.unassigned
            .get(table_name)
            .is_some_and(|columns| columns.binary_search(&column_index).is_ok())
    }
}

/// `SELECT NOT (column IS NOT DISTINCT FROM value AND …) FROM table WHERE
/// key IS NOT DISTINCT FROM value AND …`, whether the row an insert wrote
/// stores other values than it carried in the compared columns. No row when
/// the caller cannot see it.
struct InsertComparison<'query> {
    table: &'query str,
    compared: Vec<(&'query str, UploadBind<'query>)>,
    key: Vec<(&'query str, UploadBind<'query>)>,
}

impl QueryId for InsertComparison<'_> {
    type QueryId = ();
    const HAS_STATIC_QUERY_ID: bool = false;
}

impl Query for InsertComparison<'_> {
    type SqlType = diesel::sql_types::Bool;
}

impl<Connection> RunQueryDsl<Connection> for InsertComparison<'_> {}

impl QueryFragment<Pg> for InsertComparison<'_> {
    fn walk_ast<'query>(
        &'query self,
        mut output: AstPass<'_, 'query, Pg>,
    ) -> diesel::QueryResult<()> {
        output.unsafe_to_cache_prepared();
        output.push_sql("SELECT NOT (");
        for (index, (column, binder)) in self.compared.iter().enumerate() {
            if index != 0 {
                output.push_sql(" AND ");
            }
            output.push_identifier(column)?;
            output.push_sql(" IS NOT DISTINCT FROM ");
            binder.walk(&mut output)?;
        }
        output.push_sql(") FROM ");
        output.push_identifier(self.table)?;
        output.push_sql(" WHERE ");
        for (index, (column, binder)) in self.key.iter().enumerate() {
            if index != 0 {
                output.push_sql(" AND ");
            }
            output.push_identifier(column)?;
            output.push_sql(" IS NOT DISTINCT FROM ");
            binder.walk(&mut output)?;
        }
        Ok(())
    }
}

/// Refuse the insert of `values` into `table` when the row it wrote stores
/// another value than it carried in a non-`NULL` column `plan` compares.
async fn compare_insert(
    table: &TableSchema<String>,
    values: &[Value<String, Vec<u8>>],
    plan: &WritePlan,
    binds: &UploadBinds<'_>,
    connection: &mut AsyncPgConnection,
) -> Result<(), CommitError> {
    let Some(columns) = plan.insert_comparisons.get(table.name()) else {
        return Ok(());
    };
    let column = |ordinal| binds.column(table.name(), ordinal, &values[ordinal]);
    let compared = columns
        .iter()
        .map(|&column| usize::from(column))
        .filter(|&ordinal| !matches!(values[ordinal], Value::Null))
        .map(column)
        .collect::<diesel::QueryResult<Vec<_>>>()?;
    if compared.is_empty() {
        return Ok(());
    }
    let key = table
        .primary_key_columns()
        .map(column)
        .collect::<diesel::QueryResult<Vec<_>>>()?;
    let differs = InsertComparison {
        table: table.name(),
        compared,
        key,
    }
    .get_result::<bool>(connection)
    .await
    .optional()?;
    if differs == Some(true) {
        return Err(CommitError::NotGranted {
            table: table.name().clone(),
        });
    }
    Ok(())
}

/// Whether Postgres refused a statement with `42501` (`insufficient_privilege`).
///
/// A policy's `WITH CHECK` and a missing grant raise the same code, and both
/// mean the caller may not write the row (R106 decision 4).
fn is_insufficient_privilege(err: &diesel::result::Error) -> bool {
    matches!(err, diesel::result::Error::DatabaseError(_, info)
        if info.sqlstate() == Some(diesel::pg::sql_state::INSUFFICIENT_PRIVILEGE))
}

impl<D: ConnettoSchema> PgWriteTarget<D> {
    /// Read the caller's identity from `setting` rather than the default.
    ///
    /// The share-key setting has been the application's choice since R4; this
    /// is its counterpart, so an application fitting connetto into rules that
    /// already name things its own way can rename both.
    #[must_use]
    pub fn with_user_setting(mut self, setting: impl Into<std::sync::Arc<str>>) -> Self {
        self.binding = self.binding.with_user(setting.into());
        self
    }

    /// Bind `unset` the way the deployment's policies read an absent caller,
    /// `''` for a setting they may find unset.
    #[must_use]
    pub fn with_unset_settings(mut self, unset: connetto_core::auth::UnsetSettings) -> Self {
        self.binding = self.binding.with_unset(unset);
        self
    }

    /// Switch every caller's transaction to the role `kind_roles` names for
    /// the caller's kind, returning to the reader for connetto's bookkeeping.
    #[must_use]
    pub fn with_kind_roles(mut self, kind_roles: connetto_core::KindRoles) -> Self {
        self.binding = self.binding.with_kind_roles(kind_roles);
        self
    }

    /// How this target binds the caller.
    ///
    /// The one configured binding, so the per-viewer read and the ticket path
    /// cannot bind differently from the write and the visibility check.
    pub(crate) const fn binding(&self) -> &BindingSettings {
        &self.binding
    }

    /// A fresh number writer issued for the account `user_id` at frontier 0,
    /// bound to `session_id` when the caller has no identity, under `secret`'s
    /// hash.
    pub(crate) async fn issue_writer(
        &self,
        user_id: Option<rosetta_uuid::Uuid>,
        session_id: Option<uuid::Uuid>,
        secret: &WriterSecret,
    ) -> Result<(i64, i64), WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::issue(connection, user_id, session_id, writer_secret_hash(secret)).await
        })
        .await
        .map_err(WriteError::from)
    }

    /// The number writer `writer` of the caller issued under `secret`, absent
    /// when no such writer exists. An identified caller is admitted to a
    /// writer of its account and nothing else; an anonymous caller is
    /// admitted to the writer its run handle `session_id` holds and nothing
    /// else, and either only with the secret it was issued under (R70
    /// decision 22).
    pub(crate) async fn writer_by_number(
        &self,
        writer: i64,
        user_id: Option<&rosetta_uuid::Uuid>,
        session_id: Option<&uuid::Uuid>,
        secret: &WriterSecret,
    ) -> Result<Option<WriterRow>, WriteError> {
        let hash = writer_secret_hash(secret);
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::by_number(connection, writer, user_id, session_id, &hash).await
        })
        .await
        .map_err(WriteError::from)
    }

    /// The device writer `device_key`, absent when none exists.
    pub(crate) async fn writer_by_key(
        &self,
        device_key: &[u8],
    ) -> Result<Option<WriterRow>, WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::by_key(connection, device_key).await
        })
        .await
        .map_err(WriteError::from)
    }

    /// The email of `user`'s newest live session, which a courier range
    /// binds for its author, `None` when the author holds no live session or
    /// its login kept none.
    pub(crate) async fn newest_session_email(
        &self,
        user: &rosetta_uuid::Uuid,
    ) -> Result<Option<String>, WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            crate::authn::store::newest_session_email_in(connection, user).await
        })
        .await
        .map_err(WriteError::from)
    }

    /// Read committed courier receipts visible to the authenticated viewer.
    pub(crate) async fn courier_audit_receipts(
        &self,
        viewer: &rosetta_uuid::Uuid,
        writer: i64,
        sequences: &[i64],
    ) -> Result<Vec<i64>, WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        crate::audit::SyncStore::courier_receipts(&mut conn, viewer, writer, sequences)
            .await
            .map_err(WriteError::from)
    }

    /// The first bind or first provenance of a device writer, absent when the
    /// row stood already.
    pub(crate) async fn insert_device_writer(
        &self,
        user_id: Option<rosetta_uuid::Uuid>,
        device_key: &[u8],
    ) -> Result<Option<(i64, i64)>, WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::insert_key(connection, user_id, device_key).await
        })
        .await
        .map_err(WriteError::from)
    }

    /// The same insert opening the row retired, the retirement of a device key
    /// that never bound, absent when the row stood already.
    pub(crate) async fn insert_retired_device_writer(
        &self,
        user_id: Option<rosetta_uuid::Uuid>,
        device_key: &[u8],
    ) -> Result<Option<i64>, WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::insert_retired_key(connection, user_id, device_key).await
        })
        .await
        .map_err(WriteError::from)
    }

    /// Record that the identified session `session_id` bound `writer` at
    /// `frontier`, so its writes start at the next sequence (R105 decision
    /// 6). A session's later binds of the writer keep its first.
    pub(crate) async fn record_bind(
        &self,
        session_id: &uuid::Uuid,
        writer: i64,
        frontier: i64,
    ) -> Result<(), WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::bind_session(connection, session_id, writer, frontier.saturating_add(1))
                .await
        })
        .await
        .map_err(WriteError::from)
    }

    /// Retire the writer `writer`, reporting whether this call retired it.
    pub(crate) async fn mark_writer_retired(
        &self,
        writer: i64,
        device_key: Option<&[u8]>,
    ) -> Result<bool, WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::mark_retired(connection, writer, device_key).await
        })
        .await
        .map_err(WriteError::from)
    }

    /// The settled row of `(writer, seq)`, absent when pruned or never settled.
    pub(crate) async fn settled_row(
        &self,
        writer: i64,
        seq: u64,
    ) -> Result<Option<SettledRow>, WriteError> {
        let seq = seq_storage(seq)?;
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::settled(connection, writer, seq).await
        })
        .await
        .map_err(WriteError::from)
    }

    pub(crate) async fn live_share_link(
        &self,
        caller: &Principal,
        link: connetto_core::auth::ShareLinkKey,
    ) -> Result<Option<crate::capability::LiveShareLink>, crate::capability::ShareError> {
        crate::capability::read_live_share_link(&self.pool, caller, link, &self.binding).await
    }

    /// The current row a re-answered settled conflict reads fresh, under the
    /// caller's RLS context on the reader pool, projecting `select_list`.
    pub(crate) async fn settled_conflict_row(
        &self,
        caller: &Principal,
        select_list: &str,
        table: &str,
        version_column: &str,
        pk_columns: &[String],
        pk_values: &[crate::writer_schema::StoredValue],
    ) -> Result<Option<ServerRow>, WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        CallerBinding::of(caller, &self.binding)
            .apply(&mut conn)
            .await
            .map_err(WriteError::from)?;
        let binds =
            UploadBinds::new(&self.catalog).map_err(|err| WriteError::Backend(err.to_string()))?;
        crate::materializer::read_settled_conflict_row(
            &mut conn,
            &binds,
            select_list,
            table,
            version_column,
            pk_columns,
            pk_values,
        )
        .await
        .map_err(|err| WriteError::Backend(err.to_string()))
    }

    /// Drop the settled rows of `writer` at or below `seq`.
    pub(crate) async fn prune_settled(&self, writer: i64, seq: u64) -> Result<(), WriteError> {
        let seq = seq_storage(seq)?;
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::prune(connection, writer, seq).await
        })
        .await
        .map_err(WriteError::from)?;
        Ok(())
    }

    /// The settled rows of `writer` with sequences in `from..=to`, in
    /// sequence order, the ask's one read of the records its sequences name.
    pub(crate) async fn settled_range(
        &self,
        writer: i64,
        from: i64,
        to: i64,
    ) -> Result<Vec<(i64, crate::writer_schema::SettledRow)>, WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::settled_range(connection, writer, from, to).await
        })
        .await
        .map_err(WriteError::from)
    }

    /// Drop every settled row of `writer`.
    pub(crate) async fn prune_writer(&self, writer: i64) -> Result<(), WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::prune_all(connection, writer).await
        })
        .await
        .map_err(WriteError::from)?;
        Ok(())
    }

    /// Every device writer, the sweep's input.
    pub(crate) async fn device_writers(&self) -> Result<Vec<(i64, Option<Vec<u8>>)>, WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::device_writers(connection).await
        })
        .await
        .map_err(WriteError::from)
    }

    /// Probe conflicts, apply one upload, and settle its sequence in the same
    /// transaction, reporting the outcome. The apply runs under the caller's
    /// identity and share keys, so Postgres RLS gates it.
    ///
    /// The entry settles by `(writer, seq)`, so a redelivery of a settled
    /// sequence is answered from the stored row and never applies twice. The
    /// reserved settle row rolls back with a lost apply, so an indeterminate
    /// write settles nothing and the client may retry it.
    ///
    /// A caller with neither an identity nor a capability binds nothing, so
    /// every owner policy's `WITH CHECK` fails and the write is refused. A
    /// caller holding a capability writes wherever that capability's relations
    /// allow, which is the second row of the arrival table in
    /// `docs/architecture/08-authorization.md`.
    pub(crate) async fn commit(
        &self,
        caller: &Principal,
        plan: &WritePlan,
        payload_zstd: &[u8],
        settle: &SettleSpec,
        pending_writes: &PendingWrites,
    ) -> Result<WriteOutcome, WriteError> {
        let seq = seq_storage(settle.seq)?;
        let original = original_of(settle)?;
        let bytes = applied_bytes(plan, payload_zstd)?;
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        let binding = CallerBinding::of(caller, &self.binding);
        let mut registration = PendingRegistration::new(pending_writes);
        let pending = &mut registration;
        let outcome = conn
            .transaction::<WriteOutcome, CommitError, _>(async move |c| {
                act_as(c, ServiceRole::Sync).await?;
                let applied = SettledOutcome::Applied;
                let reserved = writer_schema::settle(
                    c,
                    settle.writer,
                    seq,
                    &settle.entry_hash,
                    &settle.previous_hash,
                    &applied,
                    settle.path,
                )
                .await?;
                if !reserved {
                    let row = writer_schema::settled(c, settle.writer, seq)
                        .await?
                        .ok_or(diesel::result::Error::NotFound)?;
                    return Ok(WriteOutcome::Settled(Settlement {
                        forked: row.entry_hash != settle.entry_hash,
                        row,
                        fresh: false,
                    }));
                }
                if let Some(row) = Self::reserve_original(c, original, &applied).await? {
                    writer_schema::settle_outcome(c, settle.writer, seq, &row.outcome).await?;
                    Self::courier_notice(c, settle, seq, &row.outcome).await?;
                    if !writer_schema::advance(c, settle.writer, seq, &settle.entry_hash).await? {
                        return Err(CommitError::Frontier);
                    }
                    return Ok(WriteOutcome::Settled(Settlement {
                        row,
                        forked: false,
                        fresh: true,
                    }));
                }
                binding.apply(c).await?;
                crate::capability::bind_writer(c, settle.writer, seq).await?;
                let binds = UploadBinds::new(&self.catalog).map_err(CommitError::Probe)?;
                for op in &plan.ops {
                    let Some(conflict) = &op.conflict else {
                        continue;
                    };
                    if let ConflictProbe::Stale(row) = probe_conflict_pg(conflict, &binds, c)
                        .await
                        .map_err(CommitError::Probe)?
                    {
                        let outcome = SettledOutcome::Conflict {
                            table: conflict.table.clone(),
                            version_column: conflict.version_column.clone(),
                            pk_columns: conflict.pk_columns.clone(),
                            pk_values: conflict
                                .pk_values
                                .iter()
                                .map(crate::materializer::stored_value)
                                .collect(),
                        };
                        crate::capability::reset_role(c).await?;
                        act_as(c, ServiceRole::Sync).await?;
                        writer_schema::settle_outcome(c, settle.writer, seq, &outcome).await?;
                        if let Some((writer, oseq, _, _)) = original {
                            writer_schema::settle_outcome(c, writer, oseq, &outcome).await?;
                        }
                        Self::advance_original(c, original).await?;
                        Self::courier_notice(c, settle, seq, &outcome).await?;
                        if !writer_schema::advance(c, settle.writer, seq, &settle.entry_hash)
                            .await?
                        {
                            return Err(CommitError::Frontier);
                        }
                        return Ok(conflict_outcome(conflict, row));
                    }
                }
                let affected = apply_upload(&self.catalog, &binds, plan, &bytes, c).await?;
                if affected < plan.ops.len() {
                    return Err(CommitError::Denied);
                }
                crate::capability::reset_role(c).await?;
                act_as(c, ServiceRole::Sync).await?;
                Self::advance_original(c, original).await?;
                Self::courier_notice(c, settle, seq, &applied).await?;
                if !writer_schema::advance(c, settle.writer, seq, &settle.entry_hash).await? {
                    return Err(CommitError::Frontier);
                }
                pending.register(c, settle).await?;
                Ok(WriteOutcome::Applied)
            })
            .await;
        registration.committed = matches!(outcome, Ok(WriteOutcome::Applied));
        outcome.map_err(commit_failure)
    }

    async fn reserve_original(
        conn: &mut AsyncPgConnection,
        original: Option<(i64, i64, [u8; 32], [u8; 32])>,
        outcome: &SettledOutcome,
    ) -> Result<Option<SettledRow>, CommitError> {
        let Some((writer, seq, hash, previous)) = original else {
            return Ok(None);
        };
        if writer_schema::settle(
            conn,
            writer,
            seq,
            &hash,
            &previous,
            outcome,
            SettlePath::Restore,
        )
        .await?
        {
            return Ok(None);
        }
        Ok(Some(
            writer_schema::settled(conn, writer, seq)
                .await?
                .ok_or(diesel::result::Error::NotFound)?,
        ))
    }

    async fn advance_original(
        conn: &mut AsyncPgConnection,
        original: Option<(i64, i64, [u8; 32], [u8; 32])>,
    ) -> Result<(), CommitError> {
        if let Some((writer, seq, hash, _)) = original
            && !writer_schema::advance(conn, writer, seq, &hash).await?
        {
            return Err(CommitError::Frontier);
        }
        Ok(())
    }

    /// The notice row of a couriered entry, written beside the settle it
    /// names in the same transaction, a no-op for the direct and restore
    /// paths.
    async fn courier_notice(
        conn: &mut AsyncPgConnection,
        settle: &SettleSpec,
        seq: i64,
        outcome: &SettledOutcome,
    ) -> Result<(), CommitError> {
        let Some(courier) = settle.courier.as_ref() else {
            return Ok(());
        };
        writer_schema::courier_notice_insert(
            conn,
            &courier.author,
            &courier.user_id,
            &courier.device_key,
            seq,
            outcome,
        )
        .await?;
        Ok(())
    }

    /// Settles a terminal outcome and returns the first-seen record.
    pub(crate) async fn settle_refusal(
        &self,
        settle: &SettleSpec,
        outcome: &SettledOutcome,
    ) -> Result<Settlement, WriteError> {
        let seq = seq_storage(settle.seq)?;
        let original = settle
            .original
            .filter(|(writer, seq, _, _)| *writer != settle.writer || *seq != settle.seq)
            .map(|(writer, seq, hash, previous)| {
                seq_storage(seq).map(|seq| (writer, seq, hash, previous))
            })
            .transpose()?;
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction::<Settlement, CommitError, _>(async move |c| {
            act_as(c, ServiceRole::Sync).await?;
            let won = writer_schema::settle(
                c,
                settle.writer,
                seq,
                &settle.entry_hash,
                &settle.previous_hash,
                outcome,
                settle.path,
            )
            .await?;
            if !won {
                let row = writer_schema::settled(c, settle.writer, seq)
                    .await?
                    .ok_or(diesel::result::Error::NotFound)?;
                return Ok(Settlement {
                    forked: row.entry_hash != settle.entry_hash,
                    row,
                    fresh: false,
                });
            }
            let result = if let Some(row) = Self::reserve_original(c, original, outcome).await? {
                writer_schema::settle_outcome(c, settle.writer, seq, &row.outcome).await?;
                Self::courier_notice(c, settle, seq, &row.outcome).await?;
                Settlement {
                    row,
                    forked: false,
                    fresh: true,
                }
            } else {
                Self::advance_original(c, original).await?;
                Self::courier_notice(c, settle, seq, outcome).await?;
                Settlement {
                    row: SettledRow {
                        entry_hash: settle.entry_hash.to_vec(),
                        previous_hash: settle.previous_hash.to_vec(),
                        outcome: outcome.clone(),
                        path: settle.path,
                    },
                    forked: false,
                    fresh: true,
                }
            };
            if !writer_schema::advance(c, settle.writer, seq, &settle.entry_hash).await? {
                return Err(CommitError::Frontier);
            }
            Ok(result)
        })
        .await
        .map_err(commit_failure)
    }

    /// The account's courier notice rows, in the order they settled, each
    /// with the id its ack's delete takes and the courier's account as the
    /// database's text.
    pub(crate) async fn courier_notices(
        &self,
        user_id: &rosetta_uuid::Uuid,
    ) -> Result<Vec<writer_schema::CourierNoticeRow>, WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::courier_notices(connection, user_id).await
        })
        .await
        .map_err(WriteError::from)
    }

    /// Delete the notice rows an acked frame carried, whatever still stands,
    /// so a second session's ack of the same ids deletes nothing.
    pub(crate) async fn delete_courier_notices(&self, ids: Vec<i64>) -> Result<(), WriteError> {
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction(async move |connection| {
            act_as(connection, ServiceRole::Sync).await?;
            writer_schema::courier_notices_delete(connection, ids).await
        })
        .await
        .map(|_| ())
        .map_err(WriteError::from)
    }

    /// Settle `request` as `caller` through the fixed function of its
    /// operation, admitting `open_fork_cap` undecided forks per creator and
    /// running a cancelled request again while `retry` allows.
    pub(crate) async fn settle_suggestion(
        &self,
        caller: &Principal,
        request: SuggestionRequest,
        open_fork_cap: u32,
        retry: &connetto_core::RetryPolicy,
    ) -> SuggestionOutcome {
        suggestions::settle(
            &self.pool,
            CallerBinding::of(caller, &self.binding),
            request,
            open_fork_cap,
            retry,
        )
        .await
    }

    /// Whether `caller` may see `file_id` per the deployment's
    /// `connetto_visible_files` function.
    ///
    /// Runs inside a transaction on the pool so the binding stays in scope for
    /// the duration, through the same [`CallerBinding`] the write takes, so a
    /// caller holding only a share key is answered on its keys. The pool must
    /// be the reader (non-owner) role: the admin role bypasses RLS, so running
    /// this check as admin makes it decorative.
    pub(crate) async fn file_visible_to_caller(
        &self,
        file_id: [u8; 32],
        caller: &Principal,
    ) -> Result<bool, WriteError> {
        use visibility::connetto_visible_files;
        let binding = CallerBinding::of(caller, &self.binding);
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        // file_id is [u8; 32] (Copy): derive bytes twice inside the async
        // block so no clone is needed across the await.
        conn.transaction::<bool, diesel::result::Error, _>(async move |c| {
            binding.apply(c).await?;
            let visible: Vec<Vec<u8>> =
                diesel::select(connetto_visible_files(vec![file_id.to_vec()]))
                    .get_result(c)
                    .await?;
            let expected = file_id.to_vec();
            Ok(visible.into_iter().any(|v| v == expected))
        })
        .await
        .map_err(WriteError::from)
    }

    /// The account the deployment's `connetto_file_owner` answers for
    /// `file_id` as `caller`'s own rights read it, `None` when it answers
    /// nobody (R79 decision 17).
    ///
    /// Bound and pooled as [`Self::file_visible_to_caller`] is, so the
    /// function, `SECURITY INVOKER`, never names the owner of a row the
    /// caller cannot read.
    pub(crate) async fn file_owner_for_caller(
        &self,
        file_id: [u8; 32],
        caller: &Principal,
    ) -> Result<Option<rosetta_uuid::Uuid>, WriteError> {
        use visibility::connetto_file_owner;
        let binding = CallerBinding::of(caller, &self.binding);
        let mut conn = self.pool.get().await.map_err(pool_failure)?;
        conn.transaction::<Option<rosetta_uuid::Uuid>, diesel::result::Error, _>(async move |c| {
            binding.apply(c).await?;
            diesel::select(connetto_file_owner(file_id.to_vec()))
                .get_result(c)
                .await
        })
        .await
        .map_err(WriteError::from)
    }
}

/// The write error a failed commit transaction reports.
fn commit_failure(err: CommitError) -> WriteError {
    match err {
        CommitError::Frontier => WriteError::Frontier,
        CommitError::Denied => WriteError::Unauthorized,
        CommitError::NotGranted { table } => WriteError::NotGranted { table },
        // The client hears only `Unauthorized`, so the log is where an operator tells a policy refusal from a missing grant.
        CommitError::Db(err) if is_insufficient_privilege(&err) => {
            tracing::warn!(error = %err, "the database refused a write for lack of privilege");
            WriteError::Unauthorized
        }
        CommitError::Db(err) => err.into(),
        // The conflict probe reads inside the same transaction, so its connection failing is the same outage.
        CommitError::Probe(MaterializerError::Apply(err))
            if crate::reexec::diesel_failure(&err) == crate::reexec::ReadFailure::Transient =>
        {
            WriteError::Transient(err.to_string())
        }
        CommitError::Probe(err) => WriteError::Materializer(err),
    }
}

#[cfg(test)]
mod tests {
    use super::{CommitError, WriteError, commit_failure};
    use crate::materializer::MaterializerError;
    use crate::reexec::coded_error;
    use diesel::result::{DatabaseErrorKind, Error};

    fn db_error(kind: DatabaseErrorKind, message: &str) -> Error {
        Error::DatabaseError(kind, Box::new(message.to_owned()))
    }

    /// `42501` refuses the write as unauthorized whether a policy or a missing grant raised it, and no message decides.
    #[test]
    fn insufficient_privilege_is_unauthorized_and_its_message_is_not() {
        for message in [
            "new row violates row-level security policy for table \"notes\"",
            "permission denied for table notes",
        ] {
            assert!(matches!(
                commit_failure(CommitError::Db(coded_error(
                    DatabaseErrorKind::Unknown,
                    "42501",
                    message
                ))),
                WriteError::Unauthorized
            ));
        }
        let codeless = db_error(
            DatabaseErrorKind::Unknown,
            "new row violates row-level security policy for table \"notes\"",
        );
        assert!(matches!(
            commit_failure(CommitError::Db(codeless)),
            WriteError::Backend(_)
        ));
    }

    /// A listed code makes the write retryable, and any other code does not.
    #[test]
    fn a_write_retries_on_a_listed_code_only() {
        assert!(matches!(
            commit_failure(CommitError::Db(coded_error(
                DatabaseErrorKind::Unknown,
                "40P01",
                "deadlock detected"
            ))),
            WriteError::Transient(_)
        ));
        assert!(matches!(
            commit_failure(CommitError::Db(coded_error(
                DatabaseErrorKind::Unknown,
                "22012",
                "division by zero"
            ))),
            WriteError::Backend(_)
        ));
    }

    /// The conflict probe reads inside the commit transaction, so a connection cut there is the outage the apply retries.
    #[test]
    fn a_probe_cut_off_mid_read_is_retried_like_the_apply() {
        let closed = || {
            db_error(
                DatabaseErrorKind::ClosedConnection,
                "server closed the connection",
            )
        };
        assert!(matches!(
            commit_failure(CommitError::Probe(MaterializerError::Apply(closed()))),
            WriteError::Transient(_)
        ));
        assert!(matches!(
            commit_failure(CommitError::Db(closed())),
            WriteError::Transient(_)
        ));
        let duplicate = db_error(DatabaseErrorKind::UniqueViolation, "duplicate key");
        assert!(matches!(
            commit_failure(CommitError::Probe(MaterializerError::Apply(duplicate))),
            WriteError::Materializer(_)
        ));
    }

    #[test]
    fn an_uncommitted_registration_is_removed_when_the_apply_is_dropped() {
        let registry = super::PendingWrites::default();
        registry
            .lock()
            .insert(23, super::PendingWrite::new(vec![(17, 9)]));
        drop(super::PendingRegistration {
            registry: &registry,
            transaction: Some(23),
            committed: false,
        });
        assert!(registry.lock().is_empty());
    }

    #[test]
    fn a_committed_registration_waits_for_ingest() {
        let registry = super::PendingWrites::default();
        registry
            .lock()
            .insert(23, super::PendingWrite::new(vec![(17, 9)]));
        drop(super::PendingRegistration {
            registry: &registry,
            transaction: Some(23),
            committed: true,
        });
        assert!(registry.lock().contains_key(&23));
    }
}
