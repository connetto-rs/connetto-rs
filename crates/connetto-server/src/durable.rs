//! The durable engine's receipts in the deployment's Postgres, the instances they hold, and the evidence and failures later steps read for catch-up and wakes (R101).
//!
//! Each schema major keys its own rows in the connetto layer's tables, since each serves its own slot.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use connetto_schema_sync::public_connetto_retirement_cause::ConnettoRetirementCause;
use connetto_schema_sync::{
    connetto_durable_failures as failures, connetto_durable_instances as instances,
    connetto_durable_notified_changes as notified, connetto_durable_receipts as receipts,
    connetto_durable_retirements as retirements, connetto_durable_unread_changes as unread,
    connetto_oplog_commits as commits,
};
use diesel::prelude::*;
use diesel::upsert::excluded;
use diesel::{IntoSql, QueryableByName, sql_query};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use subql::backend::{CdcEvent, Pg18, RowKind};
use subql::{
    BoundedCdcSource, DatabaseLike, DefaultIds, DurableAuthorizationError, DurableCommit,
    DurableContext, DurableEngine, DurableError, DurableFailure, DurableOperation,
    DurableRefusalCause, PgChangeEvent, PgCommit, PgCommitPosition, PgDieselDatabase, PgLsn,
    PgStreamingError, PgXid, ReplayTable, SubscriptionEngine, SubscriptionRequest, TableId,
    TableLike,
};

use crate::SessionId;
use crate::authn::AuthError;
use crate::authn::provider::BoxFuture;
use crate::capability::{ServiceRole, act_as};
use crate::oplog::{Oplog, PgOplog, PgOplogError, write_commit};
use crate::reexec::{ReadFailure, diesel_failure};

/// Whether no wake has reflected the change of an unread row.
macro_rules! unreflected {
    () => {
        diesel::dsl::not(diesel::dsl::exists(
            notified::table
                .filter(notified::major.eq(unread::major))
                .filter(notified::instance.eq(unread::instance))
                .filter(
                    notified::notified_lsn
                        .gt(unread::commit_lsn)
                        .or(notified::notified_lsn
                            .eq(unread::commit_lsn)
                            .and(notified::notified_xid.ge(unread::xid))),
                ),
        ))
    };
}

/// The receipt of the engine that durable admission or source progress published last.
pub type DurableReceipt = DurableCommit<DefaultIds, PgCommitPosition>;

/// The longest declaration name `connetto_durable_instances.name` stores, in characters.
pub const MAX_NAME_CHARS: usize = 256;

/// The longest query `connetto_durable_instances.query` stores, in characters.
pub const MAX_QUERY_CHARS: usize = 65536;

/// Why an instance stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retirement {
    /// The stored receipt names another cluster, slot or authority.
    Context,
    /// The feed resumed past commits the engine never folded.
    FeedGap,
    /// Its owner no longer authorizes it.
    Denied,
    /// Its operator no longer verifies and its admission under the new rule failed.
    Operator,
    /// The engine failed to fold a commit.
    Engine,
    /// Drift refused a table it depends on.
    TableRefused,
    /// An edit of the RLS policies it reads no longer allows it.
    PoliciesChanged,
    /// Its owner released it.
    Released,
    /// A newer declaration of the same name and binds replaced it.
    Replaced,
    /// Its owner moved it to `Kept`.
    Kept,
}

impl From<Retirement> for connetto_core::messages::DurableCause {
    fn from(cause: Retirement) -> Self {
        match cause {
            Retirement::Context => Self::Context,
            Retirement::FeedGap => Self::FeedGap,
            Retirement::Denied => Self::Denied,
            Retirement::Operator => Self::Operator,
            Retirement::Engine => Self::Engine,
            Retirement::TableRefused => Self::TableRefused,
            Retirement::PoliciesChanged => Self::PoliciesChanged,
            Retirement::Released => Self::Released,
            Retirement::Replaced => Self::Replaced,
            Retirement::Kept => Self::Kept,
        }
    }
}

impl From<Retirement> for ConnettoRetirementCause {
    fn from(cause: Retirement) -> Self {
        match cause {
            Retirement::Context => Self::Context,
            Retirement::FeedGap => Self::FeedGap,
            Retirement::Denied => Self::Denied,
            Retirement::Operator => Self::Operator,
            Retirement::Engine => Self::Engine,
            Retirement::TableRefused => Self::TableRefused,
            Retirement::PoliciesChanged => Self::PoliciesChanged,
            Retirement::Released => Self::Released,
            Retirement::Replaced => Self::Replaced,
            Retirement::Kept => Self::Kept,
        }
    }
}

impl From<ConnettoRetirementCause> for Retirement {
    fn from(cause: ConnettoRetirementCause) -> Self {
        match cause {
            ConnettoRetirementCause::Context => Self::Context,
            ConnettoRetirementCause::FeedGap => Self::FeedGap,
            ConnettoRetirementCause::Denied => Self::Denied,
            ConnettoRetirementCause::Operator => Self::Operator,
            ConnettoRetirementCause::Engine => Self::Engine,
            ConnettoRetirementCause::TableRefused => Self::TableRefused,
            ConnettoRetirementCause::PoliciesChanged => Self::PoliciesChanged,
            ConnettoRetirementCause::Released => Self::Released,
            ConnettoRetirementCause::Replaced => Self::Replaced,
            ConnettoRetirementCause::Kept => Self::Kept,
        }
    }
}

/// What a client declared a waking query as, stored beside its instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declaration {
    /// The declaration's stable name.
    pub name: String,
    /// The query as the client wrote it.
    pub query: String,
    /// The query's binds, the declaration's key, as stored.
    pub binds: serde_json::Value,
    /// What its part of an alert shows.
    pub alert: connetto_core::messages::DurableAlert,
}

impl Declaration {
    /// The declaration `name` of `spec`, showing `alert`.
    #[must_use]
    pub fn new(
        name: impl Into<String>,
        spec: &connetto_core::messages::SubscriptionSpec,
        alert: connetto_core::messages::DurableAlert,
    ) -> Self {
        Self {
            name: name.into(),
            query: spec.query.clone(),
            binds: binds_key(&spec.binds),
            alert,
        }
    }

    /// Whether the store holds this declaration, its name and query each non-empty and within its column's bound.
    #[must_use]
    pub fn storable(&self) -> bool {
        let within =
            |text: &str, bound: usize| !text.is_empty() && text.chars().nth(bound).is_none();
        within(&self.name, MAX_NAME_CHARS) && within(&self.query, MAX_QUERY_CHARS)
    }
}

/// The key `binds` give a declaration as the store compares it, each bind tagged with its storage class.
pub(crate) fn binds_key(binds: &[connetto_core::messages::SqliteValue]) -> serde_json::Value {
    use connetto_core::messages::SqliteValue;
    use serde_json::Value;
    let tagged = |tag: &str, value: Value| {
        Value::Object(serde_json::Map::from_iter([(tag.to_owned(), value)]))
    };
    Value::Array(
        binds
            .iter()
            .map(|bind| match bind {
                SqliteValue::Null => Value::from("Null"),
                SqliteValue::Integer(value) => tagged("Integer", Value::from(*value)),
                SqliteValue::Real(value) => tagged("Real", Value::from(*value)),
                SqliteValue::Text(value) => tagged("Text", Value::from(value.as_str())),
                SqliteValue::Blob(bytes) => tagged("Blob", Value::from(bytes.as_slice())),
            })
            .collect(),
    )
}

/// Who registers a waking query, what they declared, and the tables it reads.
#[derive(Debug, Clone)]
pub struct Registrant {
    /// The session that registers it.
    pub owner: SessionId,
    /// What the owner declared.
    pub declaration: Declaration,
    /// The tables the engine reads to answer it under the owner's read rule, by the names the catalog stores.
    pub tables: Vec<String>,
}

/// The storage-side effect a receipt's operation carries beyond the engine's own record.
#[derive(Debug, Clone, Copy)]
pub enum ReceiptEffect<'a> {
    /// A [`DurableOperation::Source`] receipt records the commit it folded as the major's last.
    Source(PgCommit),
    /// A [`DurableOperation::Register`] receipt records the instance's registrant.
    Register(&'a Registrant),
    /// A [`DurableOperation::Acknowledge`] receipt.
    Acknowledge,
    /// A [`DurableOperation::Remove`] receipt retires the instance with this cause.
    Remove(Retirement),
    /// A [`DurableOperation::Follow`] receipt records the tables each instance it keeps reads under the followed RLS policies, by the names the catalog stores.
    Follow(&'a BTreeMap<u64, Vec<String>>),
}

/// The cause a receipt's refusal retires its instance with, as the followed RLS policies left it out.
const fn refused_cause(cause: &DurableRefusalCause) -> Retirement {
    match cause {
        DurableRefusalCause::Denied => Retirement::Denied,
        DurableRefusalCause::Operator(_) => Retirement::PoliciesChanged,
    }
}

/// One live instance of a declaration, as its owner's next operation finds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredInstance {
    /// The engine's instance id.
    pub instance: u64,
    /// The query it was declared with.
    pub query: String,
    /// What its part of an alert shows.
    pub alert: connetto_core::messages::DurableAlert,
}

/// An engine's published state as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredReceipt {
    /// The revision the next receipt compares against.
    pub revision: u64,
    /// The engine's boundary.
    pub at: PgCommitPosition,
    /// The engine's encoded state.
    pub checkpoint: Vec<u8>,
    /// The cluster, slot and authority the engine was built for.
    pub context: DurableContext,
}

/// What a boot finds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDurable {
    /// The current receipt, absent before the first install or after its loss.
    pub receipt: Option<StoredReceipt>,
    /// Whether any engine was ever installed over the major's commit row.
    pub first_receipt: bool,
}

/// One admitted instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredInstance {
    /// The engine's instance id.
    pub instance: u64,
    /// The session that registered it.
    pub owner: SessionId,
    /// Why it stopped, absent while live.
    pub retired: Option<Retirement>,
}

/// A failure of [`PgDurableStore`].
#[derive(Debug, thiserror::Error)]
pub enum DurableStoreError {
    /// The connection pool could not hand out a connection.
    #[error("durable store pool error: {0}")]
    Pool(String),
    /// A query failed.
    #[error(transparent)]
    Query(#[from] diesel::result::Error),
    /// Writing the major's commit row failed.
    #[error(transparent)]
    Oplog(#[from] PgOplogError),
    /// A receipt's operation or a failure's cause could not be encoded or decoded.
    #[error("durable codec error: {0}")]
    Codec(#[from] serde_json::Error),
    /// A revision, position or instance does not fit its BIGINT column.
    #[error("durable value {0} is out of BIGINT range")]
    Range(String),
    /// The stored revision is not the one the receipt replaces, so nothing was written.
    #[error("the stored durable revision is {stored:?}, the receipt expects {expected}")]
    Conflict {
        /// The revision the receipt replaces.
        expected: u64,
        /// The revision stored, absent without a receipt.
        stored: Option<u64>,
    },
    /// The effect passed does not belong to the receipt's operation.
    #[error("the storage effect does not match the receipt's operation")]
    Effect,
    /// An engine was installed before the major recorded a commit, which leaves no row to mark.
    #[error("the schema major has no commit row to mark the first receipt on")]
    NoCommit,
}

impl DurableStoreError {
    /// Whether a retry may succeed, the outcome of the failed write being unknown.
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Pool(_) => true,
            Self::Query(err) => matches!(diesel_failure(err), ReadFailure::Transient),
            Self::Oplog(err) => PgOplog::is_transient(err),
            Self::Codec(_)
            | Self::Range(_)
            | Self::Conflict { .. }
            | Self::Effect
            | Self::NoCommit => false,
        }
    }
}

fn bigint<T: TryInto<i64> + core::fmt::Display + Copy>(value: T) -> Result<i64, DurableStoreError> {
    value
        .try_into()
        .map_err(|_| DurableStoreError::Range(value.to_string()))
}

fn unsigned(value: i64) -> u64 {
    // Columns hold only values `bigint` wrote, which are non-negative.
    u64::try_from(value).unwrap_or(0)
}

/// `owner` as the layer's uuid columns store it.
fn owner_column(owner: SessionId) -> rosetta_uuid::Uuid {
    rosetta_uuid::Uuid::from(*owner.as_uuid())
}

/// The session a layer uuid column names.
fn session(owner: rosetta_uuid::Uuid) -> SessionId {
    SessionId::from_uuid(owner.into())
}

/// A boundary's commit position and transaction.
fn boundary_parts(at: PgCommitPosition) -> Result<(i64, i64), DurableStoreError> {
    Ok((bigint(at.commit_lsn().0)?, i64::from(at.xid().0)))
}

/// The position the commit row reads back as, so a receipt and its commit row compare equal.
fn boundary_from(commit_lsn: i64, xid: i64) -> PgCommitPosition {
    PgCommitPosition::at_commit(
        PgLsn(unsigned(commit_lsn)),
        PgXid(u32::try_from(xid).unwrap_or(0)),
    )
}

/// An unread change of a waking query no wake has reflected yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwedWake {
    /// The engine's instance id.
    pub instance: u64,
    /// The declaration's stable name.
    pub name: String,
    /// The query as the client wrote it.
    pub query: String,
    /// The query's binds, as stored.
    pub binds: serde_json::Value,
    /// What its part of an alert shows.
    pub alert: connetto_core::messages::DurableAlert,
    /// The newest change a wake sent now reflects.
    pub at: PgCommitPosition,
}

/// The durable engine's storage beside a [`PgOplog`] major.
#[derive(Clone)]
pub struct PgDurableStore {
    pool: Pool<AsyncPgConnection>,
    major: i64,
}

impl PgDurableStore {
    /// The store of the engine following schema `major`'s change log.
    #[must_use]
    pub fn new(pool: Pool<AsyncPgConnection>, major: u32) -> Self {
        Self {
            pool,
            major: i64::from(major),
        }
    }

    async fn connection(
        &self,
    ) -> Result<
        diesel_async::pooled_connection::bb8::PooledConnection<'_, AsyncPgConnection>,
        DurableStoreError,
    > {
        self.pool
            .get()
            .await
            .map_err(|err| DurableStoreError::Pool(err.to_string()))
    }

    /// The current receipt and the first-receipt marker.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or a read fails.
    pub async fn load(&self) -> Result<StoredDurable, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            let receipt = receipts::table
                .filter(receipts::major.eq(major))
                .select((
                    receipts::revision,
                    receipts::commit_lsn,
                    receipts::xid,
                    receipts::checkpoint,
                    receipts::source,
                    receipts::authority,
                ))
                .first::<(i64, i64, i64, Vec<u8>, Vec<u8>, Vec<u8>)>(conn)
                .await
                .optional()?
                .map(
                    |(revision, commit_lsn, xid, checkpoint, source, authority)| StoredReceipt {
                        revision: unsigned(revision),
                        at: boundary_from(commit_lsn, xid),
                        checkpoint,
                        context: DurableContext { source, authority },
                    },
                );
            let first_receipt = commits::table
                .filter(commits::major.eq(major))
                .select(commits::first_receipt)
                .first::<bool>(conn)
                .await
                .optional()?;
            Ok(StoredDurable {
                receipt,
                first_receipt: first_receipt.unwrap_or(false),
            })
        })
        .await
    }

    /// The stored revision alone, to settle a receipt whose outcome is unknown.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn revision(&self) -> Result<Option<u64>, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            stored_revision(conn, major).await
        })
        .await
    }

    /// The server's current WAL insert position, which every commit landing after this read lies at or past.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn wal_insert_position(&self) -> Result<PgLsn, DurableStoreError> {
        #[derive(QueryableByName)]
        struct InsertRow {
            #[diesel(sql_type = diesel::sql_types::BigInt)]
            lsn: i64,
        }
        let mut conn = self.connection().await?;
        let row: InsertRow =
            sql_query("SELECT (pg_current_wal_insert_lsn() - '0/0')::bigint AS lsn")
                .get_result(&mut conn)
                .await?;
        u64::try_from(row.lsn)
            .map(PgLsn)
            .map_err(|_| DurableStoreError::Range(row.lsn.to_string()))
    }

    /// Replace the stored engine with `receipt`, retiring every live instance with `cause` and dropping all evidence and failures, and set the first-receipt marker, answering the instances it retired with their owners.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError::NoCommit`] when the major has no commit row, otherwise when the pool or a write fails.
    pub async fn install(
        &self,
        receipt: &StoredReceipt,
        cause: Retirement,
    ) -> Result<Vec<(u64, SessionId)>, DurableStoreError> {
        let revision = bigint(receipt.revision)?;
        let (commit_lsn, xid) = boundary_parts(receipt.at)?;
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            let retired = retire_live(conn, major, cause).await?;
            let row = || {
                (
                    receipts::revision.eq(revision),
                    receipts::commit_lsn.eq(commit_lsn),
                    receipts::xid.eq(xid),
                    receipts::checkpoint.eq(&receipt.checkpoint),
                    receipts::operation.eq(None::<serde_json::Value>),
                    receipts::source.eq(&receipt.context.source),
                    receipts::authority.eq(&receipt.context.authority),
                )
            };
            diesel::insert_into(receipts::table)
                .values((receipts::major.eq(major), row()))
                .on_conflict(receipts::major)
                .do_update()
                .set(row())
                .execute(conn)
                .await?;
            let marked = diesel::update(commits::table.filter(commits::major.eq(major)))
                .set(commits::first_receipt.eq(true))
                .execute(conn)
                .await?;
            if marked == 0 {
                return Err(DurableStoreError::NoCommit);
            }
            Ok(retired)
        })
        .await
    }

    /// Persist `receipt` with `effect` in one transaction, when the stored revision is the one it replaces.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError::Conflict`] when the stored revision differs, writing nothing, [`DurableStoreError::Effect`] when `effect` does not match the operation, otherwise when the pool or a write fails.
    pub async fn persist(
        &self,
        receipt: &DurableReceipt,
        effect: ReceiptEffect<'_>,
    ) -> Result<(), DurableStoreError> {
        let expected = bigint(receipt.expected_revision)?;
        let revision = bigint(receipt.revision)?;
        let (commit_lsn, xid) = boundary_parts(receipt.at)?;
        let operation = serde_json::to_value(&receipt.operation)?;
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            let replaced = diesel::update(
                receipts::table
                    .filter(receipts::major.eq(major))
                    .filter(receipts::revision.eq(expected)),
            )
            .set((
                receipts::revision.eq(revision),
                receipts::commit_lsn.eq(commit_lsn),
                receipts::xid.eq(xid),
                receipts::checkpoint.eq(&receipt.checkpoint),
                receipts::operation.eq(Some(operation)),
            ))
            .execute(conn)
            .await?;
            if replaced == 0 {
                return Err(DurableStoreError::Conflict {
                    expected: receipt.expected_revision,
                    stored: stored_revision(conn, major).await?,
                });
            }
            for change in &receipt.changed {
                write_unread(conn, major, change.instance, change.at).await?;
            }
            for failure in &receipt.failures {
                write_failure(conn, major, failure).await?;
            }
            for refusal in &receipt.refused {
                retire(conn, major, refusal.instance, refused_cause(&refusal.cause)).await?;
            }
            match (&receipt.operation, effect) {
                (DurableOperation::Source, ReceiptEffect::Source(commit)) => {
                    write_commit(conn, major, commit).await?;
                }
                (DurableOperation::Register { instance }, ReceiptEffect::Register(registrant)) => {
                    let declaration = &registrant.declaration;
                    diesel::insert_into(instances::table)
                        .values((
                            instances::major.eq(major),
                            instances::instance.eq(bigint(*instance)?),
                            instances::owner.eq(owner_column(registrant.owner)),
                            instances::name.eq(&declaration.name),
                            instances::query.eq(&declaration.query),
                            instances::binds.eq(&declaration.binds),
                            instances::alert.eq(serde_json::to_value(&declaration.alert)?),
                            instances::tables.eq(&registrant.tables),
                        ))
                        .execute(conn)
                        .await?;
                }
                (
                    DurableOperation::Acknowledge { instance, unread },
                    ReceiptEffect::Acknowledge,
                ) => {
                    if let Some(at) = unread {
                        write_unread(conn, major, *instance, *at).await?;
                    } else {
                        diesel::delete(
                            unread::table
                                .filter(unread::major.eq(major))
                                .filter(unread::instance.eq(bigint(*instance)?)),
                        )
                        .execute(conn)
                        .await?;
                    }
                }
                (DurableOperation::Remove { instance }, ReceiptEffect::Remove(cause)) => {
                    retire(conn, major, *instance, cause).await?;
                }
                (DurableOperation::Follow, ReceiptEffect::Follow(read)) => {
                    write_tables(conn, major, read, receipt).await?;
                }
                _ => return Err(DurableStoreError::Effect),
            }
            Ok(())
        })
        .await
    }

    /// Retire each instance with its cause and drop its evidence and failure, for the instances a restore refused.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or a write fails.
    pub async fn retire(&self, refused: &[(u64, Retirement)]) -> Result<(), DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            for &(instance, cause) in refused {
                retire(conn, major, instance, cause).await?;
            }
            Ok(())
        })
        .await
    }

    /// Every instance the major's engines admitted, by id.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn instances(&self) -> Result<Vec<StoredInstance>, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        let rows = conn
            .transaction::<_, DurableStoreError, _>(async move |conn| {
                act_as(conn, ServiceRole::Log).await?;
                Ok(instances::table
                    .left_join(
                        retirements::table.on(retirements::major
                            .eq(instances::major)
                            .and(retirements::instance.eq(instances::instance))),
                    )
                    .filter(instances::major.eq(major))
                    .order(instances::instance)
                    .select((
                        instances::instance,
                        instances::owner,
                        retirements::cause.nullable(),
                    ))
                    .load::<(i64, rosetta_uuid::Uuid, Option<ConnettoRetirementCause>)>(conn)
                    .await?)
            })
            .await?;
        Ok(rows
            .into_iter()
            .map(|(instance, owner, cause)| StoredInstance {
                instance: unsigned(instance),
                owner: session(owner),
                retired: cause.map(Retirement::from),
            })
            .collect())
    }

    /// The owner of `instance` while it is live.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn owner(&self, instance: u64) -> Result<Option<SessionId>, DurableStoreError> {
        let instance = bigint(instance)?;
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            Ok(instances::table
                .filter(instances::major.eq(major))
                .filter(instances::instance.eq(instance))
                .filter(diesel::dsl::not(diesel::dsl::exists(
                    retirements::table
                        .filter(retirements::major.eq(instances::major))
                        .filter(retirements::instance.eq(instances::instance)),
                )))
                .select(instances::owner)
                .first::<rosetta_uuid::Uuid>(conn)
                .await
                .optional()?
                .map(session))
        })
        .await
    }

    /// The live instances among `instances`, each with its owner.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn owners(
        &self,
        instances: impl IntoIterator<Item = u64>,
    ) -> Result<Vec<(u64, SessionId)>, DurableStoreError> {
        let wanted = instances
            .into_iter()
            .map(bigint)
            .collect::<Result<Vec<_>, _>>()?;
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            Ok(instances::table
                .filter(instances::major.eq(major))
                .filter(instances::instance.eq_any(wanted))
                .filter(diesel::dsl::not(diesel::dsl::exists(
                    retirements::table
                        .filter(retirements::major.eq(instances::major))
                        .filter(retirements::instance.eq(instances::instance)),
                )))
                .select((instances::instance, instances::owner))
                .load::<(i64, rosetta_uuid::Uuid)>(conn)
                .await?
                .into_iter()
                .map(|(instance, owner)| (unsigned(instance), session(owner)))
                .collect())
        })
        .await
    }

    /// The live instances whose query reads one of `tables`, each with its owner.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn live_reading(
        &self,
        tables: &[String],
    ) -> Result<Vec<(u64, SessionId)>, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            Ok(instances::table
                .filter(instances::major.eq(major))
                .filter(diesel::dsl::not(diesel::dsl::exists(
                    retirements::table
                        .filter(retirements::major.eq(instances::major))
                        .filter(retirements::instance.eq(instances::instance)),
                )))
                .filter(instances::tables.overlaps_with(tables))
                .order(instances::instance)
                .select((instances::instance, instances::owner))
                .load::<(i64, rosetta_uuid::Uuid)>(conn)
                .await?
                .into_iter()
                .map(|(instance, owner)| (unsigned(instance), session(owner)))
                .collect())
        })
        .await
    }

    /// The id the next admitted instance takes, one past every id the major ever stored, retired ones included, so a stale caller never reaches a newer instance through a reused id.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn next_instance(&self) -> Result<u64, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        let highest = conn
            .transaction::<_, DurableStoreError, _>(async move |conn| {
                act_as(conn, ServiceRole::Log).await?;
                Ok(instances::table
                    .filter(instances::major.eq(major))
                    .select(diesel::dsl::max(instances::instance))
                    .first::<Option<i64>>(conn)
                    .await?)
            })
            .await?;
        // A stored id fits a BIGINT, so one past it fits a u64.
        Ok(highest.map_or(1, |highest| unsigned(highest) + 1))
    }

    /// The newest unacknowledged answer change of each instance that has one.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn unread(&self) -> Result<BTreeMap<u64, PgCommitPosition>, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            Ok(unread::table
                .filter(unread::major.eq(major))
                .select((unread::instance, unread::commit_lsn, unread::xid))
                .load::<(i64, i64, i64)>(conn)
                .await?
                .into_iter()
                .map(|(instance, commit_lsn, xid)| {
                    (unsigned(instance), boundary_from(commit_lsn, xid))
                })
                .collect())
        })
        .await
    }

    /// The newest unacknowledged answer change of `instance`, absent without one.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn unread_of(
        &self,
        instance: u64,
    ) -> Result<Option<PgCommitPosition>, DurableStoreError> {
        let instance = bigint(instance)?;
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            Ok(unread::table
                .filter(unread::major.eq(major))
                .filter(unread::instance.eq(instance))
                .select((unread::commit_lsn, unread::xid))
                .first::<(i64, i64)>(conn)
                .await
                .optional()?
                .map(|(commit_lsn, xid)| boundary_from(commit_lsn, xid)))
        })
        .await
    }

    /// The sessions holding an unread change no wake has reflected.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn owed_owners(&self) -> Result<Vec<SessionId>, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            Ok(instances::table
                .filter(instances::major.eq(major))
                .filter(diesel::dsl::exists(
                    unread::table
                        .filter(unread::major.eq(instances::major))
                        .filter(unread::instance.eq(instances::instance))
                        .filter(unreflected!()),
                ))
                .select(instances::owner)
                .distinct()
                .load::<rosetta_uuid::Uuid>(conn)
                .await?
                .into_iter()
                .map(session)
                .collect())
        })
        .await
    }

    /// The unread changes of `owner`'s instances no wake has reflected, by instance.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails, or a stored alert does not decode.
    pub async fn owed(&self, owner: SessionId) -> Result<Vec<OwedWake>, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            unread::table
                .inner_join(
                    instances::table.on(instances::major
                        .eq(unread::major)
                        .and(instances::instance.eq(unread::instance))),
                )
                .filter(unread::major.eq(major))
                .filter(instances::owner.eq(owner_column(owner)))
                .filter(unreflected!())
                .order(unread::instance)
                .select((
                    unread::instance,
                    instances::name,
                    instances::query,
                    instances::binds,
                    instances::alert,
                    unread::commit_lsn,
                    unread::xid,
                ))
                .load::<(
                    i64,
                    String,
                    String,
                    serde_json::Value,
                    serde_json::Value,
                    i64,
                    i64,
                )>(conn)
                .await?
                .into_iter()
                .map(|(instance, name, query, binds, alert, commit_lsn, xid)| {
                    Ok(OwedWake {
                        instance: unsigned(instance),
                        name,
                        query,
                        binds,
                        alert: serde_json::from_value(alert)?,
                        at: boundary_from(commit_lsn, xid),
                    })
                })
                .collect()
        })
        .await
    }

    /// Record that a wake reflected each instance's change at its position, never moving a mark back.
    ///
    /// An instance without an unread change any more gets no mark.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the write fails.
    pub async fn mark_notified(
        &self,
        reflected: impl IntoIterator<Item = (u64, PgCommitPosition)>,
    ) -> Result<(), DurableStoreError> {
        let marks = reflected
            .into_iter()
            .map(|(instance, at)| Ok((bigint(instance)?, boundary_parts(at)?)))
            .collect::<Result<Vec<_>, DurableStoreError>>()?;
        let major = self.major;
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            act_as(conn, ServiceRole::Log).await?;
            for (instance, (lsn, xid)) in marks {
                let mark = unread::table
                    .filter(unread::major.eq(major))
                    .filter(unread::instance.eq(instance))
                    .select((
                        unread::major,
                        unread::instance,
                        lsn.into_sql::<diesel::sql_types::BigInt>(),
                        xid.into_sql::<diesel::sql_types::BigInt>(),
                    ))
                    .for_key_share()
                    .insert_into(notified::table)
                    .into_columns((
                        notified::major,
                        notified::instance,
                        notified::notified_lsn,
                        notified::notified_xid,
                    ))
                    .on_conflict((notified::major, notified::instance))
                    .do_update()
                    .set((
                        notified::notified_lsn.eq(excluded(notified::notified_lsn)),
                        notified::notified_xid.eq(excluded(notified::notified_xid)),
                    ));
                // The upsert's condition is not reachable through `QueryDsl`.
                diesel::query_dsl::methods::FilterDsl::filter(
                    mark,
                    notified::notified_lsn
                        .lt(excluded(notified::notified_lsn))
                        .or(notified::notified_lsn
                            .eq(excluded(notified::notified_lsn))
                            .and(notified::notified_xid.lt(excluded(notified::notified_xid)))),
                )
                .execute(conn)
                .await?;
            }
            Ok(())
        })
        .await
    }

    /// The live instances `owner` holds of the declaration `name` with `binds`, newest first.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails, or a stored alert does not decode.
    pub async fn declared(
        &self,
        owner: SessionId,
        name: &str,
        binds: &serde_json::Value,
    ) -> Result<Vec<DeclaredInstance>, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        let rows = conn
            .transaction::<_, DurableStoreError, _>(async move |conn| {
                act_as(conn, ServiceRole::Log).await?;
                Ok(instances::table
                    .filter(instances::major.eq(major))
                    .filter(instances::owner.eq(owner_column(owner)))
                    .filter(instances::name.eq(name))
                    .filter(instances::binds.eq(binds))
                    .filter(diesel::dsl::not(diesel::dsl::exists(
                        retirements::table
                            .filter(retirements::major.eq(instances::major))
                            .filter(retirements::instance.eq(instances::instance)),
                    )))
                    .order(instances::instance.desc())
                    .select((instances::instance, instances::query, instances::alert))
                    .load::<(i64, String, serde_json::Value)>(conn)
                    .await?)
            })
            .await?;
        rows.into_iter()
            .map(|(instance, query, alert)| {
                Ok(DeclaredInstance {
                    instance: unsigned(instance),
                    query,
                    alert: serde_json::from_value(alert)?,
                })
            })
            .collect()
    }

    /// Why the newest retired instance `owner` held of the declaration `name` with `binds` retired, absent when it held none.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn latest_retirement(
        &self,
        owner: SessionId,
        name: &str,
        binds: &serde_json::Value,
    ) -> Result<Option<Retirement>, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        let cause = conn
            .transaction::<_, DurableStoreError, _>(async move |conn| {
                act_as(conn, ServiceRole::Log).await?;
                Ok(instances::table
                    .inner_join(
                        retirements::table.on(retirements::major
                            .eq(instances::major)
                            .and(retirements::instance.eq(instances::instance))),
                    )
                    .filter(instances::major.eq(major))
                    .filter(instances::owner.eq(owner_column(owner)))
                    .filter(instances::name.eq(name))
                    .filter(instances::binds.eq(binds))
                    .order(instances::instance.desc())
                    .select(retirements::cause)
                    .first::<ConnettoRetirementCause>(conn)
                    .await
                    .optional()?)
            })
            .await?;
        Ok(cause.map(Retirement::from))
    }

    /// How many live instances `owner` holds.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn live_count(&self, owner: SessionId) -> Result<u64, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        let count = conn
            .transaction::<_, DurableStoreError, _>(async move |conn| {
                act_as(conn, ServiceRole::Log).await?;
                Ok(instances::table
                    .filter(instances::major.eq(major))
                    .filter(instances::owner.eq(owner_column(owner)))
                    .filter(diesel::dsl::not(diesel::dsl::exists(
                        retirements::table
                            .filter(retirements::major.eq(instances::major))
                            .filter(retirements::instance.eq(instances::instance)),
                    )))
                    .count()
                    .get_result::<i64>(conn)
                    .await?)
            })
            .await?;
        Ok(unsigned(count))
    }

    /// The failure of each instance that has one, by id.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn failures(
        &self,
    ) -> Result<Vec<DurableFailure<PgCommitPosition>>, DurableStoreError> {
        let major = self.major;
        let mut conn = self.connection().await?;
        let rows = conn
            .transaction::<_, DurableStoreError, _>(async move |conn| {
                act_as(conn, ServiceRole::Log).await?;
                Ok(failures::table
                    .filter(failures::major.eq(major))
                    .order(failures::instance)
                    .select((
                        failures::instance,
                        failures::at_lsn,
                        failures::at_xid,
                        failures::last_valid_lsn,
                        failures::last_valid_xid,
                        failures::cause,
                    ))
                    .load::<(i64, i64, i64, i64, i64, serde_json::Value)>(conn)
                    .await?)
            })
            .await?;
        rows.into_iter()
            .map(
                |(instance, at_lsn, at_xid, last_valid_lsn, last_valid_xid, cause)| {
                    Ok(DurableFailure {
                        instance: unsigned(instance),
                        at: boundary_from(at_lsn, at_xid),
                        last_valid: boundary_from(last_valid_lsn, last_valid_xid),
                        cause: serde_json::from_value(cause)?,
                    })
                },
            )
            .collect()
    }
}

async fn stored_revision(
    conn: &mut AsyncPgConnection,
    major: i64,
) -> Result<Option<u64>, DurableStoreError> {
    Ok(receipts::table
        .filter(receipts::major.eq(major))
        .select(receipts::revision)
        .first::<i64>(conn)
        .await
        .optional()?
        .map(unsigned))
}

async fn write_unread(
    conn: &mut AsyncPgConnection,
    major: i64,
    instance: u64,
    at: PgCommitPosition,
) -> Result<(), DurableStoreError> {
    let (commit_lsn, xid) = boundary_parts(at)?;
    let at = (unread::commit_lsn.eq(commit_lsn), unread::xid.eq(xid));
    diesel::insert_into(unread::table)
        .values((
            unread::major.eq(major),
            unread::instance.eq(bigint(instance)?),
            at,
        ))
        .on_conflict((unread::major, unread::instance))
        .do_update()
        .set(at)
        .execute(conn)
        .await?;
    Ok(())
}

async fn write_failure(
    conn: &mut AsyncPgConnection,
    major: i64,
    failure: &DurableFailure<PgCommitPosition>,
) -> Result<(), DurableStoreError> {
    let (at_lsn, at_xid) = boundary_parts(failure.at)?;
    let (last_valid_lsn, last_valid_xid) = boundary_parts(failure.last_valid)?;
    let cause = serde_json::to_value(&failure.cause)?;
    diesel::insert_into(failures::table)
        .values((
            failures::major.eq(major),
            failures::instance.eq(bigint(failure.instance)?),
            failures::at_lsn.eq(at_lsn),
            failures::at_xid.eq(at_xid),
            failures::last_valid_lsn.eq(last_valid_lsn),
            failures::last_valid_xid.eq(last_valid_xid),
            failures::cause.eq(cause),
        ))
        .execute(conn)
        .await?;
    Ok(())
}

/// Drop the evidence and failure rows of `instance`, or of every instance when `None`.
async fn drop_evidence(
    conn: &mut AsyncPgConnection,
    major: i64,
    instance: Option<i64>,
) -> Result<(), DurableStoreError> {
    let mut unread_rows = diesel::delete(unread::table)
        .filter(unread::major.eq(major))
        .into_boxed();
    let mut failure_rows = diesel::delete(failures::table)
        .filter(failures::major.eq(major))
        .into_boxed();
    if let Some(instance) = instance {
        unread_rows = unread_rows.filter(unread::instance.eq(instance));
        failure_rows = failure_rows.filter(failures::instance.eq(instance));
    }
    unread_rows.execute(conn).await?;
    failure_rows.execute(conn).await?;
    Ok(())
}

/// Store the tables each instance `receipt` keeps reads, as `read` names them.
async fn write_tables(
    conn: &mut AsyncPgConnection,
    major: i64,
    read: &BTreeMap<u64, Vec<String>>,
    receipt: &DurableReceipt,
) -> Result<(), DurableStoreError> {
    for (&instance, tables) in read {
        if receipt
            .refused
            .iter()
            .any(|refusal| refusal.instance == instance)
        {
            continue;
        }
        diesel::update(
            instances::table
                .filter(instances::major.eq(major))
                .filter(instances::instance.eq(bigint(instance)?)),
        )
        .set(instances::tables.eq(tables))
        .execute(conn)
        .await?;
    }
    Ok(())
}

async fn retire(
    conn: &mut AsyncPgConnection,
    major: i64,
    instance: u64,
    cause: Retirement,
) -> Result<(), DurableStoreError> {
    let instance = bigint(instance)?;
    drop_evidence(conn, major, Some(instance)).await?;
    diesel::insert_into(retirements::table)
        .values(
            instances::table
                .filter(instances::major.eq(major))
                .filter(instances::instance.eq(instance))
                .select((
                    instances::major,
                    instances::instance,
                    ConnettoRetirementCause::from(cause).into_sql::<
                        connetto_schema_sync::public_connetto_retirement_cause::sql_types::ConnettoRetirementCause,
                    >(),
                )),
        )
        .into_columns((retirements::major, retirements::instance, retirements::cause))
        .on_conflict((retirements::major, retirements::instance))
        .do_nothing()
        .execute(conn)
        .await?;
    Ok(())
}

/// Retire every live instance with `cause`, answering each with its owner.
async fn retire_live(
    conn: &mut AsyncPgConnection,
    major: i64,
    cause: Retirement,
) -> Result<Vec<(u64, SessionId)>, DurableStoreError> {
    drop_evidence(conn, major, None).await?;
    let retired = diesel::insert_into(retirements::table)
        .values(
            instances::table
                .filter(instances::major.eq(major))
                .filter(diesel::dsl::not(diesel::dsl::exists(
                    retirements::table
                        .filter(retirements::major.eq(instances::major))
                        .filter(retirements::instance.eq(instances::instance)),
                )))
                .select((
                    instances::major,
                    instances::instance,
                    ConnettoRetirementCause::from(cause).into_sql::<
                        connetto_schema_sync::public_connetto_retirement_cause::sql_types::ConnettoRetirementCause,
                    >(),
                )),
        )
        .into_columns((retirements::major, retirements::instance, retirements::cause))
        .on_conflict((retirements::major, retirements::instance))
        .do_nothing()
        .returning(retirements::instance)
        .get_results::<i64>(conn)
        .await?;
    Ok(instances::table
        .filter(instances::major.eq(major))
        .filter(instances::instance.eq_any(retired))
        .select((instances::instance, instances::owner))
        .load::<(i64, rosetta_uuid::Uuid)>(conn)
        .await?
        .into_iter()
        .map(|(instance, owner)| (unsigned(instance), session(owner)))
        .collect())
}

/// [`DurableContext::authority`] of every engine, which only a change of authorization mechanism changes.
pub const AUTHORITY: &[u8] = b"postgresql-row-level-security";

/// The compiler a durable engine verifies and folds instances with.
pub type DurableCompiler = SubscriptionEngine<PgChangeEvent, DefaultIds>;

type Engine = DurableEngine<PgChangeEvent, DefaultIds>;

/// Whether an instance's owner may still hold it.
pub trait DurableOwners: Send + Sync {
    /// Whether `owner`'s session is unrevoked and within its idle and absolute deadlines.
    fn live(&self, owner: SessionId) -> BoxFuture<'_, Result<bool, AuthError>>;
}

impl<D: crate::schema::ConnettoSchema> DurableOwners for crate::authn::AuthService<D> {
    fn live(&self, owner: SessionId) -> BoxFuture<'_, Result<bool, AuthError>> {
        Box::pin(self.session_is_live(owner))
    }
}

/// What [`DurableHost::settle`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Settled {
    /// Neither a receipt nor the marker was stored, so an empty engine was installed.
    FirstBoot,
    /// The engine in memory is the stored one.
    Kept,
    /// The stored engine was restored.
    Restored {
        /// The instances retired because their owner is no longer live.
        denied: Vec<u64>,
        /// The instances retired because their operator no longer verifies.
        operator: Vec<u64>,
    },
    /// Every instance was retired with this cause and an empty engine installed.
    Replaced(Retirement),
}

/// What [`DurableHost::fold`] did with a commit.
#[derive(Debug)]
pub enum Folded {
    /// The commit's receipt persisted with the commit row and the engine published it.
    Receipt,
    /// The engine already holds the commit, so nothing was written.
    Duplicate,
    /// The engine could not fold the commit, so every instance was retired and a fresh engine folded it.
    Replaced(DurableError),
}

/// How one attempt to fold a commit ended.
enum Fold {
    Published,
    Duplicate,
    Failed(DurableError),
    Conflict,
}

/// Why the durable host failed, leaving the feed closed.
#[derive(Debug, thiserror::Error)]
pub enum DurableHostError {
    /// The store failed.
    #[error(transparent)]
    Store(#[from] DurableStoreError),
    /// The stored receipt does not restore, or a fresh engine cannot fold a commit.
    #[error("the durable engine failed: {0}")]
    Engine(#[from] DurableError),
    /// An owner's session could not be checked.
    #[error("the durable owners could not be checked: {0}")]
    Owners(#[source] AuthError),
    /// The commit row is marked as having had a receipt, and none is stored.
    #[error("the durable receipt is lost, since the commit row is marked as having had one")]
    LostReceipt,
    /// The stored receipt lies past the change log's last commit.
    #[error(
        "the durable receipt at {receipt:?} lies past the change log's last commit at {commit:?}"
    )]
    ReceiptAhead {
        /// The receipt's boundary.
        receipt: PgCommitPosition,
        /// The commit row's position.
        commit: PgCommitPosition,
    },
    /// A commit arrived before the engine was settled.
    #[error("the durable engine folded a commit before it was settled")]
    Unsettled,
}

/// Why a call on a [`DurableHost`] did not apply, persisting nothing.
#[derive(Debug, thiserror::Error)]
pub enum DurableCallError {
    /// No live instance has this id.
    #[error("no live waking query has instance id {0}")]
    Unknown(u64),
    /// The caller is not the instance's owner, or the owner's session is no longer live.
    #[error("the caller may not act on waking query {0}")]
    Denied(u64),
    /// The acknowledgement lies past the engine's boundary.
    #[error("the acknowledgement lies past the durable engine's boundary")]
    Future,
    /// The caller's session is no longer live, so it may not register a waking query.
    #[error("the caller's session is no longer live")]
    Expired,
    /// The engine refused the admission, as an unsupported query, inputs that do not match its dependencies or boundary, or state over the quota.
    #[error("the durable engine refused the waking query: {0}")]
    Refused(#[source] DurableError),
    /// Drift refused this table, which the waking query reads.
    #[error("the waking query reads the refused table {0}")]
    RefusedTable(String),
    /// Another engine published first or replaced the one the capture was taken for, so the waking query must be captured again.
    #[error("another durable engine published first, so the waking query must be captured again")]
    Superseded,
    /// The capture of the waking query's tables failed.
    #[error("the waking query's tables could not be captured: {0}")]
    Capture(#[source] CaptureError),
    /// The registration did not finish before its deadline, so nothing was admitted.
    #[error("the waking query was not admitted before its deadline")]
    TimedOut,
    /// No answer came before the deadline and its grace, so the registration's outcome is unknown.
    #[error("the registration of the waking query went unanswered")]
    Unanswered,
    /// The owner's session could not be checked.
    #[error("the durable owner could not be checked: {0}")]
    Owners(#[source] AuthError),
    /// No durable engine is hosted.
    #[error("this deployment hosts no durable engine")]
    Unhosted,
    /// The host failed.
    #[error(transparent)]
    Host(#[from] DurableHostError),
}

/// What a call asks of the engine.
#[derive(Clone, Copy)]
enum Call {
    Acknowledge(PgCommitPosition),
    Remove(Retirement),
}

/// The bytes of retained state a host holds each admitted instance to unless [`DurableHost::with_quota`] sets otherwise.
pub const DEFAULT_QUOTA: usize = 1 << 20;

/// How long a registration may take from its call to its admission unless [`DurableHost::with_capture_deadline`] sets otherwise.
pub const DEFAULT_CAPTURE_DEADLINE: core::time::Duration = core::time::Duration::from_secs(30);

/// How many live waking queries one session may hold unless [`DurableHost::with_instance_limit`] sets otherwise.
pub const DEFAULT_INSTANCE_LIMIT: u64 = 64;

/// The durable engine of one change log, settled against its store at every connect.
pub struct DurableHost {
    store: PgDurableStore,
    slot: String,
    owners: Arc<dyn DurableOwners>,
    engine: Option<Box<Engine>>,
    /// The context of the last settle, which a replacement engine is built for.
    context: Option<DurableContext>,
    /// The row events of the open transaction, in feed order.
    held: Vec<PgChangeEvent>,
    /// The last position of the open transaction the feed handled, held or passed.
    through: Option<PgCommitPosition>,
    /// Whether the last fold failed transiently, so its receipt may have landed.
    uncertain: bool,
    /// The bytes of retained state each admitted instance is held to.
    quota: usize,
    /// How long a registration may take from its call to its admission.
    capture_deadline: core::time::Duration,
    /// How many live waking queries one session may hold.
    instance_limit: u64,
    /// Counts the engines this host published from a settle, a restore or a replacement, so an admission prepared for an earlier one is refused.
    generation: u64,
    /// The instances a settle or a replacement retired with their owners and cause, until [`Self::take_retired`] hands them on.
    retired: Vec<(u64, SessionId, Retirement)>,
    /// The instances the last folds changed with their newest change, until [`Self::take_changed`] hands them on.
    changed: BTreeMap<u64, PgCommitPosition>,
    /// The tables whose RLS policies changed since the ones the published engine judges by, by the names the catalog stores.
    edited: BTreeSet<String>,
}

/// What [`DurableHost::follow`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Followed {
    /// The follow receipt persisted and the engine published it.
    Persisted,
    /// The engine is no longer of the generation the follow was armed for, or another engine published first and this host restored it, so the engine judges by the compiler's RLS policies already.
    Superseded,
    /// The followed RLS policies read these tables, which the rows handed in lack.
    Uncaptured(Vec<TableId>),
}

impl DurableHost {
    /// The host of the engine `store` keeps for the change feed of `slot`, checking owners through `owners`.
    #[must_use]
    pub fn new(
        store: PgDurableStore,
        slot: impl Into<String>,
        owners: Arc<dyn DurableOwners>,
    ) -> Self {
        Self {
            store,
            slot: slot.into(),
            owners,
            engine: None,
            context: None,
            held: Vec::new(),
            through: None,
            uncertain: false,
            quota: DEFAULT_QUOTA,
            capture_deadline: DEFAULT_CAPTURE_DEADLINE,
            instance_limit: DEFAULT_INSTANCE_LIMIT,
            generation: 0,
            retired: Vec::new(),
            changed: BTreeMap::new(),
            edited: BTreeSet::new(),
        }
    }

    /// Record that the RLS policies of `tables` changed since the ones the published engine judges by, so a restore refusing a waking query reading one retires it as [`Retirement::PoliciesChanged`].
    pub fn edited(&mut self, tables: impl IntoIterator<Item = String>) {
        self.edited.extend(tables);
    }

    /// Hold each instance this host admits to `bytes` of retained state.
    #[must_use]
    pub const fn with_quota(mut self, bytes: usize) -> Self {
        self.quota = bytes;
        self
    }

    /// Give each registration `deadline` from its call to its admission.
    #[must_use]
    pub const fn with_capture_deadline(mut self, deadline: core::time::Duration) -> Self {
        self.capture_deadline = deadline;
        self
    }

    /// How long a registration may take from its call to its admission.
    #[must_use]
    pub const fn capture_deadline(&self) -> core::time::Duration {
        self.capture_deadline
    }

    /// Let each session hold at most `limit` live waking queries.
    #[must_use]
    pub const fn with_instance_limit(mut self, limit: u64) -> Self {
        self.instance_limit = limit;
        self
    }

    /// How many live waking queries one session may hold.
    #[must_use]
    pub const fn instance_limit(&self) -> u64 {
        self.instance_limit
    }

    /// The engine generation an admission is prepared for, which every settle, restore or replacement advances.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The published engine, absent before the first settle.
    #[must_use]
    pub fn engine(&self) -> Option<&Engine> {
        self.engine.as_deref()
    }

    /// The store the engine persists to.
    #[must_use]
    pub const fn store(&self) -> &PgDurableStore {
        &self.store
    }

    /// Hand on the instances a settle or a replacement retired since the last call, each with its owner and cause, so their owners can be told.
    pub fn take_retired(&mut self) -> Vec<(u64, SessionId, Retirement)> {
        core::mem::take(&mut self.retired)
    }

    /// Hand on the instances the folds since the last call changed, each with its newest change, so their owners can be told.
    pub fn take_changed(&mut self) -> BTreeMap<u64, PgCommitPosition> {
        core::mem::take(&mut self.changed)
    }

    /// Hold `event`, a row event the live dispatch handled, for the commit that closes its transaction.
    pub fn hold(&mut self, event: PgChangeEvent) {
        self.through = Some(event.position());
        self.held.push(event);
    }

    /// Record that the feed handled the row event at `position` without holding it.
    pub const fn pass(&mut self, position: PgCommitPosition) {
        self.through = Some(position);
    }

    /// Whether the feed is inside a transaction, having handled a row event its commit has not closed.
    #[must_use]
    pub const fn inside_transaction(&self) -> bool {
        self.through.is_some()
    }

    /// Take the held events of the transaction a commit just closed, for a fold the registration defers.
    pub fn defer(&mut self) -> Vec<PgChangeEvent> {
        self.through = None;
        core::mem::take(&mut self.held)
    }

    /// Hold `events` again, a deferred transaction's, for the fold of its commit.
    pub fn resume_deferred(&mut self, events: Vec<PgChangeEvent>) {
        self.held = events;
    }

    /// The server's current WAL insert position, which every commit landing after this read lies at or past.
    ///
    /// The future borrows only the store, since the engine is not `Sync`.
    ///
    /// # Errors
    ///
    /// [`DurableHostError::Store`] when the read fails.
    pub fn wal_insert_position(
        &self,
    ) -> impl Future<Output = Result<PgLsn, DurableHostError>> + Send + '_ {
        let read = self.store.wal_insert_position();
        async move { Ok(read.await?) }
    }

    /// The tables the engine needs captured to admit `spec`.
    ///
    /// # Errors
    ///
    /// [`DurableCallError::Refused`] when the engine does not support `spec`, and [`DurableHostError::Unsettled`] before the first settle.
    pub fn dependencies(
        &self,
        spec: &SubscriptionRequest<DefaultIds, Pg18>,
    ) -> Result<Vec<TableId>, DurableCallError> {
        self.engine
            .as_deref()
            .ok_or(DurableHostError::Unsettled)?
            .dependencies(spec)
            .map_err(DurableCallError::Refused)
    }

    /// Whether `owner`'s session is live.
    ///
    /// The future borrows only the owners, since the engine is not `Sync`.
    ///
    /// # Errors
    ///
    /// [`DurableCallError::Owners`] when the session cannot be checked.
    pub fn live(
        &self,
        owner: SessionId,
    ) -> impl Future<Output = Result<bool, DurableCallError>> + Send + '_ {
        let live = self.owners.live(owner);
        async move { live.await.map_err(DurableCallError::Owners) }
    }

    /// Admit `spec` for `registrant` from `tables`, its dependencies' complete rows at the boundary of the engine of `generation`, persisting the `Register` receipt with the registrant before publishing it, and answer the instance's id.
    ///
    /// # Errors
    ///
    /// [`DurableCallError::Expired`] when the owner is no longer live, [`DurableCallError::Refused`] when the engine refuses the admission, [`DurableCallError::Superseded`] when the engine is no longer of `generation` or another engine published first, whose receipt this host then restores with the compiler `compiler` answers, otherwise when the owners, the store or the engine fail.
    pub async fn admit<F>(
        &mut self,
        registrant: &Registrant,
        spec: SubscriptionRequest<DefaultIds, Pg18>,
        tables: Vec<ReplayTable<Pg18>>,
        generation: u64,
        compiler: impl FnOnce() -> F,
    ) -> Result<u64, DurableCallError>
    where
        F: Future<Output = DurableCompiler>,
    {
        if generation != self.generation {
            return Err(DurableCallError::Superseded);
        }
        if !self.live(registrant.owner).await? {
            return Err(DurableCallError::Expired);
        }
        let instance = self
            .store
            .next_instance()
            .await
            .map_err(DurableHostError::from)?;
        let engine = self
            .engine
            .as_deref_mut()
            .ok_or(DurableHostError::Unsettled)?;
        let at = *engine.checkpoint_position();
        // The owner's liveness is the admission's authorization.
        let prepared =
            match engine.prepare_register(instance, spec, at, tables, self.quota, |_| Ok(())) {
                Ok(prepared) => prepared,
                Err(error @ (DurableError::State | DurableError::Codec(_))) => {
                    return Err(DurableHostError::Engine(error).into());
                }
                Err(error) => return Err(DurableCallError::Refused(error)),
            };
        match self
            .store
            .persist(prepared.commit(), ReceiptEffect::Register(registrant))
            .await
        {
            Ok(()) => {
                let Ok(()) = prepared.persist(|_| Ok::<_, core::convert::Infallible>(()));
                Ok(instance)
            }
            Err(DurableStoreError::Conflict { .. }) => {
                drop(prepared);
                self.recover(compiler().await).await?;
                Err(DurableCallError::Superseded)
            }
            Err(error) => Err(DurableHostError::Store(error).into()),
        }
    }

    /// The tables the engine needs captured at its boundary to follow `rules`.
    ///
    /// # Errors
    ///
    /// [`DurableHostError::Unsettled`] before the first settle, and [`DurableHostError::Engine`] for an inconsistent instance record.
    pub fn follow_dependencies(
        &mut self,
        rules: Arc<PgDieselDatabase>,
    ) -> Result<Vec<TableId>, DurableHostError> {
        let engine = self
            .engine
            .as_deref_mut()
            .ok_or(DurableHostError::Unsettled)?;
        Ok(engine.follow_access_rules(rules).dependencies()?)
    }

    /// `tables`, captured at the commit `at`, as their rows stood at the engine's boundary, given `events`, every event of the commits between the two in commit order.
    ///
    /// # Errors
    ///
    /// [`DurableHostError::Unsettled`] before the first settle, and [`DurableHostError::Engine`] when the events contradict the capture, truncate a captured table, or lie outside the commits after the boundary up to `at`.
    pub fn rewind(
        &self,
        tables: Vec<ReplayTable<Pg18>>,
        at: &PgCommitPosition,
        events: &[PgChangeEvent],
    ) -> Result<Vec<ReplayTable<Pg18>>, DurableHostError> {
        let engine = self.engine.as_deref().ok_or(DurableHostError::Unsettled)?;
        Ok(engine.rewind_capture(tables, at, events)?)
    }

    /// Follow `rules` from `tables`, the rows at the engine's boundary of each table [`Self::follow_dependencies`] names, persisting the follow receipt before publishing it.
    ///
    /// Each instance keeps its id and unread change. One whose owner is no longer live, or that the rules refuse, leaves with the receipt, queued for [`Self::take_retired`] when the rules refused it. `judge`, a compiler following `rules`, names the tables each kept instance reads, which the receipt stores. A revision conflict restores the stored receipt with the compiler `compiler` answers. A write that failed transiently is settled first by the next call.
    ///
    /// # Errors
    ///
    /// [`DurableHostError`] when the owners, the store or the engine fail, transiently when [`DurableStoreError::is_transient`] says so.
    pub async fn follow<F>(
        &mut self,
        rules: Arc<PgDieselDatabase>,
        tables: Vec<ReplayTable<Pg18>>,
        generation: u64,
        judge: DurableCompiler,
        compiler: impl FnOnce() -> F,
    ) -> Result<Followed, DurableHostError>
    where
        F: Future<Output = DurableCompiler>,
    {
        if generation != self.generation {
            return Ok(Followed::Superseded);
        }
        let owners = live_owners(&self.store, &*self.owners).await?;
        let engine = self
            .engine
            .as_deref_mut()
            .ok_or(DurableHostError::Unsettled)?;
        let mut follow = engine.follow_access_rules(rules);
        let named = follow.dependencies()?;
        let mut captured: BTreeMap<TableId, ReplayTable<Pg18>> = tables
            .into_iter()
            .map(|table| (table.table_id, table))
            .collect();
        let missing: Vec<TableId> = named
            .iter()
            .copied()
            .filter(|table| !captured.contains_key(table))
            .collect();
        if !missing.is_empty() {
            return Ok(Followed::Uncaptured(missing));
        }
        let tables = named
            .iter()
            .filter_map(|table| captured.remove(table))
            .collect();
        let catalog = judge.database();
        let mut read = BTreeMap::new();
        let prepared = follow.prepare(tables, |instance, request| {
            if !owners.get(&instance).is_some_and(|&(_, live)| live) {
                return Err(DurableAuthorizationError::Denied);
            }
            // A declaration the rules refuse reads nothing, and the receipt refuses it.
            if let Ok(dependencies) = judge.replay_dependencies(request) {
                read.insert(
                    instance,
                    dependencies
                        .into_iter()
                        .filter_map(|table| {
                            subql::catalog_helpers::table_name::<Pg18>(catalog, table)
                        })
                        .collect::<Vec<String>>(),
                );
            }
            Ok(())
        })?;
        let receipt = prepared.commit();
        let landed = self.uncertain
            && match self.store.revision().await? {
                Some(stored) if stored == receipt.revision => true,
                Some(stored) if stored == receipt.expected_revision => false,
                _ => {
                    drop(prepared);
                    self.uncertain = false;
                    self.recover(compiler().await).await?;
                    return Ok(Followed::Superseded);
                }
            };
        if !landed {
            match self
                .store
                .persist(receipt, ReceiptEffect::Follow(&read))
                .await
            {
                Ok(()) => {}
                Err(DurableStoreError::Conflict { .. }) => {
                    drop(prepared);
                    self.uncertain = false;
                    self.recover(compiler().await).await?;
                    return Ok(Followed::Superseded);
                }
                Err(error) => {
                    self.uncertain = error.is_transient();
                    return Err(error.into());
                }
            }
        }
        self.uncertain = false;
        let refused: Vec<(u64, SessionId, Retirement)> = receipt
            .refused
            .iter()
            .filter_map(|refusal| {
                let &(owner, _) = owners.get(&refusal.instance)?;
                Some((refusal.instance, owner, refused_cause(&refusal.cause)))
            })
            .filter(|&(_, _, cause)| cause == Retirement::PoliciesChanged)
            .collect();
        let Ok(()) = prepared.persist(|_| Ok::<_, core::convert::Infallible>(()));
        self.retired.extend(refused);
        self.edited.clear();
        self.generation += 1;
        Ok(Followed::Persisted)
    }

    /// Retire every instance with `cause` into a fresh engine built by `compiler` at the published boundary.
    ///
    /// # Errors
    ///
    /// [`DurableHostError`] when no settle ran, or the engine or the store fails.
    pub async fn replace_retiring(
        &mut self,
        compiler: DurableCompiler,
        cause: Retirement,
    ) -> Result<(), DurableHostError> {
        let (Some(engine), Some(context)) = (self.engine.as_ref(), self.context.clone()) else {
            return Err(DurableHostError::Unsettled);
        };
        let at = *engine.checkpoint_position();
        let fresh = Box::new(Engine::new(compiler, context.clone(), at)?);
        self.install(fresh, context, at, cause).await
    }

    /// Keep the held events only when the feed resumes right after the last position handled, since the source redelivers nothing before `resume`.
    pub fn resume_after(&mut self, resume: Option<PgCommitPosition>) {
        if self.through != resume {
            self.held.clear();
            self.through = None;
        }
    }

    /// Fold `commit` with the held events into the engine, persisting its receipt with the commit row before publishing it.
    ///
    /// A revision conflict restores the stored receipt and folds again. An engine that cannot fold the commit is replaced by a fresh one built by `compiler` at its boundary, every instance retired with [`Retirement::Engine`]. The held events are kept when this fails, and the fold after a transient failure first settles whether the failed write landed.
    ///
    /// # Errors
    ///
    /// [`DurableHostError::Store`] when the store fails, transiently when [`DurableStoreError::is_transient`] says so, otherwise when the stored receipt does not restore, a fresh engine cannot fold the commit, or no settle ran.
    pub async fn fold<F>(
        &mut self,
        commit: PgCommit,
        compiler: impl FnMut() -> F,
    ) -> Result<Folded, DurableHostError>
    where
        F: Future<Output = DurableCompiler>,
    {
        let events = core::mem::take(&mut self.held);
        let folded = self.fold_events(commit, &events, compiler).await;
        self.uncertain =
            matches!(&folded, Err(DurableHostError::Store(error)) if error.is_transient());
        if folded.is_ok() {
            self.through = None;
        } else {
            self.held = events;
        }
        folded
    }

    async fn fold_events<F>(
        &mut self,
        commit: PgCommit,
        events: &[PgChangeEvent],
        mut compiler: impl FnMut() -> F,
    ) -> Result<Folded, DurableHostError>
    where
        F: Future<Output = DurableCompiler>,
    {
        let mut replaced = None;
        loop {
            match self.attempt(commit, events).await? {
                Fold::Published => {
                    return Ok(replaced.map_or(Folded::Receipt, Folded::Replaced));
                }
                Fold::Duplicate => return Ok(Folded::Duplicate),
                Fold::Failed(error) if replaced.is_none() => {
                    self.replace_retiring(compiler().await, Retirement::Engine)
                        .await?;
                    replaced = Some(error);
                }
                Fold::Failed(error) => return Err(error.into()),
                Fold::Conflict => self.recover(compiler().await).await?,
            }
        }
    }

    /// Acknowledge the evidence of `instance` through `through` for its owner `caller`, persisting the receipt before publishing it.
    ///
    /// A revision conflict restores the stored receipt with a compiler from `compiler` and acknowledges again.
    ///
    /// # Errors
    ///
    /// [`DurableCallError`] when `caller` does not own the live instance or is no longer live, when `through` lies past the engine, or when the store or engine fails.
    pub async fn acknowledge<F>(
        &mut self,
        caller: SessionId,
        instance: u64,
        through: PgCommitPosition,
        compiler: impl FnMut() -> F,
    ) -> Result<(), DurableCallError>
    where
        F: Future<Output = DurableCompiler>,
    {
        authorize(&self.store, &*self.owners, caller, instance).await?;
        self.call(instance, Call::Acknowledge(through), compiler)
            .await
    }

    /// End `instance` for its owner `caller`, retiring it with `cause` in the receipt that drops it.
    ///
    /// # Errors
    ///
    /// [`DurableCallError`] when `caller` does not own the live instance or is no longer live, or when the store or engine fails.
    pub async fn remove<F>(
        &mut self,
        caller: SessionId,
        instance: u64,
        cause: Retirement,
        compiler: impl FnMut() -> F,
    ) -> Result<(), DurableCallError>
    where
        F: Future<Output = DurableCompiler>,
    {
        authorize(&self.store, &*self.owners, caller, instance).await?;
        self.call(instance, Call::Remove(cause), compiler).await
    }

    /// Retire with `cause` every live instance whose query reads one of `tables`, queuing each for [`Self::take_retired`].
    ///
    /// # Errors
    ///
    /// [`DurableHostError`] when the store or the engine fails, leaving the instances not yet retired live.
    pub async fn retire_reading<F>(
        &mut self,
        tables: &[String],
        cause: Retirement,
        mut compiler: impl FnMut() -> F,
    ) -> Result<(), DurableHostError>
    where
        F: Future<Output = DurableCompiler>,
    {
        for (instance, owner) in self.store.live_reading(tables).await? {
            match self
                .call(instance, Call::Remove(cause), &mut compiler)
                .await
            {
                Ok(()) => self.retired.push((instance, owner, cause)),
                Err(DurableCallError::Host(error)) => return Err(error),
                // A removal fails otherwise only for an instance the engine does not hold.
                Err(_) => return Err(DurableError::UnknownInstance(instance).into()),
            }
        }
        Ok(())
    }

    async fn call<F>(
        &mut self,
        instance: u64,
        call: Call,
        mut compiler: impl FnMut() -> F,
    ) -> Result<(), DurableCallError>
    where
        F: Future<Output = DurableCompiler>,
    {
        loop {
            let engine = self
                .engine
                .as_deref_mut()
                .ok_or(DurableHostError::Unsettled)?;
            let (prepared, effect) = match call {
                Call::Acknowledge(through) => (
                    engine.prepare_acknowledge(instance, &through, |_| Ok(())),
                    ReceiptEffect::Acknowledge,
                ),
                Call::Remove(cause) => (
                    engine.prepare_remove(instance, |_| Ok(())),
                    ReceiptEffect::Remove(cause),
                ),
            };
            let prepared = match prepared {
                Ok(prepared) => prepared,
                Err(DurableError::UnknownInstance(_)) => {
                    return Err(DurableCallError::Unknown(instance));
                }
                Err(DurableError::FutureAcknowledgement) => return Err(DurableCallError::Future),
                Err(error) => return Err(DurableHostError::Engine(error).into()),
            };
            match self.store.persist(prepared.commit(), effect).await {
                Ok(()) => {
                    let Ok(()) = prepared.persist(|_| Ok::<_, core::convert::Infallible>(()));
                    return Ok(());
                }
                Err(DurableStoreError::Conflict { .. }) => drop(prepared),
                Err(error) => return Err(DurableHostError::Store(error).into()),
            }
            self.recover(compiler().await).await?;
        }
    }

    /// Restore the stored receipt after another engine replaced the one this host published.
    async fn recover(&mut self, compiler: DurableCompiler) -> Result<(), DurableHostError> {
        let receipt = self
            .store
            .load()
            .await?
            .receipt
            .ok_or(DurableHostError::LostReceipt)?;
        self.restore(move || compiler, receipt).await?;
        Ok(())
    }

    /// Prepare `commit` and persist its receipt, publishing it once stored.
    async fn attempt(
        &mut self,
        commit: PgCommit,
        events: &[PgChangeEvent],
    ) -> Result<Fold, DurableHostError> {
        let (Some(engine), Some(context)) = (self.engine.as_deref_mut(), self.context.as_ref())
        else {
            return Err(DurableHostError::Unsettled);
        };
        let after = *engine.checkpoint_position();
        let prepared =
            match engine.prepare_transaction(&context.source, &after, commit.position(), events) {
                Ok(Some(prepared)) => prepared,
                Ok(None) => return Ok(Fold::Duplicate),
                // Only a corrupt engine is cured by a fresh one, which refuses an inconsistent commit the same way.
                Err(error @ (DurableError::State | DurableError::Codec(_))) => {
                    return Ok(Fold::Failed(error));
                }
                Err(error) => return Err(error.into()),
            };
        let receipt = prepared.commit();
        // A failed write may have landed, which the stored revision tells.
        let landed = self.uncertain
            && match self.store.revision().await? {
                Some(stored) if stored == receipt.revision => true,
                Some(stored) if stored == receipt.expected_revision => false,
                _ => return Ok(Fold::Conflict),
            };
        if !landed {
            match self
                .store
                .persist(receipt, ReceiptEffect::Source(commit))
                .await
            {
                Ok(()) => {}
                Err(DurableStoreError::Conflict { .. }) => return Ok(Fold::Conflict),
                Err(error) => return Err(error.into()),
            }
        }
        self.changed.extend(
            receipt
                .changed
                .iter()
                .map(|change| (change.instance, change.at)),
        );
        let Ok(()) = prepared.persist(|_| Ok::<_, core::convert::Infallible>(()));
        Ok(Fold::Published)
    }

    /// Settle the engine for the feed of cluster `system`, whose commit row stands at `at`, before the stream opens.
    ///
    /// `compiler` is called at most once, for an engine this settle builds.
    ///
    /// # Errors
    ///
    /// [`DurableHostError`] when the receipt is lost, past `at` or undecodable, when an owner cannot be checked, or when the store fails.
    pub async fn settle(
        &mut self,
        system: u64,
        at: PgCommitPosition,
        compiler: impl FnOnce() -> DurableCompiler,
    ) -> Result<Settled, DurableHostError> {
        let context = DurableContext {
            source: format!("{system}/{}", self.slot).into_bytes(),
            authority: AUTHORITY.to_vec(),
        };
        self.context = Some(context.clone());
        let stored = self.store.load().await?;
        let Some(receipt) = stored.receipt else {
            if stored.first_receipt {
                return Err(DurableHostError::LostReceipt);
            }
            let engine = Box::new(Engine::new(compiler(), context.clone(), at)?);
            self.install(engine, context, at, Retirement::Context)
                .await?;
            return Ok(Settled::FirstBoot);
        };
        let cause = if receipt.context == context {
            match receipt.at.cmp(&at) {
                core::cmp::Ordering::Less => Retirement::FeedGap,
                core::cmp::Ordering::Greater => {
                    return Err(DurableHostError::ReceiptAhead {
                        receipt: receipt.at,
                        commit: at,
                    });
                }
                core::cmp::Ordering::Equal => return self.restore(compiler, receipt).await,
            }
        } else {
            Retirement::Context
        };
        let engine = Box::new(Engine::new(compiler(), context.clone(), at)?);
        self.install(engine, context, at, cause).await?;
        Ok(Settled::Replaced(cause))
    }

    async fn install(
        &mut self,
        engine: Box<Engine>,
        context: DurableContext,
        at: PgCommitPosition,
        cause: Retirement,
    ) -> Result<(), DurableHostError> {
        let receipt = StoredReceipt {
            revision: engine.revision(),
            at,
            checkpoint: engine.checkpoint()?,
            context,
        };
        let retired = self.store.install(&receipt, cause).await?;
        self.retired.extend(
            retired
                .into_iter()
                .map(|(instance, owner)| (instance, owner, cause)),
        );
        self.engine = Some(engine);
        self.edited.clear();
        self.generation += 1;
        Ok(())
    }

    async fn restore(
        &mut self,
        compiler: impl FnOnce() -> DurableCompiler,
        receipt: StoredReceipt,
    ) -> Result<Settled, DurableHostError> {
        if self
            .engine
            .as_ref()
            .is_some_and(|engine| engine.revision() == receipt.revision)
        {
            return Ok(Settled::Kept);
        }
        let owners = live_owners(&self.store, &*self.owners).await?;
        let edited: Vec<String> = self.edited.iter().cloned().collect();
        let reading_edited: BTreeSet<u64> = if edited.is_empty() {
            BTreeSet::new()
        } else {
            self.store
                .live_reading(&edited)
                .await?
                .into_iter()
                .map(|(instance, _)| instance)
                .collect()
        };
        // Every stored instance's admission persisted its owner in the same transaction.
        let restored = Engine::restore(
            compiler(),
            receipt.context,
            receipt.revision,
            receipt.at,
            &receipt.checkpoint,
            |instance, _| match owners.get(&instance) {
                Some((_, true)) => Ok(()),
                _ => Err(DurableAuthorizationError::Denied),
            },
        )?;
        let engine = Box::new(restored.engine);
        let mut denied = Vec::new();
        let mut operator = Vec::new();
        let mut retirements = Vec::new();
        for refusal in restored.refused {
            // An instance retired earlier stays in the receipt until the next one drops it.
            let Some(&(owner, _)) = owners.get(&refusal.instance) else {
                continue;
            };
            match refusal.cause {
                DurableRefusalCause::Denied => {
                    denied.push(refusal.instance);
                    retirements.push((refusal.instance, Retirement::Denied));
                }
                DurableRefusalCause::Operator(error) => {
                    let cause = if reading_edited.contains(&refusal.instance) {
                        Retirement::PoliciesChanged
                    } else {
                        Retirement::Operator
                    };
                    tracing::warn!(
                        instance = refusal.instance,
                        %error,
                        cause = ?cause,
                        "a waking query no longer verifies under the current RLS policies, so it retires"
                    );
                    operator.push((refusal.instance, owner, cause));
                    retirements.push((refusal.instance, cause));
                }
            }
        }
        self.store.retire(&retirements).await?;
        self.retired.extend(operator.iter().copied());
        self.engine = Some(engine);
        self.edited.clear();
        self.generation += 1;
        Ok(Settled::Restored {
            denied,
            operator: operator
                .into_iter()
                .map(|(instance, ..)| instance)
                .collect(),
        })
    }
}

/// The owner of each live instance `store` holds, with whether `owners` finds its session live, read without the engine, which is not `Sync`.
async fn live_owners(
    store: &PgDurableStore,
    owners: &dyn DurableOwners,
) -> Result<BTreeMap<u64, (SessionId, bool)>, DurableHostError> {
    let mut live = BTreeMap::new();
    for instance in store.instances().await? {
        if instance.retired.is_none() {
            let session = owners
                .live(instance.owner)
                .await
                .map_err(DurableHostError::Owners)?;
            live.insert(instance.instance, (instance.owner, session));
        }
    }
    Ok(live)
}

/// Whether `caller` may act on `instance`, the live session owning it, read from `store` and `owners` alone, since the engine is not `Sync`.
async fn authorize(
    store: &PgDurableStore,
    owners: &dyn DurableOwners,
    caller: SessionId,
    instance: u64,
) -> Result<(), DurableCallError> {
    let owner = store
        .owner(instance)
        .await
        .map_err(DurableHostError::from)?
        .ok_or(DurableCallError::Unknown(instance))?;
    if owner != caller || !owners.live(owner).await.map_err(DurableCallError::Owners)? {
        return Err(DurableCallError::Denied(instance));
    }
    Ok(())
}

/// Why the rows of a waking query's tables could not be captured.
#[derive(Debug, thiserror::Error)]
pub enum CaptureError {
    /// The aligned capture failed before its copy.
    #[error(transparent)]
    Stream(#[from] PgStreamingError),
    /// The copy failed after the capture.
    #[error(transparent)]
    Copy(#[from] pg_walstream::ReplicationError),
    /// A table the engine depends on is not in the catalog.
    #[error(transparent)]
    Catalog(#[from] subql::CatalogError),
    /// A copied cell did not decode.
    #[error(transparent)]
    Value(#[from] subql::ValueError),
    /// The copy delivered a row of a table the capture did not ask for.
    #[error("the capture copied a row of {0}, a table it did not ask for")]
    Table(String),
    /// A table has more columns than a column id counts.
    #[error("table {0} has more columns than a column id counts")]
    Wide(TableId),
}

impl CaptureError {
    /// Whether capturing again may succeed, the replication connection or the copy having failed.
    #[must_use]
    pub const fn is_transient(&self) -> bool {
        matches!(self, Self::Stream(_) | Self::Copy(_))
    }
}

/// The complete rows of a waking query's tables at a capture's consistent point.
#[derive(Debug)]
pub struct Captured {
    /// The consistent point, which every commit of the feed lies before or at or past.
    pub boundary: PgLsn,
    /// Each table's rows, in the order the capture asked for them.
    pub tables: Vec<ReplayTable<Pg18>>,
}

/// A change feed whose reads stop at a commit position and that captures tables at a consistent point of its own server (R101).
pub trait AlignedFeed:
    BoundedCdcSource<Event = PgChangeEvent, Commit = PgCommit, Boundary = PgLsn>
{
    /// Capture `tables`, as `(schema, table)` names, at the consistent point of a new slot on the server the feed streams from.
    fn capture_aligned(
        &mut self,
        tables: &[(&str, &str)],
    ) -> impl Future<Output = Result<pg_walstream::AlignedSnapshot, PgStreamingError>> + Send + 'static;
}

impl AlignedFeed for subql::PgStreamingCdcSource {
    fn capture_aligned(
        &mut self,
        tables: &[(&str, &str)],
    ) -> impl Future<Output = Result<pg_walstream::AlignedSnapshot, PgStreamingError>> + Send + 'static
    {
        Self::capture_aligned(self, tables)
    }
}

impl AlignedFeed for crate::drift::GuardedSource {
    fn capture_aligned(
        &mut self,
        tables: &[(&str, &str)],
    ) -> impl Future<Output = Result<pg_walstream::AlignedSnapshot, PgStreamingError>> + Send + 'static
    {
        self.stream().capture_aligned(tables)
    }
}

/// The `(schema, table)` names the server stores `tables` under in `catalog`.
///
/// # Errors
///
/// [`CaptureError::Catalog`] for a table `catalog` does not know.
pub fn capture_names(
    catalog: &PgDieselDatabase,
    tables: &[TableId],
) -> Result<Vec<(String, String)>, CaptureError> {
    tables
        .iter()
        .map(|&table_id| {
            let table = usize::try_from(table_id)
                .ok()
                .and_then(|index| catalog.table_by_id(index))
                .ok_or(subql::CatalogError::UnknownTable(table_id))?;
            Ok((
                table
                    .stored_table_schema()
                    .map_or_else(|| "public".to_owned(), std::borrow::Cow::into_owned),
                table.stored_table_name().into_owned(),
            ))
        })
        .collect()
}

/// Copy every row `capture` yields into the replay tables of `tables`, each decoded against `catalog` as the live feed decodes an insert.
///
/// # Errors
///
/// [`CaptureError`] when the capture or its copy fails, a table is unknown, a cell does not decode, or a row belongs to no table asked for.
pub async fn read_capture(
    capture: impl Future<Output = Result<pg_walstream::AlignedSnapshot, PgStreamingError>>,
    catalog: &PgDieselDatabase,
    tables: &[TableId],
) -> Result<Captured, CaptureError> {
    let mut snapshot = capture.await?;
    let boundary = PgLsn(snapshot.consistent_point().value());
    let arity = tables
        .iter()
        .map(|&table_id| {
            let arity = subql::catalog_helpers::table_arity(catalog, table_id)?;
            u16::try_from(arity).map_err(|_| CaptureError::Wide(table_id))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut copied: Vec<ReplayTable<Pg18>> = tables
        .iter()
        .map(|&table_id| ReplayTable {
            table_id,
            rows: Vec::new(),
        })
        .collect();
    while let Some(row) = snapshot.next_row().await? {
        let relation = &row.relation;
        let change = pg_walstream::ChangeEvent::insert(
            Arc::clone(&relation.namespace),
            Arc::clone(&relation.relation_name),
            relation.relation_id,
            row.data,
            row.lsn,
        );
        // Decoding reads only the row image, so the position stands for the consistent point.
        let event = PgChangeEvent::new(change, PgCommitPosition::at_commit(boundary, PgXid(0)));
        let table_id = event.table_id(catalog);
        let index = tables
            .iter()
            .position(|&asked| asked == table_id)
            .ok_or_else(|| {
                CaptureError::Table(format!("{}.{}", relation.namespace, relation.relation_name))
            })?;
        let values = (0..arity[index])
            .map(|column| event.value_at(catalog, RowKind::New, column))
            .collect::<Result<Vec<_>, _>>()?;
        copied[index].rows.push(values);
    }
    snapshot.finish()?;
    Ok(Captured {
        boundary,
        tables: copied,
    })
}

#[cfg(test)]
mod tests {
    use super::{ConnettoRetirementCause, Retirement};

    /// Every cause an instance retires with reads back as itself from its stored column.
    #[test]
    fn every_retirement_cause_reads_back_from_its_column() {
        for cause in [
            Retirement::Context,
            Retirement::FeedGap,
            Retirement::Denied,
            Retirement::Operator,
            Retirement::Engine,
            Retirement::TableRefused,
            Retirement::PoliciesChanged,
            Retirement::Released,
            Retirement::Replaced,
            Retirement::Kept,
        ] {
            assert_eq!(
                Retirement::from(ConnettoRetirementCause::from(cause)),
                cause
            );
        }
    }
}
