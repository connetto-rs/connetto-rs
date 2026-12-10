//! The durable engine's receipts in the deployment's Postgres, the instances they hold, and the evidence and failures later steps read for catch-up and wakes (R101).
//!
//! Each change log keys its own rows, since each serves its own slot.

use std::collections::BTreeMap;
use std::sync::Arc;

use diesel::prelude::*;
use diesel::sql_types::Bool;
use diesel::{QueryableByName, sql_query};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};
use subql::{
    DefaultIds, DurableAuthorizationError, DurableCommit, DurableContext, DurableEngine,
    DurableError, DurableFailure, DurableOperation, DurableRefusalCause, ParserDB, PgChangeEvent,
    PgCommit, PgCommitPosition, PgLsn, PgXid, SubscriptionEngine,
};

use crate::SessionId;
use crate::authn::AuthError;
use crate::authn::provider::BoxFuture;
use crate::oplog::{Oplog, PgOplog, PgOplogError, write_commit};
use crate::reexec::{ReadFailure, diesel_failure};

/// Applied by the deployment's migration before the server first boots.
pub const DURABLE_DDL: &str = "\
CREATE TABLE IF NOT EXISTS connetto_durable_receipts (
    log TEXT PRIMARY KEY,
    revision BIGINT NOT NULL CHECK (revision >= 0),
    commit_lsn BIGINT NOT NULL,
    xid BIGINT NOT NULL,
    checkpoint BYTEA NOT NULL,
    operation JSONB,
    source BYTEA NOT NULL,
    authority BYTEA NOT NULL
);
CREATE TABLE IF NOT EXISTS connetto_durable_instances (
    log TEXT NOT NULL,
    instance BIGINT NOT NULL,
    owner UUID NOT NULL,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    retired_at TIMESTAMPTZ,
    retired_cause TEXT CHECK (retired_cause IN \
        ('context', 'feed_gap', 'denied', 'operator', 'engine', 'table_refused', 'released')),
    CHECK ((retired_at IS NULL) = (retired_cause IS NULL)),
    PRIMARY KEY (log, instance)
);
CREATE TABLE IF NOT EXISTS connetto_durable_unread (
    log TEXT NOT NULL,
    instance BIGINT NOT NULL,
    commit_lsn BIGINT NOT NULL,
    xid BIGINT NOT NULL,
    PRIMARY KEY (log, instance),
    FOREIGN KEY (log, instance) REFERENCES connetto_durable_instances (log, instance)
);
CREATE TABLE IF NOT EXISTS connetto_durable_failures (
    log TEXT NOT NULL,
    instance BIGINT NOT NULL,
    at_lsn BIGINT NOT NULL,
    at_xid BIGINT NOT NULL,
    last_valid_lsn BIGINT NOT NULL,
    last_valid_xid BIGINT NOT NULL,
    cause JSONB NOT NULL,
    PRIMARY KEY (log, instance),
    FOREIGN KEY (log, instance) REFERENCES connetto_durable_instances (log, instance)
);";

pub(crate) const DURABLE_TABLES: [&str; 4] = [
    "connetto_durable_receipts",
    "connetto_durable_instances",
    "connetto_durable_unread",
    "connetto_durable_failures",
];

diesel::table! {
    /// The current receipt of each change log's durable engine.
    connetto_durable_receipts (log) {
        /// The change log the engine follows.
        log -> Text,
        /// The revision the next receipt compares against.
        revision -> BigInt,
        /// The boundary's commit position.
        commit_lsn -> BigInt,
        /// The boundary's transaction, zero before a commit.
        xid -> BigInt,
        /// The engine's encoded state.
        checkpoint -> Binary,
        /// The operation the receipt persisted, absent for an installed engine.
        operation -> Nullable<Jsonb>,
        /// [`DurableContext::source`].
        source -> Binary,
        /// [`DurableContext::authority`].
        authority -> Binary,
    }
}

diesel::table! {
    /// Every instance an engine admitted, live or retired.
    connetto_durable_instances (log, instance) {
        /// The change log the engine follows.
        log -> Text,
        /// The engine's instance id.
        instance -> BigInt,
        /// The session that registered it.
        owner -> Uuid,
        /// When the engine admitted it.
        registered_at -> Timestamptz,
        /// When it was retired, absent while live.
        retired_at -> Nullable<Timestamptz>,
        /// [`Retirement::label`], absent while live.
        retired_cause -> Nullable<Text>,
    }
}

diesel::table! {
    /// The newest unacknowledged answer change of each live instance.
    connetto_durable_unread (log, instance) {
        /// The change log the engine follows.
        log -> Text,
        /// The engine's instance id.
        instance -> BigInt,
        /// The change's commit position.
        commit_lsn -> BigInt,
        /// The change's transaction.
        xid -> BigInt,
    }
}

diesel::table! {
    /// The failure of each live instance whose wake guarantee ended.
    connetto_durable_failures (log, instance) {
        /// The change log the engine follows.
        log -> Text,
        /// The engine's instance id.
        instance -> BigInt,
        /// The failing commit's position.
        at_lsn -> BigInt,
        /// The failing commit's transaction.
        at_xid -> BigInt,
        /// The last boundary the instance answered exactly, its commit position.
        last_valid_lsn -> BigInt,
        /// The last boundary the instance answered exactly, its transaction.
        last_valid_xid -> BigInt,
        /// Why the instance stopped, a [`subql::DurableFailureCause`].
        cause -> Jsonb,
    }
}

diesel::allow_tables_to_appear_in_same_query!(
    connetto_durable_receipts,
    connetto_durable_instances,
    connetto_durable_unread,
    connetto_durable_failures,
);

/// The receipt of the engine that durable admission or source progress published last.
pub type DurableReceipt = DurableCommit<DefaultIds, PgCommitPosition>;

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
    /// Its owner released it.
    Released,
}

impl Retirement {
    const ALL: [Self; 7] = [
        Self::Context,
        Self::FeedGap,
        Self::Denied,
        Self::Operator,
        Self::Engine,
        Self::TableRefused,
        Self::Released,
    ];

    /// The cause as `connetto_durable_instances.retired_cause` stores it.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Context => "context",
            Self::FeedGap => "feed_gap",
            Self::Denied => "denied",
            Self::Operator => "operator",
            Self::Engine => "engine",
            Self::TableRefused => "table_refused",
            Self::Released => "released",
        }
    }

    fn from_label(label: &str) -> Result<Self, DurableStoreError> {
        Self::ALL
            .into_iter()
            .find(|cause| cause.label() == label)
            .ok_or_else(|| DurableStoreError::Cause(label.to_owned()))
    }
}

/// The storage-side effect a receipt's operation carries beyond the engine's own record.
#[derive(Debug, Clone, Copy)]
pub enum ReceiptEffect {
    /// A [`DurableOperation::Source`] receipt records the commit it folded as the log's last.
    Source(PgCommit),
    /// A [`DurableOperation::Register`] receipt records the instance's owner.
    Register {
        /// The session that registered the instance.
        owner: SessionId,
    },
    /// A [`DurableOperation::Acknowledge`] receipt.
    Acknowledge,
    /// A [`DurableOperation::Remove`] receipt retires the instance with this cause.
    Remove(Retirement),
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
    /// Whether any engine was ever installed over the log's commit row.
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
    /// Writing the log's commit row failed.
    #[error(transparent)]
    Oplog(#[from] PgOplogError),
    /// A receipt's operation or a failure's cause could not be encoded or decoded.
    #[error("durable codec error: {0}")]
    Codec(#[from] serde_json::Error),
    /// A revision, position or instance does not fit its BIGINT column.
    #[error("durable value {0} is out of BIGINT range")]
    Range(String),
    /// A stored retirement cause is not one this server knows.
    #[error("unknown durable retirement cause {0:?}")]
    Cause(String),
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
    /// An engine was installed before the log recorded a commit, which leaves no row to mark.
    #[error("the change log has no commit row to mark the first receipt on")]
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
            | Self::Cause(_)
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

/// A boundary's commit position and transaction.
fn boundary_parts(at: PgCommitPosition) -> Result<(i64, i64), DurableStoreError> {
    Ok((bigint(at.commit_lsn().0)?, i64::from(at.xid().0)))
}

fn boundary_from(commit_lsn: i64, xid: i64) -> PgCommitPosition {
    let lsn = PgLsn(unsigned(commit_lsn));
    match u32::try_from(xid).unwrap_or(0) {
        0 => PgCommitPosition::before_commit(lsn),
        xid => PgCommitPosition::at_commit(lsn, PgXid(xid)),
    }
}

#[derive(QueryableByName)]
struct MarkerRow {
    #[diesel(sql_type = Bool)]
    first_receipt: bool,
}

/// The durable engine's storage beside a [`PgOplog`] change log.
pub struct PgDurableStore {
    pool: Pool<AsyncPgConnection>,
    log: String,
}

impl PgDurableStore {
    /// The store of the engine following the change log `log`.
    #[must_use]
    pub fn new(pool: Pool<AsyncPgConnection>, log: impl Into<String>) -> Self {
        Self {
            pool,
            log: log.into(),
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
        use connetto_durable_receipts::dsl as receipts;
        let mut conn = self.connection().await?;
        let receipt = receipts::connetto_durable_receipts
            .filter(receipts::log.eq(&self.log))
            .select((
                receipts::revision,
                receipts::commit_lsn,
                receipts::xid,
                receipts::checkpoint,
                receipts::source,
                receipts::authority,
            ))
            .first::<(i64, i64, i64, Vec<u8>, Vec<u8>, Vec<u8>)>(&mut conn)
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
        // The commit table is named after the configured log, which no `table!` can name.
        let marker: Vec<MarkerRow> = sql_query(format!(
            "SELECT first_receipt FROM {}",
            connetto_core::quote_ident(&PgOplog::commit_table(&self.log)),
        ))
        .load(&mut conn)
        .await?;
        Ok(StoredDurable {
            receipt,
            first_receipt: marker.first().is_some_and(|row| row.first_receipt),
        })
    }

    /// The stored revision alone, to settle a receipt whose outcome is unknown.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn revision(&self) -> Result<Option<u64>, DurableStoreError> {
        let mut conn = self.connection().await?;
        stored_revision(&mut conn, &self.log).await
    }

    /// Replace the stored engine with `receipt`, retiring every live instance with `cause` and dropping all evidence and failures, and set the first-receipt marker.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError::NoCommit`] when the log has no commit row, otherwise when the pool or a write fails.
    pub async fn install(
        &self,
        receipt: &StoredReceipt,
        cause: Retirement,
    ) -> Result<(), DurableStoreError> {
        use connetto_durable_receipts::dsl as receipts;
        let revision = bigint(receipt.revision)?;
        let (commit_lsn, xid) = boundary_parts(receipt.at)?;
        let log = self.log.as_str();
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            retire_live(conn, log, cause).await?;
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
            diesel::insert_into(receipts::connetto_durable_receipts)
                .values((receipts::log.eq(log), row()))
                .on_conflict(receipts::log)
                .do_update()
                .set(row())
                .execute(conn)
                .await?;
            // The commit table is named after the configured log, which no `table!` can name.
            let marked = sql_query(format!(
                "UPDATE {} SET first_receipt = TRUE",
                connetto_core::quote_ident(&PgOplog::commit_table(log)),
            ))
            .execute(conn)
            .await?;
            if marked == 0 {
                return Err(DurableStoreError::NoCommit);
            }
            Ok(())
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
        effect: ReceiptEffect,
    ) -> Result<(), DurableStoreError> {
        use connetto_durable_receipts::dsl as receipts;
        let expected = bigint(receipt.expected_revision)?;
        let revision = bigint(receipt.revision)?;
        let (commit_lsn, xid) = boundary_parts(receipt.at)?;
        let operation = serde_json::to_value(&receipt.operation)?;
        let log = self.log.as_str();
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            let replaced = diesel::update(
                receipts::connetto_durable_receipts
                    .filter(receipts::log.eq(log))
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
                    stored: stored_revision(conn, log).await?,
                });
            }
            for change in &receipt.changed {
                write_unread(conn, log, change.instance, change.at).await?;
            }
            for failure in &receipt.failures {
                write_failure(conn, log, failure).await?;
            }
            match (&receipt.operation, effect) {
                (DurableOperation::Source, ReceiptEffect::Source(commit)) => {
                    write_commit(conn, log, commit).await?;
                }
                (DurableOperation::Register { instance }, ReceiptEffect::Register { owner }) => {
                    use connetto_durable_instances::dsl as instances;
                    diesel::insert_into(instances::connetto_durable_instances)
                        .values((
                            instances::log.eq(log),
                            instances::instance.eq(bigint(*instance)?),
                            instances::owner.eq(owner),
                        ))
                        .execute(conn)
                        .await?;
                }
                (
                    DurableOperation::Acknowledge { instance, unread },
                    ReceiptEffect::Acknowledge,
                ) => {
                    if let Some(at) = unread {
                        write_unread(conn, log, *instance, *at).await?;
                    } else {
                        use connetto_durable_unread::dsl as unread;
                        diesel::delete(
                            unread::connetto_durable_unread
                                .filter(unread::log.eq(log))
                                .filter(unread::instance.eq(bigint(*instance)?)),
                        )
                        .execute(conn)
                        .await?;
                    }
                }
                (DurableOperation::Remove { instance }, ReceiptEffect::Remove(cause)) => {
                    retire(conn, log, *instance, cause).await?;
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
        let log = self.log.as_str();
        let mut conn = self.connection().await?;
        conn.transaction::<_, DurableStoreError, _>(async move |conn| {
            for &(instance, cause) in refused {
                retire(conn, log, instance, cause).await?;
            }
            Ok(())
        })
        .await
    }

    /// Every instance the log's engines admitted, by id.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails, or a stored cause is unknown.
    pub async fn instances(&self) -> Result<Vec<StoredInstance>, DurableStoreError> {
        use connetto_durable_instances::dsl as instances;
        let mut conn = self.connection().await?;
        instances::connetto_durable_instances
            .filter(instances::log.eq(&self.log))
            .order(instances::instance)
            .select((
                instances::instance,
                instances::owner,
                instances::retired_cause,
            ))
            .load::<(i64, SessionId, Option<String>)>(&mut conn)
            .await?
            .into_iter()
            .map(|(instance, owner, cause)| {
                Ok(StoredInstance {
                    instance: unsigned(instance),
                    owner,
                    retired: cause.as_deref().map(Retirement::from_label).transpose()?,
                })
            })
            .collect()
    }

    /// The owner of `instance` while it is live.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn owner(&self, instance: u64) -> Result<Option<SessionId>, DurableStoreError> {
        use connetto_durable_instances::dsl as instances;
        let instance = bigint(instance)?;
        let mut conn = self.connection().await?;
        Ok(instances::connetto_durable_instances
            .filter(instances::log.eq(&self.log))
            .filter(instances::instance.eq(instance))
            .filter(instances::retired_at.is_null())
            .select(instances::owner)
            .first::<SessionId>(&mut conn)
            .await
            .optional()?)
    }

    /// The newest unacknowledged answer change of each instance that has one.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn unread(&self) -> Result<BTreeMap<u64, PgCommitPosition>, DurableStoreError> {
        use connetto_durable_unread::dsl as unread;
        let mut conn = self.connection().await?;
        Ok(unread::connetto_durable_unread
            .filter(unread::log.eq(&self.log))
            .select((unread::instance, unread::commit_lsn, unread::xid))
            .load::<(i64, i64, i64)>(&mut conn)
            .await?
            .into_iter()
            .map(|(instance, commit_lsn, xid)| (unsigned(instance), boundary_from(commit_lsn, xid)))
            .collect())
    }

    /// The failure of each instance that has one, by id.
    ///
    /// # Errors
    ///
    /// [`DurableStoreError`] when the pool or the read fails.
    pub async fn failures(
        &self,
    ) -> Result<Vec<DurableFailure<PgCommitPosition>>, DurableStoreError> {
        use connetto_durable_failures::dsl as failures;
        let mut conn = self.connection().await?;
        failures::connetto_durable_failures
            .filter(failures::log.eq(&self.log))
            .order(failures::instance)
            .select((
                failures::instance,
                failures::at_lsn,
                failures::at_xid,
                failures::last_valid_lsn,
                failures::last_valid_xid,
                failures::cause,
            ))
            .load::<(i64, i64, i64, i64, i64, serde_json::Value)>(&mut conn)
            .await?
            .into_iter()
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
    log: &str,
) -> Result<Option<u64>, DurableStoreError> {
    use connetto_durable_receipts::dsl as receipts;
    Ok(receipts::connetto_durable_receipts
        .filter(receipts::log.eq(log))
        .select(receipts::revision)
        .first::<i64>(conn)
        .await
        .optional()?
        .map(unsigned))
}

async fn write_unread(
    conn: &mut AsyncPgConnection,
    log: &str,
    instance: u64,
    at: PgCommitPosition,
) -> Result<(), DurableStoreError> {
    use connetto_durable_unread::dsl as unread;
    let (commit_lsn, xid) = boundary_parts(at)?;
    let at = (unread::commit_lsn.eq(commit_lsn), unread::xid.eq(xid));
    diesel::insert_into(unread::connetto_durable_unread)
        .values((
            unread::log.eq(log),
            unread::instance.eq(bigint(instance)?),
            at,
        ))
        .on_conflict((unread::log, unread::instance))
        .do_update()
        .set(at)
        .execute(conn)
        .await?;
    Ok(())
}

async fn write_failure(
    conn: &mut AsyncPgConnection,
    log: &str,
    failure: &DurableFailure<PgCommitPosition>,
) -> Result<(), DurableStoreError> {
    use connetto_durable_failures::dsl as failures;
    let (at_lsn, at_xid) = boundary_parts(failure.at)?;
    let (last_valid_lsn, last_valid_xid) = boundary_parts(failure.last_valid)?;
    let cause = serde_json::to_value(&failure.cause)?;
    diesel::insert_into(failures::connetto_durable_failures)
        .values((
            failures::log.eq(log),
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
    log: &str,
    instance: Option<i64>,
) -> Result<(), DurableStoreError> {
    use connetto_durable_failures::dsl as failures;
    use connetto_durable_unread::dsl as unread;
    let mut unread_rows = diesel::delete(unread::connetto_durable_unread)
        .filter(unread::log.eq(log))
        .into_boxed();
    let mut failure_rows = diesel::delete(failures::connetto_durable_failures)
        .filter(failures::log.eq(log))
        .into_boxed();
    if let Some(instance) = instance {
        unread_rows = unread_rows.filter(unread::instance.eq(instance));
        failure_rows = failure_rows.filter(failures::instance.eq(instance));
    }
    unread_rows.execute(conn).await?;
    failure_rows.execute(conn).await?;
    Ok(())
}

async fn retire(
    conn: &mut AsyncPgConnection,
    log: &str,
    instance: u64,
    cause: Retirement,
) -> Result<(), DurableStoreError> {
    use connetto_durable_instances::dsl as instances;
    let instance = bigint(instance)?;
    drop_evidence(conn, log, Some(instance)).await?;
    diesel::update(
        instances::connetto_durable_instances
            .filter(instances::log.eq(log))
            .filter(instances::instance.eq(instance))
            .filter(instances::retired_at.is_null()),
    )
    .set((
        instances::retired_at.eq(diesel::dsl::now),
        instances::retired_cause.eq(cause.label()),
    ))
    .execute(conn)
    .await?;
    Ok(())
}

async fn retire_live(
    conn: &mut AsyncPgConnection,
    log: &str,
    cause: Retirement,
) -> Result<(), DurableStoreError> {
    use connetto_durable_instances::dsl as instances;
    drop_evidence(conn, log, None).await?;
    diesel::update(
        instances::connetto_durable_instances
            .filter(instances::log.eq(log))
            .filter(instances::retired_at.is_null()),
    )
    .set((
        instances::retired_at.eq(diesel::dsl::now),
        instances::retired_cause.eq(cause.label()),
    ))
    .execute(conn)
    .await?;
    Ok(())
}

/// [`DurableContext::authority`] of every engine, which only a change of authorization mechanism changes.
pub const AUTHORITY: &[u8] = b"postgresql-row-level-security";

/// The compiler a durable engine verifies and folds instances with.
pub type DurableCompiler = SubscriptionEngine<PgChangeEvent, DefaultIds, ParserDB>;

type Engine = DurableEngine<PgChangeEvent, DefaultIds, ParserDB>;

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
        /// The instances whose operator no longer verifies, held for re-admission.
        readmit: Vec<u64>,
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

/// Why [`DurableHost::acknowledge`] or [`DurableHost::remove`] did not apply, persisting nothing.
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
    Remove,
}

/// The durable engine of one change log, settled against its store at every connect.
pub struct DurableHost {
    store: PgDurableStore,
    slot: String,
    owners: Arc<dyn DurableOwners>,
    engine: Option<Box<Engine>>,
    /// The context of the last settle, which a replacement engine is built for.
    context: Option<DurableContext>,
    readmit: BTreeMap<u64, SessionId>,
    /// The row events of the open transaction, in feed order.
    held: Vec<PgChangeEvent>,
    /// The last position of the open transaction the feed handled, held or passed.
    through: Option<PgCommitPosition>,
    /// Whether the last fold failed transiently, so its receipt may have landed.
    uncertain: bool,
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
            readmit: BTreeMap::new(),
            held: Vec::new(),
            through: None,
            uncertain: false,
        }
    }

    /// The published engine, absent before the first settle.
    #[must_use]
    pub fn engine(&self) -> Option<&Engine> {
        self.engine.as_deref()
    }

    /// The instances whose operator no longer verifies, by owner, which stay live in the store until re-admitted or retired.
    #[must_use]
    pub const fn readmissions(&self) -> &BTreeMap<u64, SessionId> {
        &self.readmit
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
                    self.replace(compiler().await).await?;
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
        self.authorize(caller, instance).await?;
        self.call(instance, Call::Acknowledge(through), compiler)
            .await
    }

    /// Remove `instance` for its owner `caller`, retiring it with [`Retirement::Released`] in the receipt that drops it, or alone while it is held for re-admission.
    ///
    /// # Errors
    ///
    /// [`DurableCallError`] when `caller` does not own the live instance or is no longer live, or when the store or engine fails.
    pub async fn remove<F>(
        &mut self,
        caller: SessionId,
        instance: u64,
        compiler: impl FnMut() -> F,
    ) -> Result<(), DurableCallError>
    where
        F: Future<Output = DurableCompiler>,
    {
        self.authorize(caller, instance).await?;
        if self.readmit.contains_key(&instance) {
            self.store
                .retire(&[(instance, Retirement::Released)])
                .await
                .map_err(DurableHostError::from)?;
            self.readmit.remove(&instance);
            return Ok(());
        }
        self.call(instance, Call::Remove, compiler).await
    }

    async fn authorize(&self, caller: SessionId, instance: u64) -> Result<(), DurableCallError> {
        let owner = self
            .store
            .owner(instance)
            .await
            .map_err(DurableHostError::from)?
            .ok_or(DurableCallError::Unknown(instance))?;
        if owner != caller
            || !self
                .owners
                .live(owner)
                .await
                .map_err(DurableCallError::Owners)?
        {
            return Err(DurableCallError::Denied(instance));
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
                Call::Remove => (
                    engine.prepare_remove(instance, |_| Ok(())),
                    ReceiptEffect::Remove(Retirement::Released),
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

    /// Retire every instance into a fresh engine at the published boundary.
    async fn replace(&mut self, compiler: DurableCompiler) -> Result<(), DurableHostError> {
        let (Some(engine), Some(context)) = (self.engine.as_ref(), self.context.clone()) else {
            return Err(DurableHostError::Unsettled);
        };
        let at = *engine.checkpoint_position();
        let fresh = Box::new(Engine::new(compiler, context.clone(), at)?);
        self.install(fresh, context, at, Retirement::Engine).await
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
        let landed = if self.uncertain {
            match self.store.revision().await? {
                Some(stored) if stored == receipt.revision => true,
                Some(stored) if stored == receipt.expected_revision => false,
                _ => return Ok(Fold::Conflict),
            }
        } else {
            false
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
        self.store.install(&receipt, cause).await?;
        self.engine = Some(engine);
        self.readmit.clear();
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
        let mut owners = BTreeMap::new();
        for instance in self.store.instances().await? {
            if instance.retired.is_none() {
                let live = self
                    .owners
                    .live(instance.owner)
                    .await
                    .map_err(DurableHostError::Owners)?;
                owners.insert(instance.instance, (instance.owner, live));
            }
        }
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
        let mut denied = Vec::new();
        self.readmit.clear();
        let engine = Box::new(restored.engine);
        for refusal in restored.refused {
            // An instance retired earlier stays in the receipt until the next one drops it.
            let Some(&(owner, _)) = owners.get(&refusal.instance) else {
                continue;
            };
            match refusal.cause {
                DurableRefusalCause::Denied => denied.push(refusal.instance),
                DurableRefusalCause::Operator(_) => {
                    self.readmit.insert(refusal.instance, owner);
                }
            }
        }
        let retirements: Vec<_> = denied
            .iter()
            .map(|&instance| (instance, Retirement::Denied))
            .collect();
        self.store.retire(&retirements).await?;
        self.engine = Some(engine);
        Ok(Settled::Restored {
            denied,
            readmit: self.readmit.keys().copied().collect(),
        })
    }
}
