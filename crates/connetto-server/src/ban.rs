//! Bans as connetto-schema core's platform user blocks.
//!
//! A ban is a `platform_user_blocks` row, read and written through core's
//! `authz.platform_user_block`, `authz.impose_platform_user_block` and
//! `authz.lift_platform_user_block` as `abuse_service`. Core's triggers revoke
//! every session of a user whose block is active and record `banned` and
//! `ban_lifted` in `account_events`.
//!
//! **A ban has no sweeper.** An expiry that passes stops applying immediately,
//! with nothing running, and its row stays until [`BanStore::lift`] clears it.
//! The `applies` verdict a read returns is judged against the database's clock
//! (chapter 21). A deployment wanting rows cleared promptly schedules its own
//! task calling the lift, which works identically on one server or ten.

use std::sync::Arc;
use std::time::Duration;

use connetto_core::SessionId;
use connetto_schema::platform_user_blocks;
use connetto_schema::platform_user_blocks_model::{
    GetPlatformUserBlockExpiresAt as _, GetPlatformUserBlockReason as _,
    GetPlatformUserBlockSessionId as _, PlatformUserBlock,
};
use diesel::pg::Pg;
use diesel::sql_types::{Bool, Interval, Nullable, Record, Text, Timestamptz};
use diesel::{OptionalExtension as _, QueryResult, Queryable};
use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _};
use rosetta_uuid::sql_types::Uuid as IdentifierSql;

pub use crate::authn::schema::Instant;
use crate::authn::schema::{identifier, instant, interval, model, session_id};
use crate::capability::{ServiceRole, act_as, reset_role};

/// A ban as stored, with the read's verdict on whether it still applies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ban {
    /// The session the banned behaviour happened on, absent for a block
    /// written without one.
    pub session: Option<SessionId>,
    /// Why the ban was imposed.
    pub reason: String,
    /// When it lapses. Absent is permanent.
    pub expires_at: Option<Instant>,
    /// Whether the database's clock is still within the ban's span.
    pub applies: bool,
}

/// A ban about to be written. The store stamps `expires_at` from the
/// database's clock, so this carries only the span.
#[derive(Debug, Clone)]
pub struct NewBan {
    /// Who is banned.
    pub user_id: rosetta_uuid::Uuid,
    /// The session the banned behaviour happened on.
    pub session: SessionId,
    /// Which threshold they crossed, nonempty and at most 255 characters.
    pub reason: String,
    /// The ban's span. Absent is permanent.
    pub ttl: Option<Duration>,
}

impl NewBan {
    /// A ban starting at the write, lasting `ttl` or forever when absent.
    ///
    /// A `ttl` too large for a PostgreSQL interval is stored as permanent.
    #[must_use]
    pub fn starting_now(
        user_id: rosetta_uuid::Uuid,
        session: SessionId,
        reason: impl Into<String>,
        ttl: Option<Duration>,
    ) -> Self {
        Self {
            user_id,
            session,
            reason: reason.into(),
            ttl,
        }
    }
}

/// The ban list could not be reached.
///
/// Every read of it fails closed. A ban must never lapse because a table was
/// briefly unreadable, and the handshake already cannot complete without the
/// database, so this adds no outage surface that is not there already.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct BanError(String);

impl BanError {
    /// Name a failure.
    #[must_use]
    pub fn new(detail: impl core::fmt::Display) -> Self {
        Self(detail.to_string())
    }

    /// What went wrong.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0
    }
}

impl From<diesel::result::Error> for BanError {
    fn from(error: diesel::result::Error) -> Self {
        Self::new(error)
    }
}

/// The answer to one ban-list operation.
pub type BanFuture<'a, T> =
    core::pin::Pin<Box<dyn core::future::Future<Output = Result<T, BanError>> + Send + 'a>>;

/// Reads and writes the identities a deployment is refusing, on the caller's
/// connection, so a login reads the ban inside its own transaction.
pub trait BanStore: Send + Sync + 'static {
    /// The ban on `user_id`, as stored, with the read's verdict on whether it
    /// still applies.
    fn check<'a>(
        &'a self,
        connection: &'a mut AsyncPgConnection,
        user_id: &'a rosetta_uuid::Uuid,
    ) -> BanFuture<'a, Option<Ban>>;

    /// Write `ban`, replacing whatever ban that identity already had.
    ///
    /// The Postgres store takes the account's lock first, the one a sign-in
    /// holds from before its ban read until it commits, and holds it until the
    /// caller's outermost transaction on `connection` ends. A ban landing
    /// during a sign-in therefore commits after it, and the session it created
    /// is live when the block ends the user's sessions.
    fn impose<'a>(
        &'a self,
        connection: &'a mut AsyncPgConnection,
        ban: NewBan,
    ) -> BanFuture<'a, ()>;

    /// Remove the ban on `user_id`, returning whether there was one.
    fn lift<'a>(
        &'a self,
        connection: &'a mut AsyncPgConnection,
        user_id: &'a rosetta_uuid::Uuid,
    ) -> BanFuture<'a, bool>;
}

const ACCOUNT_LOCK_SEED: i64 = 0x636f_6e6e_6574_746f;

/// Take the transaction-scoped lock on `user_id`'s account, which a sign-in
/// and a ban write both hold, so a ban landing mid-sign-in either commits
/// before it and refuses it, or waits for its commit.
///
/// # Errors
///
/// The statement's error when the lock cannot be taken.
pub(crate) async fn lock_account(
    connection: &mut AsyncPgConnection,
    user_id: &rosetta_uuid::Uuid,
) -> QueryResult<()> {
    diesel::select(advisory_xact_lock(hash_text_extended(
        user_id.to_string(),
        ACCOUNT_LOCK_SEED,
    )))
    .execute(connection)
    .await?;
    Ok(())
}

type BlockRow = <PlatformUserBlock as Queryable<platform_user_blocks::SqlType, Pg>>::Row;

#[diesel::expression::functions::declare_sql_function]
extern "SQL" {
    /// Insert or replace a user's platform block.
    #[sql_name = "authz.impose_platform_user_block"]
    fn impose_platform_user_block(
        target_user: IdentifierSql,
        expires: Nullable<Timestamptz>,
        block_reason: Text,
        block_session: Nullable<IdentifierSql>,
    );
    /// Remove a user's platform block, reporting whether one existed.
    #[sql_name = "authz.lift_platform_user_block"]
    fn lift_platform_user_block(target_user: IdentifierSql) -> Bool;
    /// Read a user's stored platform block.
    #[sql_name = "authz.platform_user_block"]
    fn platform_user_block(target_user: IdentifierSql) -> Record<platform_user_blocks::SqlType>;
    /// Add a span to a database timestamp, null for a null span.
    #[sql_name = "pg_catalog.timestamptz_pl_interval"]
    fn later_by(timestamp: Timestamptz, span: Nullable<Interval>) -> Nullable<Timestamptz>;
    /// Read the transaction's database time.
    #[sql_name = "now"]
    fn database_now() -> Timestamptz;
    /// Take a transaction-scoped advisory lock.
    #[sql_name = "pg_advisory_xact_lock"]
    fn advisory_xact_lock(key: diesel::sql_types::BigInt);
    /// Hash text to a 64-bit advisory key under a seed.
    #[sql_name = "hashtextextended"]
    fn hash_text_extended(
        value: Text,
        seed: diesel::sql_types::BigInt,
    ) -> diesel::sql_types::BigInt;
}

/// A [`BanStore`] over connetto-schema core's platform user blocks, called as
/// `abuse_service`.
#[must_use]
pub fn pg_ban_store() -> Arc<dyn BanStore> {
    Arc::new(CoreBanStore)
}

/// The [`BanStore`] over core's block service functions.
struct CoreBanStore;

/// Read `user_id`'s block as `abuse_service`, judging it against the
/// database's clock.
async fn block_of(
    connection: &mut AsyncPgConnection,
    user_id: &rosetta_uuid::Uuid,
) -> QueryResult<Option<Ban>> {
    act_as(connection, ServiceRole::Abuse).await?;
    let found = diesel::select((platform_user_block(*user_id), database_now()))
        .get_result::<(BlockRow, Instant)>(connection)
        .await
        .optional()?;
    reset_role(connection).await?;
    found
        .map(|(row, now)| {
            let block = model::<platform_user_blocks::SqlType, PlatformUserBlock>(row)?;
            let expires_at = block
                .expires_at()
                .map(|expires| instant(expires).map(Instant::from))
                .transpose()?;
            Ok(Ban {
                session: block.session_id().map(session_id),
                reason: block.reason().clone(),
                applies: expires_at.is_none_or(|expires| expires > now),
                expires_at,
            })
        })
        .transpose()
}

impl BanStore for CoreBanStore {
    fn check<'a>(
        &'a self,
        connection: &'a mut AsyncPgConnection,
        user_id: &'a rosetta_uuid::Uuid,
    ) -> BanFuture<'a, Option<Ban>> {
        Box::pin(async move {
            connection
                .transaction::<_, BanError, _>(async |connection| {
                    Ok(block_of(connection, user_id).await?)
                })
                .await
        })
    }

    fn impose<'a>(
        &'a self,
        connection: &'a mut AsyncPgConnection,
        ban: NewBan,
    ) -> BanFuture<'a, ()> {
        Box::pin(async move {
            let span = ban.ttl.and_then(|span| interval(span).ok());
            connection
                .transaction::<(), BanError, _>(async move |connection| {
                    lock_account(connection, &ban.user_id).await?;
                    act_as(connection, ServiceRole::Abuse).await?;
                    diesel::select(impose_platform_user_block(
                        ban.user_id,
                        later_by(database_now(), span),
                        ban.reason,
                        Some(identifier(ban.session)),
                    ))
                    .execute(connection)
                    .await?;
                    reset_role(connection).await?;
                    Ok(())
                })
                .await
        })
    }

    fn lift<'a>(
        &'a self,
        connection: &'a mut AsyncPgConnection,
        user_id: &'a rosetta_uuid::Uuid,
    ) -> BanFuture<'a, bool> {
        Box::pin(async move {
            connection
                .transaction::<_, BanError, _>(async |connection| {
                    act_as(connection, ServiceRole::Abuse).await?;
                    let lifted = diesel::select(lift_platform_user_block(*user_id))
                        .get_result::<bool>(connection)
                        .await?;
                    reset_role(connection).await?;
                    Ok(lifted)
                })
                .await
        })
    }
}
