//! Core account service calls and session records.

use std::pin::Pin;
use std::time::{Duration, SystemTime};

use connetto_core::SessionId;
use connetto_schema::authz_account_operation::AccountOperation;
use connetto_schema::authz_account_operation::sql_types::AccountOperation as SessionEndSql;
use connetto_schema::authz_login_refresh::sql_types::LoginRefresh as RefreshSql;
use connetto_schema::login_sessions_model::{
    GetLoginSessionCreatedAt as _, GetLoginSessionIssuer as _, GetLoginSessionProvider as _,
    GetLoginSessionRefreshedAt as _, GetLoginSessionUserId as _, GetLoginSessionVerifiedEmail as _,
    LoginSession,
};
use connetto_schema::{login_provider_tokens, login_sessions};
use diesel::pg::{Pg, data_types::PgInterval};
use diesel::prelude::*;
use diesel::sql_types::{Binary, Bool, Interval, Nullable, Record, Text, Timestamptz};
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use rosetta_uuid::sql_types::Uuid as IdentifierSql;

/// The timestamp type used at PostgreSQL expression boundaries.
pub type Instant = chrono::DateTime<chrono::Utc>;

/// The account operation core records for a session ended with `cause`.
pub(super) const fn session_end(cause: super::hooks::EndCause) -> AccountOperation {
    use super::hooks::EndCause;
    match cause {
        EndCause::LoggedOut => AccountOperation::LoggedOut,
        EndCause::TokenReplayed => AccountOperation::TokenReplayed,
        EndCause::EndedByOwner => AccountOperation::EndedByOwner,
        EndCause::EndedOthers => AccountOperation::EndedOthers,
        EndCause::EndedAll => AccountOperation::EndedAll,
        EndCause::Banned => AccountOperation::EndedByBan,
        EndCause::Revoked | EndCause::Erased | EndCause::DatabaseRestored => {
            AccountOperation::SessionRevoked
        }
    }
}

/// An asynchronous statement on a borrowed connection.
pub type Statement<'connection, Value> =
    Pin<Box<dyn Future<Output = QueryResult<Value>> + Send + 'connection>>;

/// The origin and refresh history of a login session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    /// The session identifier.
    pub session_id: SessionId,
    /// The account that owns the session.
    pub user_id: rosetta_uuid::Uuid,
    /// The configured login provider.
    pub provider: String,
    /// The verified issuer.
    pub issuer: String,
    /// When the session began.
    pub created_at: SystemTime,
    /// When the session last refreshed.
    pub refreshed_at: Option<SystemTime>,
    /// The email the login's provider verified, `None` when it gave none.
    pub verified_email: Option<String>,
}

pub(super) type SessionRow = <LoginSession as Queryable<login_sessions::SqlType, Pg>>::Row;
pub(super) type ProviderRow =
    <connetto_schema::LoginProviderToken as Queryable<login_provider_tokens::SqlType, Pg>>::Row;

#[diesel::expression::functions::declare_sql_function]
extern "SQL" {
    /// Create a session after checking its account.
    #[sql_name = "authz.create_login_session"]
    #[expect(
        clippy::too_many_arguments,
        reason = "core's function takes every column of the new session as its own parameter"
    )]
    fn create_login_session(
        target_session: IdentifierSql,
        target_user: IdentifierSql,
        refresh_hash: Binary,
        idle_until: Timestamptz,
        absolute_until: Timestamptz,
        login_provider: Text,
        login_issuer: Text,
        login_email: Nullable<Text>,
    );
    /// Read a session through the account service.
    #[sql_name = "authz.login_session"]
    fn login_session(target_session: IdentifierSql) -> Record<login_sessions::SqlType>;
    /// List an account's live sessions.
    #[sql_name = "authz.login_sessions_of"]
    fn login_sessions_of(target_user: IdentifierSql) -> Record<login_sessions::SqlType>;
    /// Rotate a refresh secret and report its outcome.
    #[sql_name = "authz.refresh_login_session"]
    fn refresh_login_session(
        target_session: IdentifierSql,
        expected_hash: Binary,
        next_hash: Binary,
        idle_until: Timestamptz,
    ) -> RefreshSql;
    /// Revoke one session, record `cause` as its account event and erase its
    /// provider tokens.
    #[sql_name = "authz.revoke_login_session"]
    fn revoke_login_session(target_session: IdentifierSql, cause: SessionEndSql) -> Bool;
    /// Revoke an account's sessions except the exemption, recording `cause`
    /// as the account event of each.
    #[sql_name = "authz.revoke_login_sessions"]
    fn revoke_login_sessions(
        target_user: IdentifierSql,
        cause: SessionEndSql,
        except_session: Nullable<IdentifierSql>,
    ) -> IdentifierSql;
    /// Revoke every session and erase all provider tokens.
    #[sql_name = "authz.revoke_every_login_session"]
    fn revoke_every_login_session() -> Record<(IdentifierSql, IdentifierSql)>;
    /// Store the provider credentials for a live session.
    #[sql_name = "authz.store_provider_tokens"]
    fn store_provider_tokens(
        target_session: IdentifierSql,
        token_issuer: Text,
        access_value: Text,
        refresh_value: Nullable<Text>,
        expires: Nullable<Timestamptz>,
    );
    /// Read a session's provider credentials.
    #[sql_name = "authz.provider_tokens"]
    fn provider_tokens(target_session: IdentifierSql) -> Record<login_provider_tokens::SqlType>;
    /// Erase a session's provider credentials.
    #[sql_name = "authz.delete_provider_tokens"]
    fn delete_provider_tokens(target_session: IdentifierSql);
    /// Check liveness while holding the session lock until transaction end.
    #[sql_name = "authz.lock_login_session"]
    fn lock_login_session(target_session: IdentifierSql) -> Bool;
    /// Add a duration to a database timestamp.
    #[sql_name = "pg_catalog.timestamptz_pl_interval"]
    fn deadline(timestamp: Timestamptz, duration: Interval) -> Timestamptz;
    /// Read the transaction's database time.
    #[sql_name = "now"]
    fn database_now() -> Timestamptz;
}

/// Decode a service function's composite row with its generated model.
pub(crate) fn model<Sql, Model: Queryable<Sql, Pg>>(row: Model::Row) -> QueryResult<Model> {
    Model::build(row).map_err(diesel::result::Error::DeserializationError)
}

/// Convert a stored timestamp to the public clock type.
pub(crate) fn instant(value: rosetta_utc::TimestampUTC) -> QueryResult<SystemTime> {
    SystemTime::try_from(*value.as_ref())
        .map_err(|error| diesel::result::Error::DeserializationError(Box::new(error)))
}

/// Convert a duration to a PostgreSQL interval.
pub(crate) fn interval(duration: Duration) -> QueryResult<PgInterval> {
    Ok(PgInterval {
        microseconds: i64::try_from(duration.as_micros())
            .map_err(|error| diesel::result::Error::SerializationError(Box::new(error)))?,
        days: 0,
        months: 0,
    })
}

/// Convert a wire session identifier to the core identifier.
pub(crate) fn identifier(session: SessionId) -> rosetta_uuid::Uuid {
    rosetta_uuid::Uuid::from(*session.as_uuid())
}

/// Convert a core session identifier to its wire type.
pub(crate) fn session_id(identifier: rosetta_uuid::Uuid) -> SessionId {
    SessionId::from_uuid(uuid::Uuid::from_bytes(*identifier.as_bytes()))
}

/// Read one session using its generated model.
pub(super) async fn session(
    connection: &mut AsyncPgConnection,
    session: SessionId,
) -> QueryResult<Option<LoginSession>> {
    diesel::select(login_session(identifier(session)))
        .get_result::<SessionRow>(connection)
        .await
        .optional()?
        .map(model::<login_sessions::SqlType, LoginSession>)
        .transpose()
}

/// Convert a stored session to its public record.
pub(super) fn record(session: &LoginSession) -> QueryResult<SessionRecord> {
    Ok(SessionRecord {
        session_id: session_id(*session.id()),
        user_id: *session.user_id(),
        provider: session.provider().clone(),
        issuer: session.issuer().clone(),
        created_at: instant(*session.created_at())?,
        refreshed_at: session.refreshed_at().map(instant).transpose()?,
        verified_email: session.verified_email().clone(),
    })
}
