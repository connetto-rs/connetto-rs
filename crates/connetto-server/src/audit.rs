//! Account events stored through the deployment's audit schema.
//!
//! Synchronization events use [`SyncStore`] and the `connetto_sync_events` layer table.

mod sync;
pub use sync::{SyncEvent, SyncHook, SyncOp, SyncStore, pg_sync_hook};

use connetto_core::SessionId;
use diesel::deserialize::{self, FromSql, FromSqlRow};
use diesel::expression::AsExpression;
use diesel::pg::{Pg, PgValue};
use diesel::serialize::{self, IsNull, Output, ToSql};
use diesel_async::AsyncPgConnection;
use diesel_async::methods::ExecuteDsl;
use diesel_async::pooled_connection::bb8::Pool;
use std::io::Write as _;
use subql::backend::{Postgres, Value};

/// The Postgres enum type backing the `op` column.
///
/// A deployment creates it beside the table. Naming it here is what lets the
/// column bind as its own type rather than as text.
pub const AUTH_OP_TYPE: &str = "connetto_auth_op";

/// The Postgres enum type marker for [`AuthOp`].
#[derive(diesel::SqlType, diesel::query_builder::QueryId)]
#[diesel(postgres_type(name = "connetto_auth_op"))]
pub struct AuthOpSql;

/// What changed about who can reach what.
///
/// **A login ending is three values rather than one.** Collapsed, the table
/// cannot tell an ordinary logout from a stolen credential, which is the most
/// valuable thing it reports, and the cause is known at the moment the row is
/// written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, AsExpression, FromSqlRow)]
#[diesel(sql_type = AuthOpSql)]
pub enum AuthOp {
    /// A sign-in created a session, the row naming the provider and issuer it
    /// came through.
    LoggedIn,
    /// The caller ended their own login through the logout endpoint.
    LoggedOut,
    /// The embedding application revoked the login itself.
    SessionRevoked,
    /// The person ended one of their sessions from their list of signed-in
    /// places.
    EndedByOwner,
    /// The person ended every one of their sessions.
    EndedAll,
    /// The person ended every one of their sessions but the current one.
    EndedOthers,
    /// A ban ended the session, one row per session of the banned identity
    /// beside the ban's own row.
    EndedByBan,
    /// The theft defence saw a rotated-out refresh token presented and killed
    /// the login.
    TokenReplayed,
    /// A share key was issued over one row.
    CapabilityMinted,
    /// A permission changed. Produced by the grant-change watcher (R7).
    PermissionChange,
    /// An identity was banned, on crossing an abuse threshold.
    Banned,
    /// A ban was lifted through [`BanStore::lift`](crate::ban::BanStore::lift),
    /// which is the only thing that produces this. An expiry that merely lapses
    /// leaves its row behind and no record.
    BanLifted,
}

impl AuthOp {
    /// The label this value carries in Postgres, and the one the enum type
    /// declares.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::LoggedIn => "logged_in",
            Self::LoggedOut => "logged_out",
            Self::SessionRevoked => "session_revoked",
            Self::EndedByOwner => "ended_by_owner",
            Self::EndedAll => "ended_all",
            Self::EndedOthers => "ended_others",
            Self::EndedByBan => "ended_by_ban",
            Self::TokenReplayed => "token_replayed",
            Self::CapabilityMinted => "capability_minted",
            Self::PermissionChange => "permission_change",
            Self::Banned => "banned",
            Self::BanLifted => "ban_lifted",
        }
    }
}

impl ToSql<AuthOpSql, Pg> for AuthOp {
    fn to_sql<'b>(&'b self, out: &mut Output<'b, '_, Pg>) -> serialize::Result {
        out.write_all(self.label().as_bytes())?;
        Ok(IsNull::No)
    }
}

impl FromSql<AuthOpSql, Pg> for AuthOp {
    fn from_sql(bytes: PgValue<'_>) -> deserialize::Result<Self> {
        match bytes.as_bytes() {
            b"logged_in" => Ok(Self::LoggedIn),
            b"logged_out" => Ok(Self::LoggedOut),
            b"session_revoked" => Ok(Self::SessionRevoked),
            b"ended_by_owner" => Ok(Self::EndedByOwner),
            b"ended_all" => Ok(Self::EndedAll),
            b"ended_others" => Ok(Self::EndedOthers),
            b"ended_by_ban" => Ok(Self::EndedByBan),
            b"token_replayed" => Ok(Self::TokenReplayed),
            b"capability_minted" => Ok(Self::CapabilityMinted),
            b"permission_change" => Ok(Self::PermissionChange),
            b"banned" => Ok(Self::Banned),
            b"ban_lifted" => Ok(Self::BanLifted),
            other => Err(format!(
                "unrecognised connetto_auth_op label {:?}",
                String::from_utf8_lossy(other)
            )
            .into()),
        }
    }
}

/// One thing that changed about who can reach what.
///
/// `at` is not carried: the column defaults to `now()`, so the database clock
/// decides rather than whichever process happened to emit.
#[derive(Debug, Clone)]
pub struct AuthEvent {
    /// The session the change concerns.
    pub session: Option<SessionId>,
    /// Who it concerns, absent when the caller has no identity.
    pub user_id: Option<rosetta_uuid::Uuid>,
    /// What changed.
    pub op: AuthOp,
    /// The table a share key names, absent for everything else.
    pub table_name: Option<String>,
    /// The row a share key names, as the typed key values connetto observed on
    /// it, absent for everything else.
    ///
    /// **Not encoded here, deliberately.** connetto does not know what type the
    /// application stores a row key as, and it is not connetto's to decide: it
    /// is almost always a distributed id such as a UUID. So the values travel
    /// as they were read and
    /// [`ConnettoAuditSchema::row_key`] maps them to the column.
    pub pk: Option<Vec<Value<Postgres>>>,
    /// The configured provider a sign-in came through, absent for everything
    /// else.
    pub provider: Option<String>,
    /// The issuer a sign-in's identity was verified from, absent for
    /// everything else.
    pub issuer: Option<String>,
    /// The key a share mint issued, as its grant row names it, absent for
    /// everything else.
    pub subject: Option<String>,
}

impl AuthEvent {
    /// An event naming no row, which is every kind except a share mint.
    #[must_use]
    pub const fn new(session: SessionId, user_id: Option<rosetta_uuid::Uuid>, op: AuthOp) -> Self {
        Self {
            session: Some(session),
            user_id,
            op,
            table_name: None,
            pk: None,
            provider: None,
            issuer: None,
            subject: None,
        }
    }

    /// Name the row this event concerns.
    #[must_use]
    pub fn about_row(mut self, table_name: impl Into<String>, pk: Vec<Value<Postgres>>) -> Self {
        self.table_name = Some(table_name.into());
        self.pk = Some(pk);
        self
    }

    /// Name the provider and issuer a sign-in came through, the shape a login
    /// row carries.
    #[must_use]
    pub fn about_login(mut self, provider: impl Into<String>, issuer: impl Into<String>) -> Self {
        self.provider = Some(provider.into());
        self.issuer = Some(issuer.into());
        self
    }

    /// Name the key a share mint issued, as the grant row the application
    /// writes names it.
    #[must_use]
    pub fn about_key(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
        self
    }
}

/// One share key a session minted, read back from its `capability_minted`
/// row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintedKey<RowKey> {
    /// The session that minted it.
    pub session: SessionId,
    /// The key, as the application's grant row names it.
    pub subject: String,
    /// The table of the shared row.
    pub table: String,
    /// The shared row's key, absent when the table stores no key for its
    /// shape.
    pub row: Option<RowKey>,
}

/// The deployment's audit catalog, insertion and authorized reads.
pub trait ConnettoAuditSchema: Send + Sync + 'static {
    /// The tables this member reads and writes, by name, which startup
    /// requires to exist (R98 decision 5).
    const TABLES: &'static [&'static str];

    /// The audit enum and table declarations used by the server catalog.
    const CATALOG_DDL: &'static str;

    /// The type this table stores a shared row's key as.
    type RowKey: core::fmt::Debug + Clone + Send + Sync + 'static;

    /// The whole `INSERT INTO auth_events ...` statement, laundered as one
    /// executable value, because the diesel trait solver cannot name an insert
    /// statement type generically.
    type Insert: ExecuteDsl<AsyncPgConnection> + Send;

    /// Map the key values connetto read off the row to the stored type.
    ///
    /// `None` when the shape does not fit, which writes no key rather than a
    /// wrong one. connetto reads a row's key as a list of typed values and
    /// cannot know which of them the application keys on, so this is where that
    /// knowledge lives.
    fn row_key(values: &[Value<Postgres>]) -> Option<Self::RowKey>;

    /// Build the insert for one event.
    fn audit_insert(event: AuthEvent) -> Self::Insert;

    /// The keys `sessions` minted, from their `capability_minted` rows.
    fn minted_by(
        conn: &mut AsyncPgConnection,
        sessions: Vec<SessionId>,
    ) -> crate::authn::schema::Statement<'_, Vec<MintedKey<Self::RowKey>>>;
}

/// Records one change to who can reach what.
///
/// Fired synchronously by the producer, so an implementation that writes to a
/// database must move the write onto a spawned task rather than blocking the
/// caller. `08-authorization.md` requires audit writing to stay off the
/// synchronous hot path, and [`pg_audit_hook`] is the ready-made implementation
/// that obeys it. Same shape and same wiring point as
/// [`SessionRevocationHook`](crate::authn::service::SessionRevocationHook),
/// which is why it is a callback rather than the schema trait itself: the trait
/// carries an associated statement type and so cannot be a trait object.
pub type AuditHook = std::sync::Arc<dyn Fn(AuthEvent) + Send + Sync>;

/// An [`AuditHook`] that appends through the deployment's audit table, `D`'s
/// [`Audit`] member, on the given pool.
///
/// The hook only queues the event, so the producer is never delayed, and one
/// writer task drains the queue, so the rows land in the order the hook
/// received them and the database clock stamps them in that order. Every
/// producer sharing the hook shares that order. The writer waits for a
/// connection rather than dropping a row it could not get one for, since a
/// later row would otherwise land ahead of it. An insert that fails is logged
/// and dropped rather than propagated: losing an audit row must not fail the
/// logout, revocation or mint that produced it, nor stall the rows behind it.
///
/// # Panics
///
/// When called outside a Tokio runtime, which the writer task runs on.
///
/// [`Audit`]: crate::schema::ConnettoSchema::Audit
pub fn pg_audit_hook<D>(pool: Pool<AsyncPgConnection>) -> AuditHook
where
    D: crate::schema::ConnettoSchema,
{
    let (queue, events) = tokio::sync::mpsc::unbounded_channel();
    // The writer's warnings carry the span the hook was made under, as every
    // task the server spawns for a caller does.
    tokio::spawn(tracing::Instrument::instrument(
        write_in_order::<D>(pool, events),
        tracing::Span::current(),
    ));
    std::sync::Arc::new(move |event: AuthEvent| {
        let op = event.op;
        if queue.send(event).is_err() {
            tracing::warn!(op = op.label(), "audit row dropped, the writer has stopped");
        }
    })
}

/// How long the writer waits before asking the pool again after it could not
/// hand out a connection.
const CONNECTION_RETRY: std::time::Duration = std::time::Duration::from_secs(1);

/// Drain `events` into the audit table one row at a time, in queue order,
/// until every hook feeding the queue is gone.
async fn write_in_order<D>(
    pool: Pool<AsyncPgConnection>,
    mut events: tokio::sync::mpsc::UnboundedReceiver<AuthEvent>,
) where
    D: crate::schema::ConnettoSchema,
{
    while let Some(event) = events.recv().await {
        let op = event.op;
        let mut conn = loop {
            match pool.get().await {
                Ok(conn) => break conn,
                Err(error) => {
                    tracing::warn!(%error, op = op.label(), "audit row waiting for a connection");
                    tokio::time::sleep(CONNECTION_RETRY).await;
                }
            }
        };
        if let Err(error) = ExecuteDsl::execute(D::Audit::audit_insert(event), &mut conn).await {
            tracing::warn!(%error, op = op.label(), "audit row dropped, insert failed");
        }
    }
}

/// An awaited audit row could not be written.
#[derive(Debug, thiserror::Error)]
pub enum AuditWriteError {
    /// No connection could be had from the audit pool.
    #[error("no connection for the audit row")]
    Connection(#[source] diesel_async::pooled_connection::bb8::RunError),
    /// The insert failed.
    #[error("the audit row could not be inserted")]
    Insert(#[source] diesel::result::Error),
}

/// Returns reference audit declarations or idempotent provisioning SQL.
#[macro_export]
macro_rules! connetto_audit_ddl {
    ($pk:literal) => {
        $crate::connetto_audit_ddl!(@ddl $pk, "", "", "", "")
    };
    (provision, $pk:literal) => {
        $crate::connetto_audit_ddl!(
            @ddl $pk,
            "DO $$ BEGIN ",
            " EXCEPTION WHEN duplicate_object THEN NULL; END $$;",
            "IF NOT EXISTS ",
            ""
        )
    };
    (@ddl $pk:literal, $before:literal, $after:literal, $guard:literal, $upgrade:literal) => {
        concat!(
            $before,
            "CREATE TYPE connetto_auth_op AS ENUM (",
            "'logged_in', 'logged_out', 'session_revoked', 'token_replayed', ",
            "'ended_by_owner', 'ended_all', 'ended_others', 'ended_by_ban', ",
            "'capability_minted', 'permission_change', 'banned', 'ban_lifted');",
            $after,
            $upgrade,
            " CREATE TABLE ", $guard, "auth_events (",
            "at TIMESTAMPTZ NOT NULL DEFAULT now(), ",
            "session UUID, ",
            "user_id UUID, ",
            "op connetto_auth_op NOT NULL, ",
            "table_name TEXT, ",
            "pk ", $pk, ", ",
            "subject TEXT, ",
            "provider TEXT, ",
            "issuer TEXT);"
        )
    };
}

/// Generate the audit table with the application's shared row key type.
///
/// A convenience default only: the table is the deployment's to define however
/// it likes, and [`ConnettoAuditSchema`] is the real contract, implementable by
/// hand against any table. The reference SQL, including the
/// `connetto_auth_op` enum this depends on, is in
/// `docs/architecture/08-authorization.md`.
///
/// The default `row_key` accepts a single-column UUID key, which is what a
/// distributed id almost always is, and writes no key for anything else rather
/// than a wrong one. A composite or non-UUID key implements the trait by hand.
///
/// Invoked at module scope, it emits the `auth_events` `diesel::table!` module,
/// an insertable row struct, and a unit struct `ConnettoAudit` implementing the
/// trait. The caller needs `diesel` in scope.
///
/// ```
/// connetto_server::connetto_audit_table!(
///     uuid::Uuid, diesel::sql_types::Uuid,
///     connetto_server::connetto_audit_ddl!("UUID"),
/// );
/// ```
#[doc(hidden)]
#[macro_export]
macro_rules! connetto_audit_table {
    ($pk:ty, $pk_sql:ty, $ddl:expr $(,)?) => {
        diesel::table! {
            /// The durable record of changes to who can reach what. Holds state
            /// changes only: denials go to structured logging.
            auth_events (at, op) {
                /// When it happened, defaulted by the column so one clock
                /// decides rather than whichever process emitted.
                at -> diesel::sql_types::Timestamptz,
                /// The session the account event concerns.
                session -> diesel::sql_types::Nullable<diesel::sql_types::Uuid>,
                /// Who it concerns, absent when the caller has no identity.
                user_id -> diesel::sql_types::Nullable<$crate::rosetta_uuid::sql_types::Uuid>,
                /// What changed, as a closed set both ends agree on.
                op -> $crate::audit::AuthOpSql,
                /// The table a share key names, absent for everything else.
                table_name -> diesel::sql_types::Nullable<diesel::sql_types::Text>,
                /// The row a share key names, absent for everything else.
                pk -> diesel::sql_types::Nullable<$pk_sql>,
                /// The key a share mint issued.
                subject -> diesel::sql_types::Nullable<diesel::sql_types::Text>,
                /// The configured provider a sign-in came through.
                provider -> diesel::sql_types::Nullable<diesel::sql_types::Text>,
                /// The issuer a sign-in's identity was verified from.
                issuer -> diesel::sql_types::Nullable<diesel::sql_types::Text>,
            }
        }

        /// Insertable audit row for [`ConnettoAudit`]. `at` is omitted so the
        /// column default decides, keeping one clock.
        #[derive(diesel::Insertable)]
        #[diesel(table_name = auth_events)]
        pub struct ConnettoNewAuthEvent {
            session: Option<$crate::SessionId>,
            user_id: Option<$crate::rosetta_uuid::Uuid>,
            op: $crate::audit::AuthOp,
            table_name: Option<String>,
            pk: Option<$pk>,
            provider: Option<String>,
            issuer: Option<String>,
            subject: Option<String>,
        }

        /// The default audit schema.
        #[derive(Debug, Clone, Copy, Default)]
        pub struct ConnettoAudit;

        impl $crate::audit::ConnettoAuditSchema for ConnettoAudit {
            const TABLES: &'static [&'static str] = &["auth_events"];
            const CATALOG_DDL: &'static str = $ddl;
            type RowKey = $pk;
            type Insert = diesel::query_builder::InsertStatement<
                auth_events::table,
                <ConnettoNewAuthEvent as diesel::Insertable<auth_events::table>>::Values,
            >;

            fn row_key(
                values: &[subql::backend::Value<subql::backend::Postgres>],
            ) -> Option<Self::RowKey> {
                match values {
                    [subql::backend::Value::Uuid(id)] => {
                        Some(<$pk>::from($crate::rosetta_uuid::Uuid::from(id.as_bytes())))
                    }
                    _ => None,
                }
            }

            fn audit_insert(event: $crate::audit::AuthEvent) -> Self::Insert {
                let pk = event.pk.as_deref().and_then(Self::row_key);
                diesel::insert_into(auth_events::table).values(ConnettoNewAuthEvent {
                    session: event.session,
                    user_id: event.user_id,
                    op: event.op,
                    table_name: event.table_name,
                    pk,
                    provider: event.provider,
                    issuer: event.issuer,
                    subject: event.subject,
                })
            }

            fn minted_by(
                conn: &mut diesel_async::AsyncPgConnection,
                sessions: Vec<$crate::SessionId>,
            ) -> $crate::authn::schema::Statement<'_, Vec<$crate::audit::MintedKey<Self::RowKey>>>
            {
                Box::pin(async move {
                    use diesel::BoolExpressionMethods as _;
                    use diesel::ExpressionMethods as _;
                    let rows: Vec<(
                        Option<$crate::SessionId>,
                        Option<String>,
                        Option<String>,
                        Option<$pk>,
                    )> = diesel_async::RunQueryDsl::load(
                        diesel::QueryDsl::select(
                            diesel::QueryDsl::filter(
                                auth_events::table,
                                auth_events::session.eq_any(sessions).and(
                                    auth_events::op.eq($crate::audit::AuthOp::CapabilityMinted),
                                ),
                            ),
                            (
                                auth_events::session,
                                auth_events::subject,
                                auth_events::table_name,
                                auth_events::pk,
                            ),
                        ),
                        conn,
                    )
                    .await?;
                    Ok(rows
                        .into_iter()
                        .filter_map(|(session, subject, table, row)| {
                            Some($crate::audit::MintedKey {
                                session: session?,
                                subject: subject?,
                                table: table?,
                                row,
                            })
                        })
                        .collect())
                })
            }
        }
    };
}
