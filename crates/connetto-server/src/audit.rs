//! Account events connetto records on core's `account_events`, beside the
//! sign-ins, session ends and bans core records itself.
//!
//! Synchronization events use [`SyncStore`] and the `connetto_sync_events` layer table.

mod sync;
pub use sync::{SyncEvent, SyncHook, SyncOp, SyncStore, pg_sync_hook};

use connetto_core::SessionId;
use connetto_core::auth::ShareLinkKey;
use connetto_schema::account_events;
use connetto_schema::account_events_model::{
    AccountEvent, GetAccountEventOperation as _, GetAccountEventRowId as _,
    GetAccountEventRowNamespaceId as _, GetAccountEventTableName as _,
};
use connetto_schema::authz_account_operation::AccountOperation;
use connetto_schema::authz_account_operation::sql_types::AccountOperation as OperationSql;
use diesel::Queryable;
use diesel::pg::Pg;
use diesel::sql_types::{BigInt, Nullable, Record, Text};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl as _};
use futures_util::TryStreamExt as _;
use rosetta_uuid::sql_types::Uuid as IdentifierSql;

use crate::authn::schema::identifier;
use crate::capability::{ServiceRole, act_as};

/// The table a share link's account events name it in.
const SHARE_LINKS: &str = "share_links";

/// What [`AccountEventStore`] needs of the login it connects as, which boot
/// requires.
pub const AUDITOR_ACCESS: crate::preflight::Artifact<'static> =
    crate::preflight::Artifact::ServiceFunctions {
        role: ServiceRole::AccountAuditor.name(),
        functions: &[
            "authz.record_account_event(authz.account_operation,uuid,uuid,uuid,uuid,uuid,uuid,uuid,\
             text,uuid,uuid,uuid,uuid,text,text,text)",
            "authz.account_events_for_session(uuid)",
        ],
    };

#[diesel::expression::functions::declare_sql_function]
extern "SQL" {
    /// Append one account event, answering its identifier.
    #[sql_name = "authz.record_account_event"]
    #[expect(
        clippy::too_many_arguments,
        reason = "core's function takes every column of the row as its own parameter"
    )]
    fn record_account_event(
        event_operation: OperationSql,
        event_session: Nullable<IdentifierSql>,
        event_user: Nullable<IdentifierSql>,
        event_app_namespace: Nullable<IdentifierSql>,
        event_app: Nullable<IdentifierSql>,
        event_installation_namespace: Nullable<IdentifierSql>,
        event_installation: Nullable<IdentifierSql>,
        event_operator: Nullable<IdentifierSql>,
        event_table: Nullable<Text>,
        event_row_namespace: Nullable<IdentifierSql>,
        event_row: Nullable<IdentifierSql>,
        event_subject_namespace: Nullable<IdentifierSql>,
        event_subject: Nullable<IdentifierSql>,
        event_provider: Nullable<Text>,
        event_issuer: Nullable<Text>,
        event_reason: Nullable<Text>,
    ) -> BigInt;
    /// The account events of one session.
    #[sql_name = "authz.account_events_for_session"]
    fn account_events_for_session(target_session: IdentifierSql)
    -> Record<account_events::SqlType>;
}

/// One account event connetto records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthEvent {
    session: SessionId,
    user: Option<rosetta_uuid::Uuid>,
    kind: EventKind,
}

/// What an [`AuthEvent`] records.
#[derive(Debug, Clone, PartialEq, Eq)]
enum EventKind {
    /// A share link was certified, named as the event's row.
    CapabilityMinted(ShareLinkKey),
    /// A change to a permission table resent a subscription, named by the
    /// table.
    PermissionChange(String),
}

impl AuthEvent {
    /// `session` of `user` was handed a token for `link`.
    #[must_use]
    pub const fn capability_minted(
        session: SessionId,
        user: Option<rosetta_uuid::Uuid>,
        link: ShareLinkKey,
    ) -> Self {
        Self {
            session,
            user,
            kind: EventKind::CapabilityMinted(link),
        }
    }

    /// A change to `table` resent a subscription of `session` of `user`.
    #[must_use]
    pub fn permission_change(
        session: SessionId,
        user: Option<rosetta_uuid::Uuid>,
        table: impl Into<String>,
    ) -> Self {
        Self {
            session,
            user,
            kind: EventKind::PermissionChange(table.into()),
        }
    }

    /// The operation's label in `authz.account_operation`.
    const fn label(&self) -> &'static str {
        match self.kind {
            EventKind::CapabilityMinted(_) => "capability_minted",
            EventKind::PermissionChange(_) => "permission_change",
        }
    }
}

/// One share link a session was handed a token for, read back from its
/// `capability_minted` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintedKey {
    /// The session that was handed the token.
    pub session: SessionId,
    /// The share link.
    pub link: ShareLinkKey,
}

/// Records connetto's account events through `authz.record_account_event`
/// as `account_auditor`, and reads them back.
pub struct AccountEventStore;

impl AccountEventStore {
    /// Append `event` on a connection from `pool`, answering its identifier.
    ///
    /// # Errors
    ///
    /// [`AuditWriteError::Connection`] when the pool hands no connection, and
    /// [`AuditWriteError::Insert`] when the role switch or the function
    /// fails.
    pub async fn record(
        pool: &Pool<AsyncPgConnection>,
        event: &AuthEvent,
    ) -> Result<i64, AuditWriteError> {
        let mut connection = pool.get().await.map_err(AuditWriteError::Connection)?;
        Self::insert(&mut connection, event)
            .await
            .map_err(AuditWriteError::Insert)
    }

    /// Append `event` in its own transaction on `connection`, answering its
    /// identifier.
    ///
    /// # Errors
    ///
    /// When the role switch or the function fails.
    pub async fn insert(
        connection: &mut AsyncPgConnection,
        event: &AuthEvent,
    ) -> diesel::QueryResult<i64> {
        let (operation, table, row) = match &event.kind {
            EventKind::CapabilityMinted(link) => {
                (AccountOperation::CapabilityMinted, SHARE_LINKS, Some(*link))
            }
            EventKind::PermissionChange(table) => {
                (AccountOperation::PermissionChange, table.as_str(), None)
            }
        };
        let none = None::<rosetta_uuid::Uuid>;
        connection
            .transaction(async |connection| {
                act_as(connection, ServiceRole::AccountAuditor).await?;
                diesel::select(record_account_event(
                    operation,
                    Some(identifier(event.session)),
                    event.user,
                    none,
                    none,
                    none,
                    none,
                    none,
                    Some(table),
                    row.map(|link| link.namespace_id),
                    row.map(|link| link.id),
                    none,
                    none,
                    None::<&str>,
                    None::<&str>,
                    None::<&str>,
                ))
                .get_result(connection)
                .await
            })
            .await
    }

    /// Append `operation` about `app` on `connection`, inside the caller's
    /// transaction, which acts as `account_auditor` already.
    ///
    /// # Errors
    ///
    /// When the function fails.
    pub(crate) async fn insert_app_event(
        connection: &mut AsyncPgConnection,
        operation: AccountOperation,
        app: connetto_core::auth::NamespacedId,
    ) -> diesel::QueryResult<()> {
        let none = None::<rosetta_uuid::Uuid>;
        diesel::select(record_account_event(
            operation,
            none,
            none,
            Some(app.namespace_id),
            Some(app.id),
            none,
            none,
            none,
            None::<&str>,
            none,
            none,
            none,
            none,
            None::<&str>,
            None::<&str>,
            None::<&str>,
        ))
        .get_result::<i64>(connection)
        .await
        .map(drop)
    }

    /// The share links `sessions` were handed tokens for, in session order.
    ///
    /// # Errors
    ///
    /// [`AuditWriteError::Connection`] when the pool hands no connection, and
    /// [`AuditWriteError::Insert`] when the role switch or a read fails.
    pub async fn minted_by(
        pool: &Pool<AsyncPgConnection>,
        sessions: &[SessionId],
    ) -> Result<Vec<MintedKey>, AuditWriteError> {
        let mut connection = pool.get().await.map_err(AuditWriteError::Connection)?;
        connection
            .transaction(async |connection| {
                act_as(connection, ServiceRole::AccountAuditor).await?;
                let mut minted = Vec::new();
                for session in sessions {
                    let rows = diesel::select(account_events_for_session(identifier(*session)))
                        .load_stream::<<AccountEvent as Queryable<account_events::SqlType, Pg>>::Row>(
                            connection,
                        )
                        .await?
                        .and_then(async |row| {
                            crate::authn::schema::model::<account_events::SqlType, AccountEvent>(row)
                        })
                        .try_collect::<Vec<_>>()
                        .await?;
                    minted.extend(
                        rows.iter()
                            .filter(|row| {
                                *row.operation() == AccountOperation::CapabilityMinted
                                    && row.table_name().as_deref() == Some(SHARE_LINKS)
                            })
                            .filter_map(|row| {
                                Some(MintedKey {
                                    session: *session,
                                    link: ShareLinkKey {
                                        namespace_id: (*row.row_namespace_id())?,
                                        id: (*row.row_id())?,
                                    },
                                })
                            }),
                    );
                }
                Ok(minted)
            })
            .await
            .map_err(AuditWriteError::Insert)
    }
}

/// Records one account event.
///
/// Fired synchronously by the producer, so an implementation that writes to a
/// database must move the write onto a spawned task rather than blocking the
/// caller. `08-authorization.md` requires audit writing to stay off the
/// synchronous hot path, and [`pg_audit_hook`] is the ready-made implementation
/// that obeys it.
pub type AuditHook = std::sync::Arc<dyn Fn(AuthEvent) + Send + Sync>;

/// An [`AuditHook`] that appends through [`AccountEventStore`] on the given
/// pool.
///
/// The hook only queues the event, so the producer is never delayed, and one
/// writer task drains the queue, so the rows land in the order the hook
/// received them and the database clock stamps them in that order. Every
/// producer sharing the hook shares that order. The writer waits for a
/// connection rather than dropping a row it could not get one for, since a
/// later row would otherwise land ahead of it. A row that cannot be written
/// is logged and dropped rather than propagated, so it never stalls the rows
/// behind it.
///
/// # Panics
///
/// When called outside a Tokio runtime, which the writer task runs on.
#[must_use]
pub fn pg_audit_hook(pool: Pool<AsyncPgConnection>) -> AuditHook {
    let (queue, events) = tokio::sync::mpsc::unbounded_channel();
    // The writer's warnings carry the span the hook was made under, as every
    // task the server spawns for a caller does.
    tokio::spawn(tracing::Instrument::instrument(
        write_in_order(pool, events),
        tracing::Span::current(),
    ));
    std::sync::Arc::new(move |event: AuthEvent| {
        let op = event.label();
        if queue.send(event).is_err() {
            tracing::warn!(op, "audit row dropped, the writer has stopped");
        }
    })
}

/// How long the writer waits before asking the pool again after it could not
/// hand out a connection.
const CONNECTION_RETRY: std::time::Duration = std::time::Duration::from_secs(1);

/// Drain `events` into `account_events` one row at a time, in queue order,
/// until every hook feeding the queue is gone.
async fn write_in_order(
    pool: Pool<AsyncPgConnection>,
    mut events: tokio::sync::mpsc::UnboundedReceiver<AuthEvent>,
) {
    while let Some(event) = events.recv().await {
        let op = event.label();
        let mut connection = loop {
            match pool.get().await {
                Ok(connection) => break connection,
                Err(error) => {
                    tracing::warn!(%error, op, "audit row waiting for a connection");
                    tokio::time::sleep(CONNECTION_RETRY).await;
                }
            }
        };
        if let Err(error) = AccountEventStore::insert(&mut connection, &event).await {
            tracing::warn!(%error, op, "audit row dropped, insert failed");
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
