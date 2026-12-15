use connetto_core::SessionId;
use connetto_schema_sync::connetto_sync_events;
pub use connetto_schema_sync::public_connetto_sync_operation::ConnettoSyncOperation as SyncOp;
use diesel::prelude::*;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl};

use super::AuditWriteError;
use crate::writer_schema::SettlePath;

/// One synchronization event retained independently of its subjects.
#[derive(Debug, Clone)]
pub struct SyncEvent {
    /// Session that caused the event.
    pub session: Option<SessionId>,
    /// Account the event concerns.
    pub user_id: Option<rosetta_uuid::Uuid>,
    /// Operator acting without a session.
    pub operator_id: Option<rosetta_uuid::Uuid>,
    /// Recorded synchronization operation.
    pub op: SyncOp,
    /// Writer whose entry changed.
    pub writer: Option<i64>,
    /// Positive writer sequence.
    pub seq: Option<i64>,
    /// Stored settlement path.
    pub path: Option<SettlePath>,
    /// Arriving copy's path.
    pub other_path: Option<SettlePath>,
    /// Account delivering a write or content.
    pub courier_user_id: Option<rosetta_uuid::Uuid>,
    /// Carried content identifier.
    pub file_id: Option<[u8; 32]>,
    /// Hash of the registered download queries.
    pub query_list_hash: Option<[u8; 32]>,
    /// Downloaded archive size in bytes.
    pub archive_size: Option<i64>,
}

impl SyncEvent {
    /// Constructs an event attributed to a session.
    #[must_use]
    pub const fn new(session: SessionId, user_id: Option<rosetta_uuid::Uuid>, op: SyncOp) -> Self {
        Self {
            session: Some(session),
            user_id,
            operator_id: None,
            op,
            writer: None,
            seq: None,
            path: None,
            other_path: None,
            courier_user_id: None,
            file_id: None,
            query_list_hash: None,
            archive_size: None,
        }
    }

    /// Constructs a data request attributed to an operator.
    #[must_use]
    pub const fn by_operator(
        user_id: rosetta_uuid::Uuid,
        op: SyncOp,
        operator_id: rosetta_uuid::Uuid,
    ) -> Self {
        Self {
            session: None,
            user_id: Some(user_id),
            operator_id: Some(operator_id),
            op,
            writer: None,
            seq: None,
            path: None,
            other_path: None,
            courier_user_id: None,
            file_id: None,
            query_list_hash: None,
            archive_size: None,
        }
    }

    /// Associates the writer sequence and delivery paths.
    #[must_use]
    pub const fn about_write(
        mut self,
        writer: i64,
        seq: i64,
        path: SettlePath,
        other_path: SettlePath,
    ) -> Self {
        self.writer = Some(writer);
        self.seq = Some(seq);
        self.path = Some(path);
        self.other_path = Some(other_path);
        self
    }

    /// Associates the delivering account.
    #[must_use]
    pub const fn about_courier(mut self, courier_user_id: rosetta_uuid::Uuid) -> Self {
        self.courier_user_id = Some(courier_user_id);
        self
    }

    /// Associates the carried content.
    #[must_use]
    pub const fn about_file(mut self, file_id: &[u8; 32]) -> Self {
        self.file_id = Some(*file_id);
        self
    }

    /// Associates the downloaded query list and archive size.
    #[must_use]
    pub const fn about_download(mut self, query_list_hash: [u8; 32], archive_size: i64) -> Self {
        self.query_list_hash = Some(query_list_hash);
        self.archive_size = Some(archive_size);
        self
    }
}

/// Stores synchronization events using the synchronization service role.
pub struct SyncStore;

impl SyncStore {
    /// Callers must bind the writer before its sequence.
    pub const COURIER_RECEIPT_FILTER_SQL: &'static str = "SELECT writer_id, seq FROM connetto_sync_events WHERE operation = 'write_couriered' AND writer_id = $1 AND seq = $2";

    /// Appends an event before completing the request.
    ///
    /// # Errors
    /// Returns an error when the pool or insertion fails.
    pub async fn record(
        pool: &Pool<AsyncPgConnection>,
        event: SyncEvent,
    ) -> Result<(), AuditWriteError> {
        let mut connection = pool.get().await.map_err(AuditWriteError::Connection)?;
        Self::insert(&mut connection, event)
            .await
            .map_err(AuditWriteError::Insert)
    }

    /// Appends an event using a service-role transaction on the supplied connection.
    ///
    /// # Errors
    /// Returns an error when the transaction or insertion fails.
    pub async fn insert(connection: &mut AsyncPgConnection, event: SyncEvent) -> QueryResult<()> {
        connection
            .transaction(async |connection| {
                crate::capability::act_as(connection, crate::capability::ServiceRole::Sync).await?;
                diesel::insert_into(connetto_sync_events::table)
                    .values((
                        connetto_sync_events::operation.eq(event.op),
                        connetto_sync_events::session_id.eq(event
                            .session
                            .map(|session| rosetta_uuid::Uuid::from(*session.as_uuid()))),
                        connetto_sync_events::user_id.eq(event.user_id),
                        connetto_sync_events::operator_id.eq(event.operator_id),
                        connetto_sync_events::writer_id.eq(event.writer),
                        connetto_sync_events::seq.eq(event.seq),
                        connetto_sync_events::path.eq(event.path),
                        connetto_sync_events::other_path.eq(event.other_path),
                        connetto_sync_events::courier_user_id.eq(event.courier_user_id),
                        connetto_sync_events::file_id
                            .eq(event.file_id.as_ref().map(<[u8; 32]>::as_slice)),
                        connetto_sync_events::query_list_hash
                            .eq(event.query_list_hash.as_ref().map(<[u8; 32]>::as_slice)),
                        connetto_sync_events::archive_size.eq(event.archive_size),
                    ))
                    .execute(connection)
                    .await
                    .map(drop)
            })
            .await
    }

    /// Reads requested receipts visible to their author or courier.
    ///
    /// # Errors
    /// Returns an error when the transaction or query fails.
    pub async fn courier_receipts(
        connection: &mut AsyncPgConnection,
        viewer: &rosetta_uuid::Uuid,
        writer: i64,
        sequences: &[i64],
    ) -> QueryResult<Vec<i64>> {
        connection
            .transaction(async |connection| {
                crate::capability::act_as(connection, crate::capability::ServiceRole::Sync).await?;
                connetto_sync_events::table
                    .filter(connetto_sync_events::operation.eq(SyncOp::WriteCouriered))
                    .filter(connetto_sync_events::writer_id.eq(writer))
                    .filter(connetto_sync_events::seq.eq_any(sequences))
                    .filter(
                        connetto_sync_events::user_id
                            .eq(viewer)
                            .or(connetto_sync_events::courier_user_id.eq(viewer)),
                    )
                    .select(connetto_sync_events::seq.assume_not_null())
                    .distinct()
                    .load(connection)
                    .await
            })
            .await
    }
}

/// Receives synchronization events without blocking their producers.
pub type SyncHook = std::sync::Arc<dyn Fn(SyncEvent) + Send + Sync>;

/// Queues synchronization events for insertion in arrival order.
///
/// # Panics
/// Panics outside a Tokio runtime.
pub fn pg_sync_hook(pool: Pool<AsyncPgConnection>) -> SyncHook {
    let (queue, mut events) = tokio::sync::mpsc::unbounded_channel::<SyncEvent>();
    tokio::spawn(tracing::Instrument::instrument(
        async move {
            while let Some(event) = events.recv().await {
                let operation = event.op;
                if let Err(error) = SyncStore::record(&pool, event).await {
                    tracing::warn!(?operation, ?error, "sync event could not be recorded");
                }
            }
        },
        tracing::Span::current(),
    ));
    std::sync::Arc::new(move |event| {
        if queue.send(event).is_err() {
            tracing::warn!("sync event writer has stopped");
        }
    })
}
