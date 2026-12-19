use connetto_core::SessionId;
pub use connetto_schema_sync::public_connetto_sync_operation::ConnettoSyncOperation as SyncOp;
use connetto_schema_sync::{
    connetto_sync_event_downloads, connetto_sync_event_writes, connetto_sync_events,
};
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
    pub const COURIER_RECEIPT_FILTER_SQL: &'static str = "SELECT writer_id, seq FROM connetto_sync_event_writes WHERE operation = 'write_couriered' AND writer_id = $1 AND seq = $2";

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
                let is_write = matches!(
                    event.op,
                    SyncOp::WriteForked | SyncOp::WriteRedelivered | SyncOp::WriteCouriered
                );
                let is_download = event.op == SyncOp::DataDownloaded;
                if event.writer.is_some() != is_write
                    || event.seq.is_some() != is_write
                    || event.path.is_some() != is_write
                    || event.other_path.is_some() != is_write
                    || event.query_list_hash.is_some() != is_download
                    || event.archive_size.is_some() != is_download
                {
                    return Err(diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::CheckViolation,
                        Box::new("sync event details do not match its operation".to_owned()),
                    ));
                }
                let identifier = diesel::insert_into(connetto_sync_events::table)
                    .values((
                        connetto_sync_events::operation.eq(event.op),
                        connetto_sync_events::session_id.eq(event
                            .session
                            .map(|session| rosetta_uuid::Uuid::from(*session.as_uuid()))),
                        connetto_sync_events::user_id.eq(event.user_id),
                        connetto_sync_events::operator_id.eq(event.operator_id),
                        connetto_sync_events::courier_user_id.eq(event.courier_user_id),
                        connetto_sync_events::file_id
                            .eq(event.file_id.as_ref().map(<[u8; 32]>::as_slice)),
                    ))
                    .returning(connetto_sync_events::id)
                    .get_result::<i64>(connection)
                    .await?;
                if let (Some(writer), Some(sequence), Some(path), Some(other_path)) =
                    (event.writer, event.seq, event.path, event.other_path)
                {
                    diesel::insert_into(connetto_sync_event_writes::table)
                        .values((
                            connetto_sync_event_writes::id.eq(identifier),
                            connetto_sync_event_writes::operation.eq(event.op),
                            connetto_sync_event_writes::writer_id.eq(writer),
                            connetto_sync_event_writes::seq.eq(sequence),
                            connetto_sync_event_writes::path.eq(path),
                            connetto_sync_event_writes::other_path.eq(other_path),
                        ))
                        .execute(connection)
                        .await?;
                }
                if let (Some(query_list_hash), Some(archive_size)) =
                    (event.query_list_hash, event.archive_size)
                {
                    diesel::insert_into(connetto_sync_event_downloads::table)
                        .values((
                            connetto_sync_event_downloads::id.eq(identifier),
                            connetto_sync_event_downloads::query_list_hash
                                .eq(query_list_hash.as_slice()),
                            connetto_sync_event_downloads::archive_size.eq(archive_size),
                        ))
                        .execute(connection)
                        .await?;
                }
                Ok(())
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
                    .inner_join(
                        connetto_sync_event_writes::table
                            .on(connetto_sync_event_writes::id.eq(connetto_sync_events::id)),
                    )
                    .filter(connetto_sync_events::operation.eq(SyncOp::WriteCouriered))
                    .filter(connetto_sync_event_writes::writer_id.eq(writer))
                    .filter(connetto_sync_event_writes::seq.eq_any(sequences))
                    .filter(
                        connetto_sync_events::user_id
                            .eq(viewer)
                            .or(connetto_sync_events::courier_user_id.eq(viewer)),
                    )
                    .select(connetto_sync_event_writes::seq)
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
