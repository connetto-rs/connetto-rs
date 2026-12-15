//! Writer persistence inside the caller's transaction as `connetto_sync_service`.

use std::time::SystemTime;

use connetto_core::messages::MutationRejectReason;
use connetto_schema_sync::public_connetto_settle_outcome::ConnettoSettleOutcome;
pub use connetto_schema_sync::public_connetto_settle_path::ConnettoSettlePath as SettlePath;
pub use connetto_schema_sync::public_connetto_settle_path::sql_types::ConnettoSettlePath;
use connetto_schema_sync::{
    connetto_courier_notices, connetto_session_writers, connetto_settlements, connetto_writers,
};
use diesel::prelude::*;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use serde::{Deserialize, Serialize};

/// Must match the deployment's writer-stamping expressions.
pub const WRITER_SETTING: &str = "app.writer";
/// Must match the deployment's sequence-stamping expressions.
pub const SEQ_SETTING: &str = "app.writer_seq";
/// Must be included in the replication publication.
pub const WRITERS_TABLE: &str = "connetto_writers";
/// Must be published so ingestion observes transaction completion.
pub const SETTLED_TABLE: &str = "connetto_settlements";
/// Required by the server's startup preflight.
pub const TABLES: &[&str] = &[
    WRITERS_TABLE,
    SETTLED_TABLE,
    "connetto_session_writers",
    "connetto_courier_notices",
];

/// Hash a number writer's secret without retaining its bytes.
#[must_use]
pub fn writer_secret_hash(secret: &connetto_core::messages::WriterSecret) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(secret.as_bytes()).into()
}

/// The durable answer to a write.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SettledOutcome {
    /// The entry applied.
    #[serde(rename = "applied")]
    Applied,
    /// The entry was refused.
    #[serde(rename = "rejected")]
    Rejected(MutationRejectReason),
    /// The conflicting row to read when answering a redelivery.
    #[serde(rename = "conflict")]
    Conflict {
        /// Table carrying the conflicting row.
        table: String,
        /// The row version column.
        version_column: String,
        /// The primary key columns.
        pk_columns: Vec<String>,
        /// The primary key values in column order.
        pk_values: Vec<StoredValue>,
    },
}

/// A tagged primary key value retained for a conflict re-answer.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", content = "v")]
pub enum StoredValue {
    /// SQL `NULL`.
    Null,
    /// A signed integer.
    Integer(i64),
    /// A floating-point value.
    Real(f64),
    /// Text.
    Text(String),
    /// Binary data.
    Blob(Vec<u8>),
}

impl SettledOutcome {
    /// Encode the settlement discriminator and detail.
    ///
    /// # Errors
    /// Returns an error when the detail cannot be serialized.
    pub fn to_columns(&self) -> QueryResult<(ConnettoSettleOutcome, Option<serde_json::Value>)> {
        match self {
            Self::Applied => Ok((ConnettoSettleOutcome::Applied, None)),
            Self::Rejected(reason) => {
                let reason = serde_json::to_value(reason)
                    .map_err(|error| diesel::result::Error::SerializationError(Box::new(error)))?;
                Ok((
                    ConnettoSettleOutcome::Rejected,
                    Some(serde_json::json!({"reason": reason})),
                ))
            }
            Self::Conflict { .. } => {
                let mut value = serde_json::to_value(self)
                    .map_err(|error| diesel::result::Error::SerializationError(Box::new(error)))?;
                Ok((
                    ConnettoSettleOutcome::Conflict,
                    Some(value["conflict"].take()),
                ))
            }
        }
    }

    /// Decode the settlement discriminator and detail.
    ///
    /// # Errors
    /// Returns an error for missing, inconsistent or malformed detail.
    pub fn from_columns(
        outcome: ConnettoSettleOutcome,
        detail: Option<serde_json::Value>,
    ) -> QueryResult<Self> {
        let invalid =
            || diesel::result::Error::DeserializationError("invalid settlement detail".into());
        let value = match (outcome, detail) {
            (ConnettoSettleOutcome::Applied, None) => return Ok(Self::Applied),
            (ConnettoSettleOutcome::Rejected, Some(serde_json::Value::Object(mut detail))) => {
                let reason = detail.remove("reason").ok_or_else(invalid)?;
                serde_json::json!({"rejected": reason})
            }
            (ConnettoSettleOutcome::Conflict, Some(detail @ serde_json::Value::Object(_))) => {
                serde_json::json!({"conflict": detail})
            }
            _ => return Err(invalid()),
        };
        serde_json::from_value(value)
            .map_err(|error| diesel::result::Error::DeserializationError(Box::new(error)))
    }
}

/// A notice identifier, courier, device key, sequence and durable answer.
pub type CourierNoticeRow = (i64, rosetta_uuid::Uuid, Vec<u8>, i64, SettledOutcome);

/// A writer's identity and durable frontier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterRow {
    /// The server-issued writer number.
    pub writer: i64,
    /// The account, absent for an anonymous caller.
    pub user_id: Option<rosetta_uuid::Uuid>,
    /// The device key, absent for a number writer.
    pub device_key: Option<Vec<u8>>,
    /// The highest settled sequence.
    pub frontier: i64,
    /// The frontier entry's hash.
    pub head: Option<Vec<u8>>,
    /// When the writer retired.
    pub retired_at: Option<SystemTime>,
}

/// A settled entry's evidence and durable answer.
#[derive(Debug, Clone, PartialEq)]
pub struct SettledRow {
    /// The entry's chain hash.
    pub entry_hash: Vec<u8>,
    /// The predecessor's hash, retained across pruning.
    pub previous_hash: Vec<u8>,
    /// The durable answer.
    pub outcome: SettledOutcome,
    /// The delivery path.
    pub path: SettlePath,
}

/// A session's first bind of a writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionBind {
    /// The auth-store session.
    pub session_id: uuid::Uuid,
    /// The first unsettled sequence at binding.
    pub first_seq: i64,
    /// When the session first bound it.
    pub bound_at: SystemTime,
    /// The bound writer.
    pub writer: WriterRow,
}

#[derive(Queryable)]
struct StoredWriter {
    writer: i64,
    user_id: Option<rosetta_uuid::Uuid>,
    device_key: Option<Vec<u8>>,
    frontier: i64,
    head: Option<Vec<u8>>,
    retired_at: Option<rosetta_utc::TimestampUTC>,
}

impl TryFrom<StoredWriter> for WriterRow {
    type Error = diesel::result::Error;

    fn try_from(value: StoredWriter) -> QueryResult<Self> {
        Ok(Self {
            writer: value.writer,
            user_id: value.user_id,
            device_key: value.device_key,
            frontier: value.frontier,
            head: value.head,
            retired_at: value.retired_at.map(system_time).transpose()?,
        })
    }
}

/// Convert a stored timestamp to the session clock representation.
fn system_time(value: rosetta_utc::TimestampUTC) -> QueryResult<SystemTime> {
    SystemTime::try_from(*value)
        .map_err(|error| diesel::result::Error::DeserializationError(Box::new(error)))
}

const WRITER_COLUMNS: (
    connetto_writers::id,
    connetto_writers::user_id,
    connetto_writers::device_key,
    connetto_writers::frontier,
    connetto_writers::head,
    connetto_writers::retired_at,
) = (
    connetto_writers::id,
    connetto_writers::user_id,
    connetto_writers::device_key,
    connetto_writers::frontier,
    connetto_writers::head,
    connetto_writers::retired_at,
);

#[derive(Queryable)]
struct StoredSettlement {
    entry_hash: Vec<u8>,
    previous_hash: Vec<u8>,
    outcome: ConnettoSettleOutcome,
    detail: Option<serde_json::Value>,
    path: SettlePath,
}

impl TryFrom<StoredSettlement> for SettledRow {
    type Error = diesel::result::Error;

    fn try_from(value: StoredSettlement) -> QueryResult<Self> {
        Ok(Self {
            entry_hash: value.entry_hash,
            previous_hash: value.previous_hash,
            outcome: SettledOutcome::from_columns(value.outcome, value.detail)?,
            path: value.path,
        })
    }
}

const SETTLEMENT_COLUMNS: (
    connetto_settlements::entry_hash,
    connetto_settlements::previous_hash,
    connetto_settlements::outcome,
    connetto_settlements::detail,
    connetto_settlements::path,
) = (
    connetto_settlements::entry_hash,
    connetto_settlements::previous_hash,
    connetto_settlements::outcome,
    connetto_settlements::detail,
    connetto_settlements::path,
);

/// Issue a number writer at its initial frontier.
///
/// # Errors
/// Returns a database error if insertion fails.
pub async fn issue(
    connection: &mut AsyncPgConnection,
    user_id: Option<rosetta_uuid::Uuid>,
    session_id: Option<uuid::Uuid>,
    secret_hash: [u8; 32],
) -> QueryResult<(i64, i64)> {
    diesel::insert_into(connetto_writers::table)
        .values((
            connetto_writers::user_id.eq(user_id),
            connetto_writers::session_id.eq(session_id.map(rosetta_uuid::Uuid::from)),
            connetto_writers::secret_hash.eq(secret_hash.as_slice()),
        ))
        .returning((connetto_writers::id, connetto_writers::frontier))
        .get_result(connection)
        .await
}

/// Find a number writer belonging to the caller and secret.
///
/// # Errors
/// Returns a database or timestamp decoding error.
pub async fn by_number(
    connection: &mut AsyncPgConnection,
    writer: i64,
    user_id: Option<&rosetta_uuid::Uuid>,
    session_id: Option<&uuid::Uuid>,
    secret_hash: &[u8; 32],
) -> QueryResult<Option<WriterRow>> {
    connetto_writers::table
        .filter(connetto_writers::id.eq(writer))
        .filter(connetto_writers::user_id.is_not_distinct_from(user_id.copied()))
        .filter(
            connetto_writers::session_id
                .is_not_distinct_from(session_id.copied().map(rosetta_uuid::Uuid::from)),
        )
        .filter(connetto_writers::secret_hash.eq(secret_hash.as_slice()))
        .select(WRITER_COLUMNS)
        .first::<StoredWriter>(connection)
        .await
        .optional()?
        .map(TryInto::try_into)
        .transpose()
}

/// Find a writer by device key.
///
/// # Errors
/// Returns a database or timestamp decoding error.
pub async fn by_key(
    connection: &mut AsyncPgConnection,
    device_key: &[u8],
) -> QueryResult<Option<WriterRow>> {
    connetto_writers::table
        .filter(connetto_writers::device_key.eq(device_key))
        .select(WRITER_COLUMNS)
        .first::<StoredWriter>(connection)
        .await
        .optional()?
        .map(TryInto::try_into)
        .transpose()
}

/// Insert a device writer unless its key is already registered.
///
/// # Errors
/// Returns a database error if insertion fails.
pub async fn insert_key(
    connection: &mut AsyncPgConnection,
    user_id: Option<rosetta_uuid::Uuid>,
    device_key: &[u8],
) -> QueryResult<Option<(i64, i64)>> {
    diesel::insert_into(connetto_writers::table)
        .values((
            connetto_writers::user_id.eq(user_id),
            connetto_writers::device_key.eq(device_key),
        ))
        .on_conflict(connetto_writers::device_key)
        .do_nothing()
        .returning((connetto_writers::id, connetto_writers::frontier))
        .get_result(connection)
        .await
        .optional()
}

/// Insert an already retired device key unless it is registered.
///
/// # Errors
/// Returns a database error if insertion fails.
pub async fn insert_retired_key(
    connection: &mut AsyncPgConnection,
    user_id: Option<rosetta_uuid::Uuid>,
    device_key: &[u8],
) -> QueryResult<Option<i64>> {
    diesel::insert_into(connetto_writers::table)
        .values((
            connetto_writers::user_id.eq(user_id),
            connetto_writers::device_key.eq(device_key),
            connetto_writers::retired_at.eq(rosetta_utc::TimestampUTC::default()),
        ))
        .on_conflict(connetto_writers::device_key)
        .do_nothing()
        .returning(connetto_writers::id)
        .get_result(connection)
        .await
        .optional()
}

/// Retire an active writer whose device key matches.
///
/// # Errors
/// Returns a database error if updating fails.
pub async fn mark_retired(
    connection: &mut AsyncPgConnection,
    writer: i64,
    device_key: Option<&[u8]>,
) -> QueryResult<bool> {
    diesel::update(
        connetto_writers::table
            .filter(connetto_writers::id.eq(writer))
            .filter(connetto_writers::retired_at.is_null())
            .filter(connetto_writers::device_key.is_not_distinct_from(device_key)),
    )
    .set(connetto_writers::retired_at.eq(rosetta_utc::TimestampUTC::default()))
    .execute(connection)
    .await
    .map(|affected| affected == 1)
}

/// Read an entry's settlement if retained.
///
/// # Errors
/// Returns a database or outcome decoding error.
pub async fn settled(
    connection: &mut AsyncPgConnection,
    writer: i64,
    sequence: i64,
) -> QueryResult<Option<SettledRow>> {
    connetto_settlements::table
        .find((writer, sequence))
        .select(SETTLEMENT_COLUMNS)
        .first::<StoredSettlement>(connection)
        .await
        .optional()?
        .map(TryInto::try_into)
        .transpose()
}

/// Read retained settlements in ascending sequence order.
///
/// # Errors
/// Returns a database or outcome decoding error.
pub async fn settled_range(
    connection: &mut AsyncPgConnection,
    writer: i64,
    from: i64,
    to: i64,
) -> QueryResult<Vec<(i64, SettledRow)>> {
    connetto_settlements::table
        .filter(connetto_settlements::writer_id.eq(writer))
        .filter(connetto_settlements::seq.between(from, to))
        .order(connetto_settlements::seq.asc())
        .select((connetto_settlements::seq, SETTLEMENT_COLUMNS))
        .load::<(i64, StoredSettlement)>(connection)
        .await?
        .into_iter()
        .map(|(sequence, row)| Ok((sequence, row.try_into()?)))
        .collect()
}

/// Reserve a sequence, reporting whether this entry won it.
///
/// # Errors
/// Returns a serialization or database error.
pub async fn settle(
    connection: &mut AsyncPgConnection,
    writer: i64,
    sequence: i64,
    entry_hash: &[u8],
    previous_hash: &[u8],
    outcome: &SettledOutcome,
    path: SettlePath,
) -> QueryResult<bool> {
    let (outcome, detail) = outcome.to_columns()?;
    diesel::insert_into(connetto_settlements::table)
        .values((
            connetto_settlements::writer_id.eq(writer),
            connetto_settlements::seq.eq(sequence),
            connetto_settlements::entry_hash.eq(entry_hash),
            connetto_settlements::previous_hash.eq(previous_hash),
            connetto_settlements::outcome.eq(outcome),
            connetto_settlements::detail.eq(detail),
            connetto_settlements::path.eq(path),
        ))
        .on_conflict((connetto_settlements::writer_id, connetto_settlements::seq))
        .do_nothing()
        .execute(connection)
        .await
        .map(|affected| affected == 1)
}

/// Advance the frontier only from the preceding sequence.
///
/// # Errors
/// Returns a database error if updating fails.
pub async fn advance(
    connection: &mut AsyncPgConnection,
    writer: i64,
    sequence: i64,
    head: &[u8],
) -> QueryResult<bool> {
    diesel::update(
        connetto_writers::table
            .filter(connetto_writers::id.eq(writer))
            .filter(connetto_writers::frontier.eq(sequence - 1)),
    )
    .set((
        connetto_writers::frontier.eq(sequence),
        connetto_writers::head.eq(head),
    ))
    .execute(connection)
    .await
    .map(|affected| affected == 1)
}

/// Replace the reserved sequence's outcome.
///
/// # Errors
/// Returns a serialization or database error.
pub async fn settle_outcome(
    connection: &mut AsyncPgConnection,
    writer: i64,
    sequence: i64,
    outcome: &SettledOutcome,
) -> QueryResult<bool> {
    let (outcome, detail) = outcome.to_columns()?;
    diesel::update(connetto_settlements::table.find((writer, sequence)))
        .set((
            connetto_settlements::outcome.eq(outcome),
            connetto_settlements::detail.eq(detail),
        ))
        .execute(connection)
        .await
        .map(|affected| affected == 1)
}

/// Prune applied records through the acknowledged sequence.
///
/// # Errors
/// Returns a database error if deletion fails.
pub async fn prune(
    connection: &mut AsyncPgConnection,
    writer: i64,
    sequence: i64,
) -> QueryResult<i64> {
    diesel::delete(
        connetto_settlements::table
            .filter(connetto_settlements::writer_id.eq(writer))
            .filter(connetto_settlements::seq.le(sequence))
            .filter(connetto_settlements::outcome.eq(ConnettoSettleOutcome::Applied)),
    )
    .execute(connection)
    .await
    .map(|removed| i64::try_from(removed).unwrap_or(i64::MAX))
}

/// Prune every applied record while retaining refusals and conflicts.
///
/// # Errors
/// Returns a database error if deletion fails.
pub async fn prune_all(connection: &mut AsyncPgConnection, writer: i64) -> QueryResult<i64> {
    diesel::delete(
        connetto_settlements::table
            .filter(connetto_settlements::writer_id.eq(writer))
            .filter(connetto_settlements::outcome.eq(ConnettoSettleOutcome::Applied)),
    )
    .execute(connection)
    .await
    .map(|removed| i64::try_from(removed).unwrap_or(i64::MAX))
}

/// Read device writers for the enrolment sweep.
///
/// # Errors
/// Returns a database error if reading fails.
pub async fn device_writers(
    connection: &mut AsyncPgConnection,
) -> QueryResult<Vec<(i64, Option<Vec<u8>>)>> {
    connetto_writers::table
        .filter(connetto_writers::device_key.is_not_null())
        .select((connetto_writers::id, connetto_writers::device_key))
        .load(connection)
        .await
}

/// Keep the session's first bind of a writer.
///
/// # Errors
/// Returns a database error if insertion fails.
pub async fn bind_session(
    connection: &mut AsyncPgConnection,
    session_id: &uuid::Uuid,
    writer: i64,
    first_seq: i64,
) -> QueryResult<()> {
    diesel::insert_into(connetto_session_writers::table)
        .values((
            connetto_session_writers::session_id.eq(rosetta_uuid::Uuid::from(*session_id)),
            connetto_session_writers::writer_id.eq(writer),
            connetto_session_writers::first_seq.eq(first_seq),
        ))
        .on_conflict((
            connetto_session_writers::session_id,
            connetto_session_writers::writer_id,
        ))
        .do_nothing()
        .execute(connection)
        .await
        .map(drop)
}

/// Read all sessions' binds of the writers this session bound.
///
/// # Errors
/// Returns a database or timestamp decoding error.
pub async fn binds_of(
    connection: &mut AsyncPgConnection,
    session_id: &uuid::Uuid,
) -> QueryResult<Vec<SessionBind>> {
    let bound = diesel::alias!(connetto_session_writers as bound);
    let writers = bound
        .filter(
            bound
                .field(connetto_session_writers::session_id)
                .eq(rosetta_uuid::Uuid::from(*session_id)),
        )
        .select(bound.field(connetto_session_writers::writer_id));
    connetto_session_writers::table
        .inner_join(
            connetto_writers::table
                .on(connetto_writers::id.eq(connetto_session_writers::writer_id)),
        )
        .filter(connetto_session_writers::writer_id.eq_any(writers))
        .order(connetto_session_writers::bound_at)
        .select((
            connetto_session_writers::session_id,
            connetto_session_writers::first_seq,
            connetto_session_writers::bound_at,
            WRITER_COLUMNS,
        ))
        .load::<(
            rosetta_uuid::Uuid,
            i64,
            rosetta_utc::TimestampUTC,
            StoredWriter,
        )>(connection)
        .await?
        .into_iter()
        .map(|(session_id, first_seq, bound_at, writer)| {
            Ok(SessionBind {
                session_id: session_id.into(),
                first_seq,
                bound_at: system_time(bound_at)?,
                writer: writer.try_into()?,
            })
        })
        .collect()
}

/// Record the author's courier notice atomically with settlement.
///
/// # Errors
/// Returns a serialization or database error.
pub async fn courier_notice_insert(
    connection: &mut AsyncPgConnection,
    user_id: &rosetta_uuid::Uuid,
    courier_user_id: &rosetta_uuid::Uuid,
    device_key: &[u8],
    sequence: i64,
    outcome: &SettledOutcome,
) -> QueryResult<()> {
    let (outcome, detail) = outcome.to_columns()?;
    diesel::insert_into(connetto_courier_notices::table)
        .values((
            connetto_courier_notices::user_id.eq(user_id),
            connetto_courier_notices::courier_user_id.eq(courier_user_id),
            connetto_courier_notices::device_key.eq(device_key),
            connetto_courier_notices::seq.eq(sequence),
            connetto_courier_notices::outcome.eq(outcome),
            connetto_courier_notices::detail.eq(detail),
        ))
        .execute(connection)
        .await
        .map(drop)
}

/// Read an author's pending notices in settlement order.
///
/// # Errors
/// Returns a database error if reading fails.
pub async fn courier_notices(
    connection: &mut AsyncPgConnection,
    user_id: &rosetta_uuid::Uuid,
) -> QueryResult<Vec<CourierNoticeRow>> {
    type StoredNotice = (
        i64,
        rosetta_uuid::Uuid,
        Vec<u8>,
        i64,
        ConnettoSettleOutcome,
        Option<serde_json::Value>,
    );
    let rows = connetto_courier_notices::table
        .filter(connetto_courier_notices::user_id.eq(user_id))
        .order(connetto_courier_notices::id.asc())
        .select((
            connetto_courier_notices::id,
            connetto_courier_notices::courier_user_id,
            connetto_courier_notices::device_key,
            connetto_courier_notices::seq,
            connetto_courier_notices::outcome,
            connetto_courier_notices::detail,
        ))
        .load::<StoredNotice>(connection)
        .await?;
    Ok(rows.into_iter().filter_map(|(identifier, courier, key, sequence, outcome, detail)| {
        match SettledOutcome::from_columns(outcome, detail) {
            Ok(outcome) => Some((identifier, courier, key, sequence, outcome)),
            Err(error) => {
                tracing::warn!(notice_id = identifier, %error, "invalid courier notice outcome");
                None
            }
        }
    }).collect())
}

/// Delete acknowledged notices idempotently.
///
/// # Errors
/// Returns a database error if deletion fails.
pub async fn courier_notices_delete(
    connection: &mut AsyncPgConnection,
    identifiers: Vec<i64>,
) -> QueryResult<i64> {
    diesel::delete(
        connetto_courier_notices::table.filter(connetto_courier_notices::id.eq_any(identifiers)),
    )
    .execute(connection)
    .await
    .map(|removed| i64::try_from(removed).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settlement_columns_preserve_refusals_and_conflict_keys() {
        for outcome in [
            SettledOutcome::Applied,
            SettledOutcome::Rejected(MutationRejectReason::Unauthorized),
            SettledOutcome::Rejected(MutationRejectReason::SchemaMismatch),
            SettledOutcome::Rejected(MutationRejectReason::Indeterminate),
            SettledOutcome::Rejected(MutationRejectReason::Forked),
            SettledOutcome::Rejected(MutationRejectReason::Malformed {
                detail: "bad patchset".into(),
            }),
            SettledOutcome::Rejected(MutationRejectReason::Constraint {
                detail: "unique violation".into(),
            }),
            SettledOutcome::Rejected(MutationRejectReason::Other {
                detail: "other".into(),
            }),
            SettledOutcome::Conflict {
                table: "notes".into(),
                version_column: "updated_at".into(),
                pk_columns: vec![
                    "text".into(),
                    "real".into(),
                    "blob".into(),
                    "integer".into(),
                    "null".into(),
                ],
                pk_values: vec![
                    StoredValue::Text("a".into()),
                    StoredValue::Real(1.5),
                    StoredValue::Blob(vec![0, 1]),
                    StoredValue::Integer(i64::MAX),
                    StoredValue::Null,
                ],
            },
        ] {
            let (discriminator, detail) = outcome.to_columns().expect("encode outcome");
            match &outcome {
                SettledOutcome::Applied => {
                    assert_eq!(discriminator, ConnettoSettleOutcome::Applied);
                    assert_eq!(detail, None);
                }
                SettledOutcome::Rejected(reason) => {
                    assert_eq!(discriminator, ConnettoSettleOutcome::Rejected);
                    assert_eq!(
                        detail.as_ref().unwrap()["reason"],
                        serde_json::to_value(reason).unwrap()
                    );
                }
                SettledOutcome::Conflict {
                    table,
                    version_column,
                    pk_columns,
                    pk_values,
                } => {
                    assert_eq!(discriminator, ConnettoSettleOutcome::Conflict);
                    assert_eq!(
                        detail,
                        Some(
                            serde_json::json!({"table": table, "version_column": version_column, "pk_columns": pk_columns, "pk_values": pk_values})
                        )
                    );
                }
            }
            assert_eq!(
                outcome,
                SettledOutcome::from_columns(discriminator, detail).expect("decode outcome")
            );
        }
    }

    #[test]
    fn malformed_settlement_details_fail_decoding() {
        for (outcome, detail) in [
            (ConnettoSettleOutcome::Applied, Some(serde_json::json!({}))),
            (ConnettoSettleOutcome::Rejected, None),
            (ConnettoSettleOutcome::Rejected, Some(serde_json::json!({}))),
            (
                ConnettoSettleOutcome::Rejected,
                Some(serde_json::json!({"reason": "invalid"})),
            ),
            (ConnettoSettleOutcome::Conflict, None),
            (
                ConnettoSettleOutcome::Conflict,
                Some(serde_json::json!({"table": "notes"})),
            ),
        ] {
            assert!(SettledOutcome::from_columns(outcome, detail).is_err());
        }
    }
}
