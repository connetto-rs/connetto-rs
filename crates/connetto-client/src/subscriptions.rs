//! The declared subscription set, persisted in the replica.
//!
//! A subscription can be declared with no server reachable, so the set has to
//! outlive both the socket and the process. It lives in the replica rather than
//! in the optional device-private tier, because connetto's own bookkeeping must
//! not depend on a feature the application may never have asked for, which is
//! the same reason `_connetto_meta` lives there. See
//! `docs/architecture/15-replica-retention.md`.
//!
//! Normalised into three tables so a query shared by several subscriptions is
//! stored once. R15 reads this same set to decide which rows are still covered.

use connetto_core::Cursor;
use connetto_core::messages::{
    SqliteValue, SubscriptionCursor, SubscriptionShape, SubscriptionSpec,
};
use core::time::Duration;

use diesel::prelude::*;
use diesel::sqlite::SqliteConnection;

use crate::ClientError;
use crate::clock::now_secs;

/// DDL for the persisted subscription set. Written only under capture
/// suspension, like the rest of `_connetto_*`, so it never rides a mutation
/// upload.
pub(crate) const SUBSCRIPTION_DDL: &str = "CREATE TABLE IF NOT EXISTS _connetto_query \
    (id INTEGER PRIMARY KEY, sql TEXT NOT NULL UNIQUE); \
    CREATE TABLE IF NOT EXISTS _connetto_subscription \
    (id TEXT PRIMARY KEY, query_id INTEGER NOT NULL REFERENCES _connetto_query(id), \
    stopped_at INTEGER, grace_secs INTEGER NOT NULL, shape INTEGER NOT NULL DEFAULT 0); \
    CREATE TABLE IF NOT EXISTS _connetto_bind \
    (subscription_id TEXT NOT NULL REFERENCES _connetto_subscription(id) ON DELETE CASCADE, \
    position INTEGER NOT NULL, kind INTEGER NOT NULL, value BLOB, \
    PRIMARY KEY (subscription_id, position)); \
    CREATE TABLE IF NOT EXISTS _connetto_snapshot \
    (id TEXT PRIMARY KEY, complete BOOLEAN NOT NULL, cursor BLOB, \
    replaying BOOLEAN NOT NULL DEFAULT 0)";

/// Record the persisted subscription set's tables and the declarations that
/// hold them.
///
/// # Errors
///
/// [`ClientError::Db`] when the replica rejects the DDL.
pub(crate) fn install(db: &mut SqliteConnection) -> Result<(), ClientError> {
    use diesel::connection::SimpleConnection;
    db.batch_execute(SUBSCRIPTION_DDL)?;
    db.batch_execute(crate::declarations::DECLARATION_DDL)?;
    Ok(())
}

diesel::table! {
    /// Subscription query text, shared by every subscription that declares it.
    #[sql_name = "_connetto_query"]
    query_text (id) {
        /// Surrogate key.
        id -> Integer,
        /// The full `SELECT` in the client's SQLite dialect.
        sql -> Text,
    }
}

diesel::table! {
    /// One declared subscription.
    #[sql_name = "_connetto_subscription"]
    subscription (id) {
        /// The client-assigned wire id, which is what the server is told.
        id -> Text,
        /// The query this subscription runs.
        query_id -> Integer,
        /// When the last handle dropped, in seconds since the epoch, and
        /// `NULL` while a handle still holds it. A subscription a stored
        /// declaration holds ignores it.
        stopped_at -> Nullable<BigInt>,
        /// How long after `stopped_at` the subscription stays live. Unused
        /// while a stored declaration holds it, which has no clock.
        grace_secs -> BigInt,
        /// The declared [`SubscriptionShape`], as [`shape_code`] stores it.
        shape -> Integer,
    }
}

diesel::table! {
    /// One value bound to a `?` placeholder, in placeholder order.
    #[sql_name = "_connetto_bind"]
    bind (subscription_id, position) {
        /// Which subscription the value belongs to.
        subscription_id -> Text,
        /// Placeholder index, from zero.
        position -> Integer,
        /// Which [`SqliteValue`] variant `value` carries.
        kind -> Integer,
        /// The value's bytes, absent only for SQL `NULL`.
        value -> Nullable<Binary>,
    }
}

diesel::table! {
    /// Initial delivery for a row subscription or hidden membership.
    #[sql_name = "_connetto_snapshot"]
    snapshot (id) {
        /// Wire label.
        id -> Text,
        /// Whether the last begin reached its matching end.
        complete -> Bool,
        /// The position this subscription received everything up to, `NULL`
        /// while the replica's shared cursor is that position.
        cursor -> Nullable<Binary>,
        /// Whether a catch-up applied rows and has not ended, so a row it
        /// wrote can be older than what another subscription delivered.
        replaying -> Bool,
    }
}

/// The completed subscriptions holding a position of their own.
pub(crate) fn resume_cursors(
    database: &mut SqliteConnection,
) -> Result<Vec<SubscriptionCursor>, ClientError> {
    let own: Vec<(String, Vec<u8>)> = snapshot::table
        .filter(snapshot::complete)
        .filter(snapshot::cursor.is_not_null())
        .order(snapshot::id)
        .select((snapshot::id, snapshot::cursor.assume_not_null()))
        .load(database)?;
    Ok(own
        .into_iter()
        .map(|(sub_id, cursor)| SubscriptionCursor {
            sub_id,
            cursor: Cursor::new(cursor),
        })
        .collect())
}

/// Give every completed subscription following the shared cursor `shared` as
/// its own, so the shared one can move without it.
pub(crate) fn freeze_cursors(
    database: &mut SqliteConnection,
    shared: &Cursor,
) -> Result<(), ClientError> {
    diesel::update(
        snapshot::table
            .filter(snapshot::complete)
            .filter(snapshot::cursor.is_null()),
    )
    .set(snapshot::cursor.eq(shared.as_bytes()))
    .execute(database)?;
    Ok(())
}

/// Make the subscriptions `labels` name follow the shared cursor.
pub(crate) fn follow<'a>(
    database: &mut SqliteConnection,
    labels: impl IntoIterator<Item = &'a str>,
) -> Result<(), ClientError> {
    diesel::update(snapshot::table.filter(snapshot::id.eq_any(labels)))
        .set(snapshot::cursor.eq(None::<Vec<u8>>))
        .execute(database)?;
    Ok(())
}

/// Whether a completed subscription besides `label` follows the shared cursor.
pub(crate) fn followed_beside(
    database: &mut SqliteConnection,
    label: &str,
) -> Result<bool, ClientError> {
    Ok(diesel::select(diesel::dsl::exists(
        snapshot::table
            .filter(snapshot::id.ne(label))
            .filter(snapshot::complete)
            .filter(snapshot::cursor.is_null()),
    ))
    .get_result(database)?)
}

/// The position `label` holds of its own, `None` when it follows the shared one.
pub(crate) fn own_cursor(
    database: &mut SqliteConnection,
    label: &str,
) -> Result<Option<Cursor>, ClientError> {
    Ok(snapshot::table
        .find(label)
        .select(snapshot::cursor)
        .first::<Option<Vec<u8>>>(database)
        .optional()?
        .flatten()
        .map(Cursor::new))
}

/// Record `cursor` as the position of the completed subscription `label`.
pub(crate) fn set_own_cursor(
    database: &mut SqliteConnection,
    label: &str,
    cursor: &Cursor,
) -> Result<(), ClientError> {
    diesel::update(snapshot::table.find(label).filter(snapshot::complete))
        .set(snapshot::cursor.eq(cursor.as_bytes()))
        .execute(database)?;
    Ok(())
}

/// Record that the catch-up of `label` applied rows up to `cursor`.
pub(crate) fn replayed(
    database: &mut SqliteConnection,
    label: &str,
    cursor: &Cursor,
) -> Result<(), ClientError> {
    diesel::update(snapshot::table.find(label).filter(snapshot::complete))
        .set((
            snapshot::cursor.eq(cursor.as_bytes()),
            snapshot::replaying.eq(true),
        ))
        .execute(database)?;
    Ok(())
}

/// Record that the catch-up of `label` ended.
pub(crate) fn end_replay(database: &mut SqliteConnection, label: &str) -> Result<(), ClientError> {
    diesel::update(snapshot::table.find(label))
        .set(snapshot::replaying.eq(false))
        .execute(database)?;
    Ok(())
}

/// Whether a catch-up of `label` applied rows and has not ended.
pub(crate) fn replaying(database: &mut SqliteConnection, label: &str) -> Result<bool, ClientError> {
    Ok(snapshot::table
        .find(label)
        .select(snapshot::replaying)
        .first(database)
        .optional()?
        .unwrap_or(false))
}

/// Forget the delivery of `label`, answering whether its catch-up had applied
/// rows and not ended.
pub(crate) fn drop_snapshot(
    database: &mut SqliteConnection,
    label: &str,
) -> Result<bool, ClientError> {
    let replaying = replaying(database, label)?;
    diesel::delete(snapshot::table.find(label)).execute(database)?;
    Ok(replaying)
}

/// The labels invalidated while their catch-up had applied rows and not ended.
pub(crate) fn abandoned_replays(
    database: &mut SqliteConnection,
) -> Result<Vec<String>, ClientError> {
    Ok(snapshot::table
        .filter(snapshot::replaying)
        .filter(diesel::dsl::not(snapshot::complete))
        .select(snapshot::id)
        .load(database)?)
}

pub(crate) fn snapshot_complete(
    database: &mut SqliteConnection,
    label: &str,
) -> Result<bool, ClientError> {
    Ok(snapshot::table
        .find(label)
        .select(snapshot::complete)
        .first(database)
        .optional()?
        .unwrap_or(false))
}

pub(crate) fn begin_snapshot(
    database: &mut SqliteConnection,
    label: &str,
) -> Result<(), ClientError> {
    diesel::replace_into(snapshot::table)
        .values((snapshot::id.eq(label), snapshot::complete.eq(false)))
        .execute(database)?;
    Ok(())
}

pub(crate) fn finish_snapshot(
    database: &mut SqliteConnection,
    label: &str,
) -> Result<(), ClientError> {
    diesel::update(snapshot::table.find(label))
        .set(snapshot::complete.eq(true))
        .execute(database)?;
    Ok(())
}

/// Require a whole read of `label`. A catch-up cut part way stays recorded
/// until the holdings are released, which is where its tables are known.
pub(crate) fn invalidate_snapshot(
    database: &mut SqliteConnection,
    label: &str,
) -> Result<(), ClientError> {
    diesel::delete(
        snapshot::table
            .find(label)
            .filter(diesel::dsl::not(snapshot::replaying)),
    )
    .execute(database)?;
    diesel::update(snapshot::table.find(label))
        .set(snapshot::complete.eq(false))
        .execute(database)?;
    Ok(())
}

pub(crate) fn invalidate_all(database: &mut SqliteConnection) -> Result<(), ClientError> {
    diesel::delete(snapshot::table).execute(database)?;
    Ok(())
}

pub(crate) fn membership_snapshots(
    database: &mut SqliteConnection,
    completed_only: bool,
) -> Result<Vec<String>, ClientError> {
    let labels = snapshot::table
        .filter(snapshot::id.like(format!("{}%", crate::MEMBERSHIP_LABEL_PREFIX)))
        .select(snapshot::id);
    Ok(if completed_only {
        labels.filter(snapshot::complete).load(database)?
    } else {
        labels.load(database)?
    })
}

pub(crate) fn completed_memberships(
    database: &mut SqliteConnection,
) -> Result<Vec<String>, ClientError> {
    Ok(membership_snapshots(database, true)?
        .iter()
        .filter_map(|label| label.strip_prefix(crate::MEMBERSHIP_LABEL_PREFIX))
        .map(str::to_owned)
        .collect())
}

fn invalidate_expired(database: &mut SqliteConnection, label: &str) -> Result<(), ClientError> {
    if expired(database)?.iter().any(|ended| ended == label) {
        invalidate_snapshot(database, label)?;
    }
    Ok(())
}

diesel::joinable!(subscription -> query_text (query_id));
diesel::joinable!(bind -> subscription (subscription_id));
diesel::allow_tables_to_appear_in_same_query!(query_text, subscription, bind);

/// Discriminants for [`SqliteValue`], stored beside the bytes so a value reads
/// back as the storage class it went in as. An integer that returned as text
/// would change what the server matches.
const KIND_NULL: i32 = 0;
const KIND_INTEGER: i32 = 1;
const KIND_REAL: i32 = 2;
const KIND_TEXT: i32 = 3;
const KIND_BLOB: i32 = 4;

/// Split a bind value into its stored discriminant and bytes.
fn encode_bind(value: &SqliteValue) -> (i32, Option<Vec<u8>>) {
    match value {
        SqliteValue::Null => (KIND_NULL, None),
        SqliteValue::Integer(n) => (KIND_INTEGER, Some(n.to_be_bytes().to_vec())),
        SqliteValue::Real(f) => (KIND_REAL, Some(f.to_be_bytes().to_vec())),
        SqliteValue::Text(s) => (KIND_TEXT, Some(s.as_bytes().to_vec())),
        SqliteValue::Blob(b) => (KIND_BLOB, Some(b.clone())),
    }
}

/// The canonical resting-table encoding of a bind list: every value in
/// placeholder order, each as its [`encode_bind`] discriminant byte followed
/// by a big-endian length and the value's bytes. This is the exact-identity
/// form the `_connetto_stat_<query_id>` resting tables key rows on, so a
/// restart finds the row a live push wrote. One function so the upsert and
/// the lookup share it.
pub(crate) fn encode_binds(binds: &[SqliteValue]) -> Vec<u8> {
    let mut out = Vec::new();
    for value in binds {
        let (kind, bytes) = encode_bind(value);
        out.push(u8::try_from(kind).unwrap_or_default());
        let payload = bytes.as_deref().unwrap_or(&[]);
        let len = u64::try_from(payload.len()).unwrap_or(u64::MAX);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(payload);
    }
    out
}

/// The stored form of a declared shape.
const fn shape_code(shape: SubscriptionShape) -> i32 {
    match shape {
        SubscriptionShape::Rows => 0,
        SubscriptionShape::Scalar => 1,
        SubscriptionShape::Groups => 2,
    }
}

/// The declared shape `code` stores.
fn shape_of(code: i32) -> Result<SubscriptionShape, ClientError> {
    match code {
        0 => Ok(SubscriptionShape::Rows),
        1 => Ok(SubscriptionShape::Scalar),
        2 => Ok(SubscriptionShape::Groups),
        _ => Err(ClientError::Session(
            "a persisted subscription shape is malformed".to_owned(),
        )),
    }
}

/// Rebuild a bind value from its stored discriminant and bytes.
fn decode_bind(kind: i32, value: Option<Vec<u8>>) -> Result<SqliteValue, ClientError> {
    let malformed = || ClientError::Session("a persisted bind value is malformed".to_owned());
    match kind {
        KIND_NULL => Ok(SqliteValue::Null),
        KIND_INTEGER => {
            let bytes = value.ok_or_else(malformed)?;
            Ok(SqliteValue::Integer(i64::from_be_bytes(
                bytes.try_into().map_err(|_| malformed())?,
            )))
        }
        KIND_REAL => {
            let bytes = value.ok_or_else(malformed)?;
            Ok(SqliteValue::Real(f64::from_be_bytes(
                bytes.try_into().map_err(|_| malformed())?,
            )))
        }
        KIND_TEXT => {
            let bytes = value.ok_or_else(malformed)?;
            Ok(SqliteValue::Text(
                String::from_utf8(bytes).map_err(|_| malformed())?,
            ))
        }
        KIND_BLOB => Ok(SqliteValue::Blob(value.ok_or_else(malformed)?)),
        _ => Err(malformed()),
    }
}

/// How long a watch-backed subscription outlives its last handle by default.
/// Navigating away and back inside this window pays no fresh snapshot.
pub const DEFAULT_GRACE: Duration = Duration::from_mins(5);

/// The longest grace any watch may ask for. Wanting to outlive this is by
/// definition a `Kept` declaration, and the cap is what enforces that
/// boundary mechanically rather than by documentation.
pub const MAX_GRACE: Duration = Duration::from_mins(10);

/// One row of the join behind [`declared`]: id, query text, stop moment,
/// grace, shape.
type DeclaredRow = (String, String, Option<i64>, i64, i32);

/// One persisted subscription and what keeps it alive.
pub(crate) struct Declared {
    /// The client-assigned wire id.
    pub sub_id: String,
    /// What it subscribes to.
    pub spec: SubscriptionSpec,
    /// Whether the subscription still wants its rows: always while a stored
    /// declaration holds it, a watch while held and until its grace runs out.
    pub live: bool,
}

/// Record `spec` under `sub_id`, replacing any record already there.
///
/// # Errors
///
/// [`ClientError::Session`] when the replica rejects the write.
pub(crate) fn remember(
    db: &mut SqliteConnection,
    sub_id: &str,
    spec: &SubscriptionSpec,
    grace: Duration,
) -> Result<(), ClientError> {
    let grace_secs = i64::try_from(grace.min(MAX_GRACE).as_secs()).unwrap_or(0);
    db.transaction(|conn| {
        // Insert-or-ignore then select, rather than a returning clause, so the
        // shared row is reused when a second subscription declares the same
        // query text.
        diesel::insert_or_ignore_into(query_text::table)
            .values(query_text::sql.eq(&spec.query))
            .execute(conn)?;
        let query_id: i32 = query_text::table
            .filter(query_text::sql.eq(&spec.query))
            .select(query_text::id)
            .first(conn)?;

        if let Some((previous, binds)) = identity_of(conn, sub_id)? {
            if previous == query_id && binds == spec.binds {
                invalidate_expired(conn, sub_id)?;
            } else {
                invalidate_snapshot(conn, sub_id)?;
            }
        }

        // Declaring is also re-claiming: a record inside its grace goes back to
        // held rather than staying on a countdown nobody is waiting out.
        diesel::insert_into(subscription::table)
            .values((
                subscription::id.eq(sub_id),
                subscription::query_id.eq(query_id),
                subscription::stopped_at.eq(None::<i64>),
                subscription::grace_secs.eq(grace_secs),
                subscription::shape.eq(shape_code(spec.shape)),
            ))
            .on_conflict(subscription::id)
            .do_update()
            .set((
                subscription::query_id.eq(query_id),
                subscription::stopped_at.eq(None::<i64>),
                subscription::grace_secs.eq(grace_secs),
                subscription::shape.eq(shape_code(spec.shape)),
            ))
            .execute(conn)?;

        // A redeclared id keeps no stale tail of binds from a longer previous
        // spec, which would change the query's meaning on replay.
        diesel::delete(bind::table.filter(bind::subscription_id.eq(sub_id))).execute(conn)?;
        for (position, value) in spec.binds.iter().enumerate() {
            let position = i32::try_from(position).map_err(|_| {
                diesel::result::Error::QueryBuilderError(
                    "a subscription cannot carry that many bind values".into(),
                )
            })?;
            let (kind, bytes) = encode_bind(value);
            diesel::insert_into(bind::table)
                .values((
                    bind::subscription_id.eq(sub_id),
                    bind::position.eq(position),
                    bind::kind.eq(kind),
                    bind::value.eq(bytes),
                ))
                .execute(conn)?;
        }
        Ok(())
    })
}

/// Drop the record for `sub_id`, and the query text with it once no
/// subscription refers to it and its resting table holds no row. The
/// statistic's resting table goes with its query text.
///
/// # Errors
///
/// [`ClientError::Session`] when the replica rejects the write.
pub(crate) fn forget(db: &mut SqliteConnection, sub_id: &str) -> Result<(), ClientError> {
    db.transaction::<_, ClientError, _>(|conn| {
        diesel::delete(bind::table.filter(bind::subscription_id.eq(sub_id))).execute(conn)?;
        invalidate_snapshot(conn, sub_id)?;
        diesel::delete(subscription::table.filter(subscription::id.eq(sub_id))).execute(conn)?;
        let orphans = query_text::table
            .left_join(subscription::table)
            .filter(subscription::id.nullable().is_null())
            .select(query_text::id)
            .load::<i32>(conn)?;
        // A rested answer keeps its query text alive past the subscription
        // that produced it: an aggregate carries zero grace, so this sweep
        // runs the moment its last handle drops, and deleting the text would
        // strand the resting table a later restart reads through.
        let mut deletable = Vec::with_capacity(orphans.len());
        for query_id in orphans {
            if !crate::aggregates::holds_rows(conn, query_id)? {
                crate::aggregates::drop_table(conn, query_id)?;
                deletable.push(query_id);
            }
        }
        diesel::delete(query_text::table.filter(query_text::id.eq_any(deletable))).execute(conn)?;
        Ok(())
    })
}

/// Whether a record names `sub_id`, live or ended.
///
/// # Errors
///
/// [`ClientError::Session`] when the replica cannot be read.
pub(crate) fn is_declared(db: &mut SqliteConnection, sub_id: &str) -> Result<bool, ClientError> {
    Ok(diesel::select(diesel::dsl::exists(
        subscription::table.filter(subscription::id.eq(sub_id)),
    ))
    .get_result(db)?)
}

/// The query identity a subscription id names: the shared `_connetto_query`
/// row id and the binds in placeholder order, or `None` when no record names
/// it. The resting table keys server-computed values on this identity rather
/// than the run-local subscription id, so a value survives past its
/// subscription and is found again after a restart mints fresh ids (R83).
///
/// # Errors
///
/// [`ClientError::Session`] when the replica cannot be read, or when a stored
/// bind value does not decode.
pub(crate) fn identity_of(
    db: &mut SqliteConnection,
    sub_id: &str,
) -> Result<Option<(i32, Vec<SqliteValue>)>, ClientError> {
    let query_id: Option<i32> = subscription::table
        .filter(subscription::id.eq(sub_id))
        .select(subscription::query_id)
        .first(db)
        .optional()?;
    let Some(query_id) = query_id else {
        return Ok(None);
    };
    Ok(Some((query_id, binds_of(db, sub_id)?)))
}

/// The (query id, canonical binds blob) of every subscription on record, the
/// set the resting cap must never evict: a statistic still subscribed is still
/// watched.
///
/// # Errors
///
/// [`ClientError::Session`] when the replica cannot be read, or when a stored
/// bind value does not decode.
pub(crate) fn live_identities(
    db: &mut SqliteConnection,
) -> Result<Vec<(i32, Vec<u8>)>, ClientError> {
    let subs: Vec<(String, i32)> = subscription::table
        .select((subscription::id, subscription::query_id))
        .load(db)?;
    let mut out = Vec::with_capacity(subs.len());
    for (sub_id, query_id) in subs {
        out.push((query_id, encode_binds(&binds_of(db, &sub_id)?)));
    }
    Ok(out)
}

/// The binds of one subscription, in placeholder order.
fn binds_of(db: &mut SqliteConnection, sub_id: &str) -> Result<Vec<SqliteValue>, ClientError> {
    let stored: Vec<(i32, Option<Vec<u8>>)> = bind::table
        .filter(bind::subscription_id.eq(sub_id))
        .order(bind::position)
        .select((bind::kind, bind::value))
        .load(db)?;
    let mut binds = Vec::with_capacity(stored.len());
    for (kind, value) in stored {
        binds.push(decode_bind(kind, value)?);
    }
    Ok(binds)
}

/// Every persisted subscription, in declaration order.
///
/// # Errors
///
/// [`ClientError::Session`] when the replica cannot be read, or when a stored
/// bind value does not decode.
pub(crate) fn declared(db: &mut SqliteConnection) -> Result<Vec<Declared>, ClientError> {
    let now = now_secs(db)?;
    let held = crate::declarations::held(db)?;
    let rows: Vec<DeclaredRow> = subscription::table
        .inner_join(query_text::table)
        .select((
            subscription::id,
            query_text::sql,
            subscription::stopped_at,
            subscription::grace_secs,
            subscription::shape,
        ))
        .order(subscription::id)
        .load(db)?;

    let mut out = Vec::with_capacity(rows.len());
    for (sub_id, sql, stopped_at, grace_secs, shape) in rows {
        let stored: Vec<(i32, Option<Vec<u8>>)> = bind::table
            .filter(bind::subscription_id.eq(&sub_id))
            .order(bind::position)
            .select((bind::kind, bind::value))
            .load(db)?;
        let mut binds = Vec::with_capacity(stored.len());
        for (kind, value) in stored {
            binds.push(decode_bind(kind, value)?);
        }
        // A held subscription has no clock. A watch is live while held, and
        // after its last handle drops until the grace runs out. Nothing runs
        // to end it: the comparison is the expiry, which is how ban expiry and
        // provider token refresh already work in this codebase.
        let live = held.contains(&sub_id)
            || stopped_at.is_none_or(|stopped| now < stopped.saturating_add(grace_secs));
        out.push(Declared {
            sub_id,
            spec: SubscriptionSpec::new(sql)
                .with_binds(binds)
                .with_shape(shape_of(shape)?),
            live,
        });
    }
    Ok(out)
}

/// Start the grace countdown on `sub_id`, because its last handle dropped.
///
/// # Errors
///
/// [`ClientError::Session`] when the replica rejects the write.
pub(crate) fn release(db: &mut SqliteConnection, sub_id: &str) -> Result<(), ClientError> {
    let now = now_secs(db)?;
    diesel::update(subscription::table.filter(subscription::id.eq(sub_id)))
        .set(subscription::stopped_at.eq(Some(now)))
        .execute(db)?;
    Ok(())
}

/// Stop the grace countdown on `sub_id`, because a handle holds it again.
///
/// # Errors
///
/// [`ClientError::Session`] when the replica rejects the write.
pub(crate) fn hold(db: &mut SqliteConnection, sub_id: &str) -> Result<(), ClientError> {
    invalidate_expired(db, sub_id)?;
    diesel::update(subscription::table.filter(subscription::id.eq(sub_id)))
        .set(subscription::stopped_at.eq(None::<i64>))
        .execute(db)?;
    Ok(())
}

/// Start the grace countdown on every watch a previous run died still holding,
/// so an abandoned one retires while a re-claimed one is free.
///
/// Such a record has no stop moment, because nothing released it. Left as it
/// is it reads live for ever and [`expired`] can never return it, so the
/// server keeps a subscription nobody asked for. Anchoring here rather than in
/// the in-memory seed is what makes the countdown outlive this run too.
///
/// A subscription a stored declaration holds is excluded, since its clock is
/// the declaration's.
///
/// # Errors
///
/// [`ClientError::Session`] when the replica rejects the write.
pub(crate) fn anchor_launch(db: &mut SqliteConnection) -> Result<(), ClientError> {
    let now = now_secs(db)?;
    let held: Vec<String> = crate::declarations::held(db)?.into_iter().collect();
    diesel::update(
        subscription::table
            .filter(subscription::id.ne_all(held))
            .filter(subscription::stopped_at.is_null()),
    )
    .set(subscription::stopped_at.eq(Some(now)))
    .execute(db)?;
    Ok(())
}

/// End `sub_id` immediately: no grace, but the record stays. An
/// offline cancellation cannot evict the rows it strands (they could not be
/// re-fetched), so the record is kept for the next connected attach, whose
/// ended-record branch evicts and then forgets it. An ended record is never
/// replayed as a subscription, which preserves what forget-first bought.
///
/// # Errors
///
/// [`ClientError::Session`] when the replica rejects the write.
pub(crate) fn end(db: &mut SqliteConnection, sub_id: &str) -> Result<(), ClientError> {
    invalidate_snapshot(db, sub_id)?;
    let now = now_secs(db)?;
    diesel::update(subscription::table.filter(subscription::id.eq(sub_id)))
        .set((
            subscription::stopped_at.eq(Some(now)),
            subscription::grace_secs.eq(0_i64),
        ))
        .execute(db)?;
    Ok(())
}

/// Store the replica's `now` as the stop moment of every record whose stop the
/// clock has not reached, a wall clock stepped back, so its countdown runs from
/// `now` and outlives a restart (`docs/architecture/21-clocks.md`). The caller
/// holds the write exemption, as for every other `_connetto_subscription` write.
/// Returns whether any record moved.
///
/// # Errors
///
/// [`ClientError::Session`] when the replica rejects the read or the write.
pub(crate) fn reanchor_ahead(db: &mut SqliteConnection) -> Result<bool, ClientError> {
    let now = now_secs(db)?;
    let ahead = subscription::table.filter(subscription::stopped_at.gt(Some(now)));
    // The pump asks on every step, so the write lock is taken only on a step.
    if !diesel::select(diesel::dsl::exists(ahead)).get_result::<bool>(db)? {
        return Ok(false);
    }
    diesel::update(ahead)
        .set(subscription::stopped_at.eq(Some(now)))
        .execute(db)?;
    Ok(true)
}

/// Every watch whose grace has run out, so the caller can unsubscribe each and
/// drop its record. Reading this never deletes anything on its own.
///
/// # Errors
///
/// [`ClientError::Session`] when the replica cannot be read.
pub(crate) fn expired(db: &mut SqliteConnection) -> Result<Vec<String>, ClientError> {
    // One query returning ids, not a full load filtered in Rust: the pump asks
    // this on every step, and `declared` costs a further query per subscription
    // to rebuild its binds, which is work no expiry check needs.
    let now = now_secs(db)?;
    let held: Vec<String> = crate::declarations::held(db)?.into_iter().collect();
    Ok(subscription::table
        .filter(subscription::id.ne_all(held))
        .filter((subscription::stopped_at.assume_not_null() + subscription::grace_secs).le(now))
        .select(subscription::id)
        .load(db)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use diesel::connection::SimpleConnection;

    fn replica() -> SqliteConnection {
        let mut db = SqliteConnection::establish(":memory:").expect("open");
        install(&mut db).expect("ddl");
        db
    }

    /// Ids and specs, which is what most of these assert on.
    fn listed(db: &mut SqliteConnection) -> Vec<(String, SubscriptionSpec)> {
        declared(db)
            .expect("declared")
            .into_iter()
            .map(|record| (record.sub_id, record.spec))
            .collect()
    }

    fn watch(db: &mut SqliteConnection, id: &str, spec: &SubscriptionSpec) {
        remember(db, id, spec, DEFAULT_GRACE).expect("remember");
    }

    #[test]
    fn completion_follows_the_live_query_and_typed_binds() {
        let mut replica = replica();
        let query = "SELECT * FROM orders WHERE customer = ?";
        let integer = SubscriptionSpec::new(query).with_binds(vec![SqliteValue::Integer(1)]);
        let text = SubscriptionSpec::new(query).with_binds(vec![SqliteValue::Text("1".into())]);
        watch(&mut replica, "orders", &integer);
        begin_snapshot(&mut replica, "orders").expect("begin");
        finish_snapshot(&mut replica, "orders").expect("complete");
        release(&mut replica, "orders").expect("grace");
        watch(&mut replica, "orders", &integer);
        assert!(snapshot_complete(&mut replica, "orders").expect("reclaim"));
        watch(&mut replica, "orders", &text);
        assert!(!snapshot_complete(&mut replica, "orders").expect("typed bind"));
        begin_snapshot(&mut replica, "orders").expect("begin");
        let changed = SubscriptionSpec::new("SELECT * FROM items");
        watch(&mut replica, "orders", &changed);
        finish_snapshot(&mut replica, "orders").expect("late end");
        assert!(!snapshot_complete(&mut replica, "orders").expect("different query"));
        begin_snapshot(&mut replica, "orders").expect("begin");
        finish_snapshot(&mut replica, "orders").expect("complete");
        end(&mut replica, "orders").expect("end watch");
        watch(&mut replica, "orders", &changed);
        assert!(!snapshot_complete(&mut replica, "orders").expect("new interest"));
    }

    /// Every storage class survives the round trip as itself. A value that
    /// changed class would silently change which rows the server matches.
    #[test]
    fn every_bind_kind_round_trips() {
        let mut db = replica();
        let spec = SubscriptionSpec::new(
            "SELECT * FROM orders WHERE a = ? AND b = ? AND c = ? AND d = ? AND e = ?",
        )
        .with_binds(vec![
            SqliteValue::Null,
            SqliteValue::Integer(-9_007_199_254_740_993),
            SqliteValue::Real(0.1 + 0.2),
            SqliteValue::Text("caf\u{e9}".to_owned()),
            SqliteValue::Blob(vec![0, 255, 128]),
        ]);
        watch(&mut db, "wire-0", &spec);
        assert_eq!(listed(&mut db), vec![("wire-0".to_owned(), spec)]);
    }

    /// A replayed record declares the shape it was declared with, since the
    /// server refuses a computed watch replayed as rows.
    #[test]
    fn every_declared_shape_round_trips() {
        let mut db = replica();
        let specs = [
            SubscriptionSpec::new("SELECT * FROM orders"),
            SubscriptionSpec::new("SELECT COUNT(*) FROM orders")
                .with_shape(SubscriptionShape::Scalar),
            SubscriptionSpec::new("SELECT status, COUNT(*) FROM orders GROUP BY status")
                .with_shape(SubscriptionShape::Groups),
        ];
        for (position, spec) in specs.iter().enumerate() {
            watch(&mut db, &format!("wire-{position}"), spec);
        }
        let replayed: Vec<SubscriptionSpec> =
            listed(&mut db).into_iter().map(|(_, spec)| spec).collect();
        assert_eq!(replayed, specs);
    }

    /// A stored shape no declaration writes fails the replay instead of
    /// replaying the watch under a guessed shape.
    #[test]
    fn an_unknown_stored_shape_fails_the_replay() {
        let mut db = replica();
        watch(
            &mut db,
            "wire-0",
            &SubscriptionSpec::new("SELECT * FROM orders"),
        );
        db.batch_execute("UPDATE _connetto_subscription SET shape = 3")
            .expect("corrupt the shape");
        assert!(matches!(declared(&mut db), Err(ClientError::Session(_))));
    }

    /// Two subscriptions differing only in a bind value share one row of query
    /// text, which is the reason the schema is normalised at all.
    #[test]
    fn a_shared_query_is_stored_once() {
        let mut db = replica();
        let sql = "SELECT * FROM orders WHERE customer = ?";
        for (id, customer) in [("wire-0", 1_i64), ("wire-1", 2)] {
            watch(
                &mut db,
                id,
                &SubscriptionSpec::new(sql).with_binds(vec![SqliteValue::Integer(customer)]),
            );
        }
        let texts: i64 = query_text::table
            .count()
            .get_result(&mut db)
            .expect("count");
        assert_eq!(texts, 1, "one row of text for two subscriptions");
        assert_eq!(listed(&mut db).len(), 2);
    }

    /// Forgetting one subscription leaves a sibling over the same query intact,
    /// and reclaims the text only once nothing refers to it.
    #[test]
    fn forgetting_one_leaves_its_sibling_alone() {
        let mut db = replica();
        let spec = SubscriptionSpec::new("SELECT * FROM orders");
        watch(&mut db, "wire-0", &spec);
        watch(&mut db, "wire-1", &spec);

        forget(&mut db, "wire-0").expect("forget");
        assert_eq!(listed(&mut db), vec![("wire-1".to_owned(), spec)]);
        let texts: i64 = query_text::table
            .count()
            .get_result(&mut db)
            .expect("count");
        assert_eq!(texts, 1, "the sibling still needs the text");

        forget(&mut db, "wire-1").expect("forget");
        assert!(
            listed(&mut db).is_empty(),
            "forgetting the last sibling leaves no declared subscription"
        );
        let texts: i64 = query_text::table
            .count()
            .get_result(&mut db)
            .expect("count");
        assert_eq!(texts, 0, "nothing refers to the text any more");
    }

    /// Redeclaring an id replaces its binds rather than appending to them.
    #[test]
    fn redeclaring_an_id_does_not_keep_a_stale_tail() {
        let mut db = replica();
        watch(
            &mut db,
            "wire-0",
            &SubscriptionSpec::new("SELECT * FROM orders WHERE a = ? AND b = ?")
                .with_binds(vec![SqliteValue::Integer(1), SqliteValue::Integer(2)]),
        );
        let narrowed = SubscriptionSpec::new("SELECT * FROM orders WHERE a = ?")
            .with_binds(vec![SqliteValue::Integer(1)]);
        watch(&mut db, "wire-0", &narrowed);
        assert_eq!(listed(&mut db), vec![("wire-0".to_owned(), narrowed)]);
    }

    /// A held watch is live, a released one stays live inside its grace, and it
    /// expires once past it. The grace is measured by the replica's own clock,
    /// so a zero grace is the only value a test can assert on without waiting.
    #[test]
    fn a_watch_expires_only_once_its_grace_has_run_out() {
        let mut db = replica();
        let spec = SubscriptionSpec::new("SELECT * FROM orders");

        remember(&mut db, "wire-0", &spec, Duration::from_secs(600)).expect("remember");
        assert!(expired(&mut db).expect("expired").is_empty(), "held");

        release(&mut db, "wire-0").expect("release");
        assert!(
            expired(&mut db).expect("expired").is_empty(),
            "dropped, but well inside a ten minute grace"
        );

        remember(&mut db, "wire-1", &spec, Duration::ZERO).expect("remember");
        release(&mut db, "wire-1").expect("release");
        assert_eq!(
            expired(&mut db).expect("expired"),
            vec!["wire-1".to_owned()],
            "no grace at all, so dropping ends it at once"
        );
    }

    /// A wall step after the drop leaves the stop moment ahead of the
    /// replica's clock, and the countdown must not run from that future
    /// moment, or a step back a week keeps a dropped watch streaming the
    /// whole week. The first read stores a stop at the current clock, so
    /// the re-anchored countdown outlives a restart.
    #[test]
    fn a_clock_stepped_back_reanchors_a_dropped_watch() {
        let mut db = replica();
        let spec = SubscriptionSpec::new("SELECT * FROM orders");
        remember(&mut db, "wire-0", &spec, DEFAULT_GRACE).expect("remember");
        release(&mut db, "wire-0").expect("release");

        // The step itself: the row keeps the pre-step stop, a week ahead of
        // what the clock reads now.
        let stopped = now_secs(&mut db).expect("now") + 7 * 24 * 3600;
        diesel::update(subscription::table.filter(subscription::id.eq("wire-0")))
            .set(subscription::stopped_at.eq(Some(stopped)))
            .execute(&mut db)
            .expect("step the clock back");

        reanchor_ahead(&mut db).expect("re-anchor");
        let records = declared(&mut db).expect("declared");
        assert!(records[0].live, "still inside the re-anchored grace");
        assert!(
            expired(&mut db).expect("expired").is_empty(),
            "the re-anchored grace has not run out"
        );
        let stored: i64 = subscription::table
            .filter(subscription::id.eq("wire-0"))
            .select(subscription::stopped_at.assume_not_null())
            .first(&mut db)
            .expect("read stop");
        assert!(
            stored <= now_secs(&mut db).expect("now"),
            "the countdown runs from the current clock, not the future stop"
        );
        assert_ne!(
            stored, stopped,
            "the future stop is replaced rather than kept"
        );
    }

    /// An ended record carries no grace, so a step back after its end must
    /// not hold it back. The next read re-anchors it, and it expires at
    /// once.
    #[test]
    fn a_clock_stepped_back_does_not_hold_back_an_ended_record() {
        let mut db = replica();
        let spec = SubscriptionSpec::new("SELECT * FROM orders");
        remember(&mut db, "wire-0", &spec, DEFAULT_GRACE).expect("remember");
        end(&mut db, "wire-0").expect("end");
        let stopped = now_secs(&mut db).expect("now") + 7 * 24 * 3600;
        diesel::update(subscription::table.filter(subscription::id.eq("wire-0")))
            .set(subscription::stopped_at.eq(Some(stopped)))
            .execute(&mut db)
            .expect("step the clock back");

        reanchor_ahead(&mut db).expect("re-anchor");
        assert_eq!(
            expired(&mut db).expect("expired"),
            vec!["wire-0".to_owned()],
            "no grace at all, so the re-anchored stop is already past"
        );
    }

    /// Re-declaring inside the grace re-claims the record rather than leaving
    /// it counting down, which is what makes navigating away and back free.
    #[test]
    fn redeclaring_inside_the_grace_reclaims_it() {
        let mut db = replica();
        let spec = SubscriptionSpec::new("SELECT * FROM orders");
        remember(&mut db, "wire-0", &spec, Duration::ZERO).expect("remember");
        release(&mut db, "wire-0").expect("release");
        assert_eq!(expired(&mut db).expect("expired").len(), 1);

        remember(&mut db, "wire-0", &spec, Duration::ZERO).expect("remember");
        assert!(
            expired(&mut db).expect("expired").is_empty(),
            "re-declaring clears the stop moment"
        );
    }

    /// A grace beyond the cap is clamped rather than refused, because the cap
    /// is what stops a grace becoming a second pin.
    #[test]
    fn a_grace_past_the_cap_is_clamped() {
        let mut db = replica();
        let spec = SubscriptionSpec::new("SELECT * FROM orders");
        remember(&mut db, "wire-0", &spec, Duration::from_hours(24)).expect("remember");
        let stored: i64 = subscription::table
            .filter(subscription::id.eq("wire-0"))
            .select(subscription::grace_secs)
            .first(&mut db)
            .expect("read grace");
        assert_eq!(
            stored,
            i64::try_from(MAX_GRACE.as_secs()).expect("cap fits")
        );
    }

    /// Hold `sub_id` for a stored declaration, as a `Kept` one holds its rows.
    fn hold_for_declaration(db: &mut SqliteConnection, sub_id: &str) {
        db.batch_execute(&format!(
            "INSERT INTO _connetto_declaration_hold (declaration_id, subscription_id) \
             VALUES (1, '{sub_id}')"
        ))
        .expect("hold");
    }

    /// A subscription a stored declaration holds has no clock: it survives a
    /// drop that would expire any watch, and ends once the hold goes.
    #[test]
    fn a_held_subscription_outlives_a_drop_until_its_hold_goes() {
        let mut db = replica();
        let spec = SubscriptionSpec::new("SELECT * FROM orders WHERE id = 1");
        remember(&mut db, "wire-0", &spec, Duration::ZERO).expect("remember");
        hold_for_declaration(&mut db, "wire-0");
        release(&mut db, "wire-0").expect("release");
        assert!(
            expired(&mut db).expect("expired").is_empty(),
            "a held subscription ignores the countdown a drop starts"
        );
        assert!(
            declared(&mut db).expect("declared")[0].live,
            "and stays live"
        );

        db.batch_execute("DELETE FROM _connetto_declaration_hold")
            .expect("release the hold");
        assert_eq!(
            expired(&mut db).expect("expired"),
            vec!["wire-0".to_owned()],
            "without its hold it is back on the grace path, and its grace has passed"
        );
    }

    /// The launch anchor: a watch with no stop moment gets one, a held
    /// subscription does not, and a countdown already running is not
    /// restarted.
    ///
    /// The held case is the load-bearing one. A stored declaration's
    /// subscription may carry zero grace, so anchoring it would leave a
    /// record that ends the moment its hold goes for any reason.
    #[test]
    fn the_launch_anchor_starts_watches_and_spares_held_subscriptions() {
        let mut db = replica();
        let spec = SubscriptionSpec::new("SELECT * FROM orders");
        remember(&mut db, "wire-0", &spec, Duration::ZERO).expect("remember");
        remember(&mut db, "wire-1", &spec, Duration::ZERO).expect("remember");
        hold_for_declaration(&mut db, "wire-1");
        remember(&mut db, "wire-2", &spec, Duration::from_secs(300)).expect("remember");
        release(&mut db, "wire-2").expect("release");
        let released_at = stopped_at(&mut db, "wire-2");

        assert!(
            expired(&mut db).expect("expired").is_empty(),
            "control: nothing has a stop moment except the one just released, \
             whose grace has not run out"
        );
        anchor_launch(&mut db).expect("anchor");

        assert_eq!(
            expired(&mut db).expect("expired"),
            vec!["wire-0".to_owned()],
            "the zero-grace watch the run died holding is now past its grace"
        );
        assert_eq!(
            stopped_at(&mut db, "wire-1"),
            None,
            "the held subscription keeps no stop moment"
        );
        assert_eq!(
            stopped_at(&mut db, "wire-2"),
            released_at,
            "a countdown already running is left where it was"
        );
    }

    /// The stop moment recorded for `sub_id`.
    fn stopped_at(db: &mut SqliteConnection, sub_id: &str) -> Option<i64> {
        subscription::table
            .filter(subscription::id.eq(sub_id))
            .select(subscription::stopped_at)
            .first(db)
            .expect("read stop moment")
    }
}
