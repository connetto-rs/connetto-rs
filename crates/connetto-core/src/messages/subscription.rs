//! Subscription registration, cancellation, and snapshot delimiters.
//!
//! The subscription language is a SQLite-dialect `SELECT`, the same dialect the
//! client runs against its local replica, with `?` placeholders accompanied by
//! typed [`SqliteValue`]s in placeholder order. The server substitutes the binds
//! into the parsed statement, reverse-translates it to Postgres, and hands that
//! to `subql` for parsing (Q4.1). Row-level and aggregate subscriptions share
//! this envelope, which carries the shape the caller declared. The server
//! classifies the query itself and refuses a declaration that disagrees.

use serde::{Deserialize, Serialize};

use crate::CallerKind;
use crate::cursor::Cursor;

/// One value in one of the five SQLite storage classes. A subscription's
/// binds travel as these, in placeholder order, since a diesel query rendered
/// against the client's replica can produce nothing else, and so do the cells
/// of a server-computed answer, each in the form the replica stores its
/// column in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum SqliteValue {
    /// SQL `NULL`.
    Null,
    /// An `INTEGER` value.
    Integer(i64),
    /// A `REAL` value.
    Real(f64),
    /// A `TEXT` value.
    Text(String),
    /// A `BLOB` value.
    Blob(#[serde(with = "serde_bytes")] Vec<u8>),
}

/// The answer layout a subscription's caller reads, declared with the
/// subscription and checked by the server against the query.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SubscriptionShape {
    /// Rows: a projection the replica holds, or rows the server computes.
    #[default]
    Rows,
    /// One aggregated answer row with no `GROUP BY`.
    Scalar,
    /// A keyed map: the `GROUP BY` expressions as the leading select items
    /// and the aggregate as the last one.
    Groups,
}

impl SubscriptionShape {
    /// The lowercase name a refusal detail calls the shape by.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rows => "rows",
            Self::Scalar => "scalar",
            Self::Groups => "groups",
        }
    }
}

/// The observation contract handed to `subql` at registration time.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubscriptionSpec {
    /// Full `SELECT` in the client's SQLite dialect. The server
    /// reverse-translates it to Postgres, classifies its shape, and rejects
    /// untranslatable or unsupported syntax, or a shape other than
    /// [`shape`](Self::shape), at registration time.
    pub query: String,
    /// Values for the `?` placeholders in `query`, in placeholder order. Empty
    /// when the query has no placeholders.
    #[serde(default)]
    pub binds: Vec<SqliteValue>,
    /// The answer layout the caller reads.
    #[serde(default)]
    pub shape: SubscriptionShape,
}

impl SubscriptionSpec {
    /// Build a row subscription.
    pub fn new(query: impl Into<String>) -> Self {
        Self {
            query: query.into(),
            binds: Vec::new(),
            shape: SubscriptionShape::Rows,
        }
    }

    /// Declare the answer layout the caller reads.
    #[must_use]
    pub const fn with_shape(mut self, shape: SubscriptionShape) -> Self {
        self.shape = shape;
        self
    }

    /// Attach the values for the query's `?` placeholders, in placeholder order.
    #[must_use]
    pub fn with_binds(mut self, binds: Vec<SqliteValue>) -> Self {
        self.binds = binds;
        self
    }
}

/// Client registers a new subscription.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Subscribe {
    /// Client-chosen id, unique per session. Correlates snapshot and update messages.
    pub sub_id: String,
    /// What the client wants to observe.
    pub spec: SubscriptionSpec,
    /// Whether this exact subscription id, query and typed binds have a completed snapshot.
    pub snapshot_complete: bool,
}

/// Client cancels a subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unsubscribe {
    /// Id of the subscription being cancelled. Server tolerates unknown ids
    /// silently (idempotent).
    pub sub_id: String,
}

/// Server refuses a subscription, or ends a live one, because the caller's
/// kind holds no privilege to read a table it names (R108).
///
/// Only a table some kind's client copy carries is named here, since every
/// application binary already ships every kind's copy. A table no kind may
/// read is refused with the fixed [`SUBSCRIPTION_REFUSED`](super::SUBSCRIPTION_REFUSED)
/// instead, which discloses nothing about whether it exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionNotGranted {
    /// The refused subscription.
    pub sub_id: String,
    /// The table the kind may not read, by its catalog name.
    pub table: String,
    /// The caller's kind.
    pub kind: CallerKind,
}

/// Server announces a membership subscription it opened on the client's
/// behalf (R27 decisions 3, 4 and 7).
///
/// A subscription whose filter narrows through a membership table needs that
/// table's rows on the replica, both for the offline answer and for the
/// policy view a translated schema reads, so the server opens one standing
/// subscription over the caller's own membership rows and tells the client
/// with this frame, ahead of its `SnapshotBegin`. The client keeps the table
/// out of the application-facing changed-tables signal, unconditionally. The
/// subscription is the server's: it is counted against the caller's
/// allowance, reopened when a term subscription registers again, and closed
/// with [`MembershipClosed`] once no term subscription needs it, so the
/// client never re-declares it. The server sends the frame again when another
/// term subscription joins one already open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipOpened {
    /// The hidden subscription's label, server-chosen and stable per
    /// membership table: `connetto-membership:<member_table>`.
    pub sub_id: String,
    /// The membership table it reads, by its catalog name, which is the
    /// table the client hides from the changed-tables signal.
    pub member_table: String,
    /// The client's own subscriptions it serves, every one of them each time
    /// the frame is sent.
    pub terms: Vec<String>,
}

/// Server ends a membership subscription it opened, whose rows the client
/// then stops holding (R27). Nothing addressed to the label follows, unless
/// the server announces it again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MembershipClosed {
    /// The label [`MembershipOpened`] announced.
    pub sub_id: String,
}

/// Server marks the start of an initial snapshot for a subscription.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotBegin {
    /// Subscription this snapshot belongs to.
    pub sub_id: String,
}

/// Completes an initial snapshot or row catch-up and pins its resume point.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotEnd {
    /// Subscription whose delivery completed.
    pub sub_id: String,
    /// Snapshot read position or row catch-up ceiling, including an empty replay.
    pub cursor: Cursor,
}
