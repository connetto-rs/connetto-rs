//! The waking and kept declarations a client keeps at the server, and the
//! answers it gets (R101).
//!
//! A client sends any of them only to a server whose
//! [`HandshakeAck::durable`](super::HandshakeAck::durable) is set. A
//! declaration is named by its stable name and its binds, and at most one
//! instance of it lives per session, its id the revision a later operation
//! names.

use serde::{Deserialize, Serialize};

use super::subscription::{SqliteValue, SubscriptionSpec};

/// What a waking declaration's part of an alert shows (R101 design decision 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DurableAlert {
    /// The application's `on_wake` decides on the device, and the server adds
    /// no text.
    App,
    /// This text, the same for every change.
    Fixed(String),
    /// The text the deployment's renderer for the declaration's name makes
    /// from the current answer.
    Server,
}

/// Client declares a waking query, or replaces the live instance of the same
/// name and binds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DurableDeclare {
    /// Client-chosen id, which the answer quotes.
    pub request_id: String,
    /// The declaration's stable name.
    pub name: String,
    /// The query, whose binds are the declaration's key.
    pub spec: SubscriptionSpec,
    /// The instance the client last saw for this name and binds, absent when
    /// it saw none.
    pub observed: Option<u64>,
    /// What the declaration's part of an alert shows.
    pub alert: DurableAlert,
}

/// Client ends the live instance of a declaration, as a release or as a move
/// to `Kept` that keeps the declaration on the client.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DurableEnd {
    /// Client-chosen id, which the answer quotes.
    pub request_id: String,
    /// The declaration's stable name.
    pub name: String,
    /// The declaration's key.
    pub binds: Vec<SqliteValue>,
    /// The instance the client last saw, which must still be the live one.
    pub observed: u64,
}

/// Server answers one declaration or end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableAnswer {
    /// The request this answers.
    pub request_id: String,
    /// What happened.
    pub outcome: DurableOutcome,
}

/// What a declaration or an end did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DurableOutcome {
    /// The declaration's live instance is this one.
    Declared {
        /// The live instance, the revision a later end names.
        instance: u64,
    },
    /// The instance ended, or none was live.
    Ended,
    /// Another instance replaced the observed one, and it stays.
    Conflict {
        /// The live instance.
        current: u64,
    },
    /// The server refused the declaration.
    Refused(DurableRefusal),
    /// The session spent its allowance, so nothing was tried.
    RateLimited {
        /// How long to wait before sending it again.
        retry_after_ms: u64,
    },
    /// The outcome is unknown, so the client lists the declaration at its next
    /// attach.
    Unsettled,
}

/// Why the server refused a declaration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DurableRefusal {
    /// The deployment hosts no durable engine.
    Unhosted,
    /// The session holds as many live instances as the deployment allows.
    Limit,
    /// The session is no longer live.
    Expired,
    /// The query, or the read rule its caller reads it under, is one the
    /// durable engine cannot hold.
    Unsupported,
}

/// Client lists its waking declarations at attach, so the server says what
/// became of each.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DurableList {
    /// Client-chosen id, which the answer quotes.
    pub request_id: String,
    /// The declarations, in the order the answer follows.
    pub declarations: Vec<DurableListed>,
}

/// One declaration of a [`DurableList`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DurableListed {
    /// The declaration's stable name.
    pub name: String,
    /// The declaration's key.
    pub binds: Vec<SqliteValue>,
}

/// Server answers a [`DurableList`], one state per declaration in its order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableListAnswer {
    /// The list this answers.
    pub request_id: String,
    /// What became of each declaration.
    pub states: Vec<DurableState>,
}

/// What became of one listed declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DurableState {
    /// This instance is live.
    Live {
        /// The live instance.
        instance: u64,
        /// The newest change the client has not acknowledged.
        unread: Option<DurableBoundary>,
    },
    /// The latest instance retired.
    Retired(DurableCause),
    /// The server holds no instance of the declaration.
    Unknown,
}

/// Server tells a session an instance of its retired.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableRetired {
    /// The retired instance.
    pub instance: u64,
    /// Why it retired.
    pub cause: DurableCause,
}

/// Why an instance retired.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DurableCause {
    /// The deployment's stored engine belonged to another cluster, slot or
    /// authority, so declaring again admits it afresh.
    Context,
    /// The change feed skipped commits the engine never folded, so declaring
    /// again admits it afresh.
    FeedGap,
    /// Its owner no longer authorizes it.
    Denied,
    /// Its query no longer verifies under the deployment's rules.
    Operator,
    /// The engine failed to fold a commit.
    Engine,
    /// A table it reads was refused.
    TableRefused,
    /// Its owner released it.
    Released,
    /// A newer declaration of the same name and binds replaced it.
    Replaced,
    /// Its owner moved it to `Kept`.
    Kept,
    /// An edit of the RLS policies it reads no longer allows it.
    PoliciesChanged,
}

/// Client acknowledges the changes of an instance through a boundary the
/// server sent, once it caught up and its `on_wake` ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DurableAcknowledge {
    /// The instance.
    pub instance: u64,
    /// The boundary, as the server sent it.
    pub through: DurableBoundary,
}

/// A position in the server's change stream, which a client only echoes back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DurableBoundary {
    commit_lsn: u64,
    xid: u32,
}

impl DurableBoundary {
    /// The boundary of the commit at `commit_lsn` in transaction `xid`.
    #[must_use]
    pub const fn new(commit_lsn: u64, xid: u32) -> Self {
        Self { commit_lsn, xid }
    }

    /// The commit's log position.
    #[must_use]
    pub const fn commit_lsn(self) -> u64 {
        self.commit_lsn
    }

    /// The commit's transaction.
    #[must_use]
    pub const fn xid(self) -> u32 {
        self.xid
    }
}
