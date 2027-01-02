//! Requests on the forks, proposals and revisions of a root.
//!
//! A root is a live row that owns other rows, such as a template with its
//! steps. Each request names the root's table and one key, and the server
//! answers it with a [`SuggestionAnswer`] once the database settled it. A
//! request over the server's capacity is answered with
//! [`RateLimited`](super::RateLimited) carrying its `request_id` instead.

use serde::{Deserialize, Serialize};

/// A row of `resources` or `grantees` identified within its namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ResourceKey {
    /// The namespace containing the row.
    pub namespace_id: rosetta_uuid::Uuid,
    /// The row within its namespace.
    pub id: rosetta_uuid::Uuid,
}

/// Client copies a live root into a new private fork.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForkRoot {
    /// Client-chosen correlation token, echoed by the answer.
    pub request_id: String,
    /// The root's table.
    pub root_table: String,
    /// The live root.
    pub live: ResourceKey,
}

/// Client merges the current live root into a fork it writes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshFork {
    /// Client-chosen correlation token, echoed by the answer.
    pub request_id: String,
    /// The root's table.
    pub root_table: String,
    /// The fork.
    pub fork: ResourceKey,
}

/// Client submits a fork it administers for review.
///
/// The first submission of a fork names at least one recipient. A later one
/// names none, and its proposal goes to the recipients the submission has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitFork {
    /// Client-chosen correlation token, echoed by the answer.
    pub request_id: String,
    /// The root's table.
    pub root_table: String,
    /// The fork.
    pub fork: ResourceKey,
    /// The users who may decide the submission.
    pub users: Vec<rosetta_uuid::Uuid>,
    /// The teams, organizations and installations that may decide it.
    pub grantees: Vec<ResourceKey>,
}

/// Client merges the proposal it reviewed into the live root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcceptProposal {
    /// Client-chosen correlation token, echoed by the answer.
    pub request_id: String,
    /// The root's table.
    pub root_table: String,
    /// The reviewed proposal.
    pub proposal: ResourceKey,
}

/// Client closes the submission of the proposal it reviewed without merging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DismissProposal {
    /// Client-chosen correlation token, echoed by the answer.
    pub request_id: String,
    /// The root's table.
    pub root_table: String,
    /// The reviewed proposal.
    pub proposal: ResourceKey,
}

/// Client closes the open submission of a fork it administers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WithdrawFork {
    /// Client-chosen correlation token, echoed by the answer.
    pub request_id: String,
    /// The root's table.
    pub root_table: String,
    /// The fork.
    pub fork: ResourceKey,
}

/// Client freezes a live root, and every changed root it references, into
/// new revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishRoot {
    /// Client-chosen correlation token, echoed by the answer.
    pub request_id: String,
    /// The root's table.
    pub root_table: String,
    /// The live root.
    pub live: ResourceKey,
}

/// Server answers one of the requests above.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuggestionAnswer {
    /// Correlation token from the request this answers.
    pub request_id: String,
    /// How the request was settled.
    pub outcome: SuggestionOutcome,
}

/// How the server settled a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SuggestionOutcome {
    /// The new fork.
    Forked(ResourceKey),
    /// The fork's new savepoint, which holds the live root it merged. A cell
    /// both sides changed waits in the conflict tables of the root.
    Refreshed(ResourceKey),
    /// The new proposal.
    Submitted(ResourceKey),
    /// The live root holds the proposal and the submission is closed.
    Accepted,
    /// The proposal and the live root changed the same cells, so nothing was
    /// written and the submission stays open.
    Conflicts(Vec<ConflictingCell>),
    /// The submission is closed and the live root unchanged.
    Dismissed,
    /// The submission is closed and the live root unchanged.
    Withdrawn,
    /// The newest revision of the live root.
    Published(ResourceKey),
    /// The request changed nothing, [`SuggestionRefusal::Unavailable`] aside.
    Refused(SuggestionRefusal),
}

/// A cell, or a whole row, that the proposal and the live root both changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictingCell {
    /// The table.
    pub table: String,
    /// The row's key within its root as the database writes it, empty for a
    /// row keyed by the root alone.
    pub row_key: Vec<String>,
    /// The column, `None` when one side deleted the row.
    pub column: Option<String>,
}

/// Why the server refused a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SuggestionRefusal {
    /// The caller reads no such root, fork or proposal. A hidden one and a
    /// missing one are refused alike.
    NotFound,
    /// The caller reads what it named and lacks the rights the request needs.
    NotAllowed,
    /// The state of the named root, fork or proposal does not admit the
    /// request, such as a proposal a newer one replaced.
    NotReady {
        /// What stands in the way, from the database.
        detail: String,
    },
    /// The request itself is wrong, such as a table without forks or a first
    /// submission without a recipient.
    Invalid {
        /// What is wrong, from the database.
        detail: String,
    },
    /// The caller holds as many undecided forks as the server admits.
    OpenForkCap {
        /// The number admitted.
        cap: u32,
    },
    /// The result would break a constraint or an application's check.
    Constraint {
        /// The broken rule, from the database.
        detail: String,
    },
    /// The database could not be reached or gave up the transaction. The
    /// server has already repeated a request PostgreSQL cancelled for a
    /// deadlock or a serialization failure for as long as its retry budget
    /// allowed. A lost connection can hide a commit, so a client reads the
    /// current state before it repeats the request.
    Unavailable,
    /// The server could not run the request, for a reason its log holds.
    Failed,
}
