//! A relay tab's reset of a standalone replica to its snapshot (R121).

use serde::{Deserialize, Serialize};

/// A relay tab asks its standalone worker to put the replica back to its
/// snapshot.
///
/// Relay only, like [`TabShareKeyChange`](super::TabShareKeyChange). A real
/// server neither sends nor answers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabReset {
    /// Tab-chosen correlation token, echoed by the answer.
    pub request_id: String,
}

/// How a worker settled a tab's reset.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TabResetOutcome {
    /// The replica holds its snapshot again, and every tab subscription was
    /// sent [`FullResyncReason::SnapshotReset`](super::FullResyncReason::SnapshotReset)
    /// and a fresh snapshot before this answer.
    Reset,
    /// The worker's replica has a server, so it holds no snapshot to reset to.
    NotStandalone,
    /// The worker's replica refused the reset, so nothing changed.
    Refused(String),
}

/// A worker answers a [`TabReset`] once every tab was sent its fresh rows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TabResetAnswer {
    /// Correlation token from the request this answers.
    pub request_id: String,
    /// How the reset was settled.
    pub outcome: TabResetOutcome,
}
