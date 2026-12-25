//! Non-fatal, rate-limit and fatal server error frames.
//!
//! Non-fatal errors and rate-limit refusals are correlated with a specific
//! client request via `related_to`. The session keeps running. Fatal errors
//! terminate the session immediately after being sent. The client must
//! reconnect (fresh handshake).

use serde::{Deserialize, Serialize};

use super::SubscriptionShape;
use crate::schema::Major;

/// The one detail text a refused subscription carries.
///
/// Every refusal on the subscribe path reads exactly like this, whatever the
/// cause. A detail that varied would tell the caller which stage refused, and
/// so whether the table or column it guessed exists. The cause goes to the
/// structured log instead.
pub const SUBSCRIPTION_REFUSED: &str = "subscription refused";

/// The one detail text a subscription carries when its table is refused
/// because the live schema no longer matches the catalog.
///
/// A fixed phrase like [`SUBSCRIPTION_REFUSED`], so it names neither the table
/// nor the change. The reasons go to the structured log.
pub const SUBSCRIPTION_REFUSED_SCHEMA: &str = "subscription refused, schema changed";

/// How the detail of a subscription refused for its declared shape opens.
const SHAPE_REFUSAL: &str = "subscription refused, declared ";

/// The detail a subscription carries when its query has the `classified`
/// shape and the caller `declared` another.
///
/// It names what the translated query already settled, which tells a caller
/// nothing about tables or columns.
#[must_use]
pub fn subscription_refused_shape(
    declared: SubscriptionShape,
    classified: SubscriptionShape,
) -> String {
    let layout = match declared {
        SubscriptionShape::Groups => {
            ", a groups query selects exactly its GROUP BY expressions and then one aggregate"
        }
        SubscriptionShape::Rows | SubscriptionShape::Scalar => "",
    };
    format!(
        "{SHAPE_REFUSAL}{} but the query is {}{layout}",
        declared.name(),
        classified.name()
    )
}

/// Whether `detail` refuses the subscription it relates to for good, as
/// [`SUBSCRIPTION_REFUSED`], [`SUBSCRIPTION_REFUSED_SCHEMA`] and
/// [`subscription_refused_shape`] do.
#[must_use]
pub fn refuses_subscription(detail: &str) -> bool {
    detail == SUBSCRIPTION_REFUSED
        || detail == SUBSCRIPTION_REFUSED_SCHEMA
        || detail.starts_with(SHAPE_REFUSAL)
}

/// The one detail text a refused content ticket carries.
///
/// An invisible file and an over-budget write read identically here, so a
/// caller cannot learn that a file it cannot see exists. The cause goes to the
/// structured log instead.
pub const CONTENT_TICKET_REFUSED: &str = "content ticket refused";

/// The detail a ticket refusal carries when the signer itself failed.
///
/// Distinct from [`CONTENT_TICKET_REFUSED`] because it discloses nothing about
/// visibility and a retry may work.
pub const CONTENT_TICKET_SIGNER_ERROR: &str = "content ticket error";

/// Non-fatal error attached to a specific client request.
///
/// The server keeps the session alive after sending this. Typical uses:
/// rejecting a `Subscribe` for a malformed query, reporting a transient auth
/// outage that resolved before delivery.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonFatalError {
    /// Identifier of the request or subscription this error refers to. May be
    /// the `sub_id` from a `Subscribe`, a mutation `client_seq` rendered as a
    /// string, or any other client-chosen correlation token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_to: Option<String>,
    /// Human-readable detail.
    pub detail: String,
}

/// The caller asked for something too often, and this one is refused.
///
/// Distinct from [`NonFatalError`] on purpose, and typed rather than a detail
/// string a client would parse. A caller that is over a limit must be able to
/// tell "retry later" from "this will never work", because a client reconnects
/// by re-declaring every subscription at once and can trip a limit while
/// perfectly well behaved. Saying so discloses nothing: a caller already knows
/// how fast it was asking.
///
/// This is not a refusal of what was named, so it never merges with
/// [`SUBSCRIPTION_REFUSED`], which stays byte-identical across causes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimited {
    /// Identifier of the request this refusal refers to: the `sub_id` of a
    /// refused `Subscribe`, or a deferred mutation's `client_seq` rendered as
    /// a string, the same correlation [`NonFatalError`] carries. Absent when
    /// the refusal belongs to no single request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub related_to: Option<String>,
    /// How long until the limit's window rolls over, so a client waits once
    /// rather than probing for the answer.
    pub retry_after_ms: u64,
}

/// Reason the server is closing the session.
///
/// Every variant names a specific close the server performs. There is no
/// catch-all: a reason no code path can produce is a branch a client writes
/// and never reaches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FatalErrorReason {
    /// Wire protocol mismatch. `expected` is the server's `PROTOCOL_VERSION`.
    /// `got` is what the client declared in its handshake.
    ProtocolVersionMismatch {
        /// Server's supported version.
        expected: u32,
        /// Version declared by the client.
        got: u32,
    },
    /// The client was built against another application schema major than the
    /// server's. A client whose major is older than the server's has to update,
    /// and one whose major is newer is ahead of the server it reached.
    MajorMismatch {
        /// The server's major.
        server: Major,
        /// The major the client declared, absent from a client built before
        /// majors existed.
        client: Option<Major>,
    },
    /// Session was administratively revoked mid-connection.
    SessionRevoked,
    /// This device's key was reported lost, so its connections close and
    /// its sessions are revoked (R74).
    DeviceRevoked,
    /// A newer connection presented this session's durable handle, so this
    /// older connection is closed. One live connection per session handle,
    /// because the handle keys the per-subscription cursors and the pending
    /// buffer, and two readers would each consume the other's changes.
    ConnectionSuperseded,
    /// The client sent a frame its peer, the server or a browser relay hub,
    /// could not accept.
    ProtocolViolation {
        /// Human-readable detail.
        detail: String,
    },
    /// Server is shutting down and cannot service the session.
    ServerShuttingDown,
    /// The caller opened connections or presented credentials faster than the
    /// configured limit, so this one is closed rather than served.
    RateLimited {
        /// How long until the limit's window rolls over.
        retry_after_ms: u64,
    },
    /// The server's change feed skipped a stretch of changes, so it can no
    /// longer prove what this connection has already seen.
    ///
    /// The connection is closed rather than corrected in place: reconnecting
    /// re-declares every subscription through the ordinary path, which rebuilds
    /// a running total from its source instead of trying to repair one that
    /// accumulated across the gap.
    ChangeStreamGap,
    /// The database moved to another timeline, so this connection may hold changes it lost (R73).
    DatabaseTimelineChanged,
    /// A write arrived past the one after its writer's frontier, so a write
    /// between them is missing (R75). The pending queue evicts nothing, so a
    /// gap is a defect and never a state to continue from.
    SequenceGap {
        /// The sequence the server takes next.
        expected: u64,
        /// The sequence that arrived.
        got: u64,
    },
    /// The writer this connection writes as was retired, by an import of an
    /// archive made under it (R75). The client takes a fresh writer and
    /// carries its unsent entries forward under it.
    WriterRetired,
    /// The number writer the handshake named is no writer of this account
    /// (R75). The client takes a fresh writer as it would for a retired one.
    WriterUnknown,
    /// This major's configured sunset has been reached, so the server serves
    /// no new connection of it and closed every live one with the same
    /// reason (R107). At the sunset the client's major is the server's, so
    /// the client classifies the close update-required and a retry against
    /// the same peer changes nothing.
    Sunset {
        /// The server's major.
        server: Major,
        /// The major the client declared, absent from a client built before
        /// majors existed.
        client: Option<Major>,
        /// When the sunset is enforced, in seconds since the Unix epoch.
        sunset_at_secs: u64,
    },
    /// The frames queued for this connection passed its send budget,
    /// because the client stopped granting credits or stopped reading. Nothing
    /// queued after the overflow is sent, so the client reconnects and resumes
    /// through catchup from the last patch it applied.
    SendQueueExceeded,
}

impl FatalErrorReason {
    /// Whether the close names a build the peer can never attach under.
    ///
    /// The peer speaks a major or a wire version this build was not built
    /// for, and no retry against the same peer changes the answer. A client
    /// ends its recovery here with the reason named, and a relay hub ends
    /// the same way over its tabs.
    #[must_use]
    pub fn is_build_mismatch(&self) -> bool {
        matches!(
            self,
            Self::MajorMismatch { .. } | Self::ProtocolVersionMismatch { .. } | Self::Sunset { .. }
        )
    }
}

/// Session-terminating error frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FatalError {
    /// Why the session is being closed.
    pub reason: FatalErrorReason,
}

impl FatalError {
    /// Build a fatal error with a specific reason.
    pub fn new(reason: FatalErrorReason) -> Self {
        Self { reason }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_reasons_that_name_another_build_are_build_mismatches() {
        let other = Major::new(2).expect("two is a major");
        assert!(
            FatalErrorReason::MajorMismatch {
                server: other,
                client: None,
            }
            .is_build_mismatch()
        );
        assert!(
            FatalErrorReason::ProtocolVersionMismatch {
                expected: 2,
                got: 1,
            }
            .is_build_mismatch()
        );
        assert!(
            FatalErrorReason::Sunset {
                server: other,
                client: Some(other),
                sunset_at_secs: 1_900_000_000,
            }
            .is_build_mismatch()
        );
        assert!(!FatalErrorReason::RateLimited { retry_after_ms: 10 }.is_build_mismatch());
    }
}
