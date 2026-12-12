//! The waking-query registration in flight, which defers the feed's commits from its floor until its capture's consistent point is known (R101).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use subql::backend::Postgres;
use subql::{DefaultIds, ParserDB, PgChangeEvent, PgCommit, PgLsn, SubscriptionRequest, TableId};
use tokio::sync::{OwnedMutexGuard, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::SessionId;
use crate::durable::{CaptureError, Captured, Declaration, DurableCallError};

/// How long a caller waits past its registration's deadline for an admission already under way to answer.
pub(crate) const GRACE: Duration = Duration::from_secs(10);

/// What the ingest loop reads next.
pub(crate) enum Read {
    /// The next item, until `deadline` when one is set.
    Live(Option<Instant>),
    /// The next item committed below `boundary`, until `deadline`.
    Before { boundary: PgLsn, deadline: Instant },
}

/// Ends at `deadline`, or never without one.
pub(crate) async fn until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => core::future::pending().await,
    }
}

/// A commit the registration deferred, with the row events of its transaction.
pub(crate) struct Deferred {
    pub(crate) commit: PgCommit,
    pub(crate) events: Vec<PgChangeEvent>,
}

/// The answer to the registration request `request`.
pub(crate) struct Reply {
    pub(crate) request: u64,
    pub(crate) outcome: Result<u64, DurableCallError>,
}

type Spec = SubscriptionRequest<DefaultIds, Postgres>;

/// Where a registration stands.
pub(crate) enum Phase {
    /// Armed, the loop not yet having started its capture.
    Requested {
        spec: Spec,
        catalog: Box<ParserDB>,
        tables: Vec<TableId>,
        names: Vec<(String, String)>,
    },
    /// The capture runs on its own task.
    Capturing {
        spec: Spec,
        task: JoinHandle<Result<Captured, CaptureError>>,
        /// Set by the task just before it wakes the loop, so a loop woken before the task returns still finds it done.
        done: Arc<AtomicBool>,
    },
    /// The rows stand at the consistent point, which the engine reaches once every commit below it folded.
    Captured { spec: Spec, captured: Captured },
    /// The caller was answered, and the deferred commits fold.
    Answered,
}

/// Who registers, and what they declared.
pub(crate) struct Registrant {
    pub(crate) owner: SessionId,
    pub(crate) declaration: Declaration,
}

/// The one registration in flight.
pub(crate) struct Registration {
    request: u64,
    pub(crate) registrant: Registrant,
    /// The engine generation the dependencies were read from.
    pub(crate) generation: u64,
    /// The WAL insert position read before arming, which every commit deferred lies at or past.
    pub(crate) floor: PgLsn,
    pub(crate) deadline: Instant,
    pub(crate) phase: Phase,
    pub(crate) deferred: VecDeque<Deferred>,
    reply: Option<oneshot::Sender<Reply>>,
    /// Held until the deferred commits folded, so the next registration arms only after.
    _turn: OwnedMutexGuard<()>,
}

impl Registration {
    /// A registration of `registrant` armed in `requested`, answering request `request` through the receiver handed back.
    pub(crate) fn new(
        request: u64,
        registrant: Registrant,
        requested: Phase,
        generation: u64,
        floor: PgLsn,
        deadline: Instant,
        turn: OwnedMutexGuard<()>,
    ) -> (Self, oneshot::Receiver<Reply>) {
        let (reply, answer) = oneshot::channel();
        let registration = Self {
            request,
            registrant,
            generation,
            floor,
            deadline,
            phase: requested,
            deferred: VecDeque::new(),
            reply: Some(reply),
            _turn: turn,
        };
        (registration, answer)
    }

    /// Whether a commit at or past the floor is deferred, which holds until the consistent point is known.
    pub(crate) const fn defers(&self) -> bool {
        matches!(
            self.phase,
            Phase::Requested { .. } | Phase::Capturing { .. }
        )
    }

    /// Whether the registration is unanswered past its deadline, or its caller stopped waiting.
    pub(crate) fn lapsed(&self) -> bool {
        self.reply
            .as_ref()
            .is_some_and(|reply| reply.is_closed() || Instant::now() >= self.deadline)
    }

    /// Answer the caller with `outcome`, ending the capture when it still runs.
    pub(crate) fn answer(&mut self, outcome: Result<u64, DurableCallError>) {
        if let Phase::Capturing { task, .. } = &self.phase {
            task.abort();
        }
        self.phase = Phase::Answered;
        if let Some(reply) = self.reply.take() {
            // A caller that stopped waiting is answered by its own deadline.
            let _ = reply.send(Reply {
                request: self.request,
                outcome,
            });
        }
    }
}
