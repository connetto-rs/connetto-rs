//! The capture aligned with the feed in flight, for a waking-query admission or an RLS policy follow, which defers the feed's commits until its capture's consistent point is known (R101).

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use subql::backend::Pg18;
use subql::{
    DefaultIds, PgChangeEvent, PgCommit, PgDieselDatabase, PgLsn, SubscriptionRequest, TableId,
};
use tokio::sync::{OwnedMutexGuard, oneshot};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::durable::{CaptureError, Captured, DurableCallError, Registrant};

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

/// A commit the capture in flight deferred, with the row events of its transaction.
pub(crate) struct Deferred {
    pub(crate) commit: PgCommit,
    pub(crate) events: Vec<PgChangeEvent>,
}

/// The answer to the registration request `request`.
pub(crate) struct Reply {
    pub(crate) request: u64,
    pub(crate) outcome: Result<u64, DurableCallError>,
}

type Spec = SubscriptionRequest<DefaultIds, Pg18>;

/// A waking query's admission, answered to its caller.
pub(crate) struct Admission {
    request: u64,
    pub(crate) registrant: Registrant,
    pub(crate) spec: Spec,
    /// The engine generation the dependencies were read from.
    pub(crate) generation: u64,
    reply: Option<oneshot::Sender<Reply>>,
}

/// The durable engine following edited RLS policies.
pub(crate) struct Follow {
    /// The RLS policies to follow, the latest edit's.
    pub(crate) database: Arc<subql::PgDieselDatabase>,
    /// The engine generation the edit's notice found, which a replacement or a restore moves, the new engine judging by the edited RLS policies already.
    pub(crate) generation: u64,
    /// How many deferred commits at the front came before the notice, folded under the RLS policies the engine judges by before it follows.
    pub(crate) prior: usize,
    /// How many captures in a row failed transiently.
    pub(crate) failures: u32,
    /// Whether delivery is paused for those failures.
    pub(crate) paused: bool,
}

/// What the capture in flight is for.
pub(crate) enum Purpose {
    Admission(Box<Admission>),
    Follow(Follow),
}

/// Where the capture in flight stands.
pub(crate) enum Phase {
    /// A follow that asks the engine for the tables to capture next.
    Armed,
    /// The loop has not yet started the capture.
    Requested {
        catalog: Arc<PgDieselDatabase>,
        tables: Vec<TableId>,
        names: Vec<(String, String)>,
    },
    /// The capture runs on its own task.
    Capturing {
        task: JoinHandle<Result<Captured, CaptureError>>,
        /// Set by the task just before it wakes the loop, so a loop woken before the task returns still finds it done.
        done: Arc<AtomicBool>,
    },
    /// The rows stand at the consistent point, which the engine reaches once every commit below it folded.
    Captured(Captured),
    /// The purpose is settled, and the deferred commits fold.
    Answered,
}

/// The one capture in flight.
pub(crate) struct InFlight {
    pub(crate) purpose: Purpose,
    /// The WAL insert position read before arming, which every commit deferred lies at or past.
    pub(crate) floor: PgLsn,
    pub(crate) deadline: Instant,
    pub(crate) phase: Phase,
    pub(crate) deferred: VecDeque<Deferred>,
    /// Held until the deferred commits folded, so the next registration arms only after.
    _turn: Option<OwnedMutexGuard<()>>,
}

impl InFlight {
    /// A registration of `registrant` armed in `requested`, answering request `request` through the receiver handed back.
    #[expect(
        clippy::too_many_arguments,
        reason = "each is one part of the registration"
    )]
    pub(crate) fn admission(
        request: u64,
        registrant: Registrant,
        spec: Spec,
        requested: Phase,
        generation: u64,
        floor: PgLsn,
        deadline: Instant,
        turn: OwnedMutexGuard<()>,
    ) -> (Self, oneshot::Receiver<Reply>) {
        let (reply, answer) = oneshot::channel();
        let in_flight = Self {
            purpose: Purpose::Admission(Box::new(Admission {
                request,
                registrant,
                spec,
                generation,
                reply: Some(reply),
            })),
            floor,
            deadline,
            phase: requested,
            deferred: VecDeque::new(),
            _turn: Some(turn),
        };
        (in_flight, answer)
    }

    /// A follow of `database` armed at the notice of its edit, holding `turn` when it could take it.
    pub(crate) fn follow(
        database: Arc<subql::PgDieselDatabase>,
        generation: u64,
        turn: Option<OwnedMutexGuard<()>>,
    ) -> Self {
        Self {
            purpose: Purpose::Follow(Follow {
                database,
                generation,
                prior: 0,
                failures: 0,
                paused: false,
            }),
            floor: PgLsn(0),
            deadline: Instant::now(),
            phase: Phase::Armed,
            deferred: VecDeque::new(),
            _turn: turn,
        }
    }

    /// Follow `database` from the notice of its edit, which every later commit is deferred for.
    ///
    /// An admission in flight read its dependencies under the RLS policies the edit replaced, so it answers [`DurableCallError::Superseded`], and its deferred commits fold before the follow. A follow in flight follows the latest edit, keeping its deferral.
    pub(crate) fn rearm(&mut self, database: Arc<subql::PgDieselDatabase>, generation: u64) {
        if let Purpose::Follow(follow) = &mut self.purpose {
            follow.database = database;
            return;
        }
        self.answer(Err(DurableCallError::Superseded));
        self.purpose = Purpose::Follow(Follow {
            database,
            generation,
            prior: self.deferred.len(),
            failures: 0,
            paused: false,
        });
        self.floor = PgLsn(0);
        self.phase = Phase::Armed;
    }

    /// Whether a commit at or past the floor is deferred, which holds for an admission until the consistent point is known and for a follow until it persisted.
    pub(crate) const fn defers(&self) -> bool {
        match self.purpose {
            Purpose::Admission(_) => matches!(
                self.phase,
                Phase::Requested { .. } | Phase::Capturing { .. }
            ),
            Purpose::Follow(_) => !matches!(self.phase, Phase::Answered),
        }
    }

    /// Whether the registration is unanswered past its deadline, or its caller stopped waiting.
    pub(crate) fn lapsed(&self) -> bool {
        match &self.purpose {
            Purpose::Admission(admission) => admission
                .reply
                .as_ref()
                .is_some_and(|reply| reply.is_closed() || Instant::now() >= self.deadline),
            Purpose::Follow(_) => false,
        }
    }

    /// Answer the caller with `outcome`, ending the capture when it still runs.
    pub(crate) fn answer(&mut self, outcome: Result<u64, DurableCallError>) {
        if let Phase::Capturing { task, .. } = &self.phase {
            task.abort();
        }
        self.phase = Phase::Answered;
        if let Purpose::Admission(admission) = &mut self.purpose
            && let Some(reply) = admission.reply.take()
        {
            // A caller that stopped waiting is answered by its own deadline.
            let _ = reply.send(Reply {
                request: admission.request,
                outcome,
            });
        }
    }
}
