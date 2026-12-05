//! The process registry of the clients a background run or the launches
//! hold, and the run a push starts in a closed application.
//!
//! The situations and events are `plans/pushups-wake.md`'s run table. One
//! run per process, never beside a launch's client, keeps the shared store
//! and the device-scoped stores to one writer, and a launch takes a running
//! background client back instead of opening its replica a second time.

use core::future::Future;
use core::pin::pin;
use core::time::Duration;
use std::any::{Any, TypeId};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock, PoisonError};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;

use crate::ClientError;
use crate::builder::CorePump;
use crate::live::CatchUpTarget;

/// What a background run did with the time it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackgroundOutcome {
    /// The link attached and the run fetched until its deadline, keeping every frame applied by then.
    CaughtUp,
    /// The replica's secrets sit behind the user-verification gate, so the push only presents.
    Gated,
    /// No stored identity to sign in as, or an account choice that needs the user, so the run opened nothing.
    NoIdentity,
    /// A launch took the running client over.
    Adopted,
    /// The link never attached before the deadline.
    Unreached,
    /// The client's pump ended by itself, from a revoked device or a session failure that a reconnect cannot cure.
    Ended,
    /// A launch's client was already open in this process, and was woken when it holds the same replica.
    Foreground,
}

/// How long a closing client may take before whoever waits on it stops.
pub(crate) const CLOSE_BOUND: Duration = Duration::from_secs(5);

/// What the run needs of the client it opens.
pub(crate) trait RunClient: Send + 'static {
    /// Whether the link attached at least once.
    fn has_attached(&self) -> bool;
    /// Close the client.
    fn close(&self) -> core::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>>;
    /// What answers a wake for the client without keeping it alive.
    fn catch_up_target(&self) -> Arc<dyn CatchUpTarget>;
}

/// What the run's start produced.
pub(crate) enum Started<Client> {
    /// The client and its pump.
    Opened(Client, CorePump),
    /// Nothing to sign in as.
    NoIdentity,
}

/// Where the run stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Starting,
    Live,
    Closing,
}

/// What a launch asks of a run.
enum Command {
    /// Hand the client over.
    Adopt(oneshot::Sender<Handover>),
    /// Close for a launch on another replica or with another client type.
    Preempt,
}

/// A running client handed to a launch, with the answer the run waits for.
pub(crate) struct Handover {
    /// The client, of the type the run's builder built.
    pub(crate) client: Box<dyn Any + Send>,
    /// The pump the run polled, which the launch drives from now on.
    pub(crate) pump: CorePump,
    /// The registry slot the launch now holds.
    pub(crate) slot: ForegroundSlot,
    /// Whether the launch's key read accepted the client.
    pub(crate) verdict: oneshot::Sender<bool>,
}

/// One background run's shared state.
struct Run {
    /// Read and written under the registry's slots lock, so a join and an expiry never cross.
    stage: Mutex<Stage>,
    deadline: watch::Sender<Instant>,
    commands: mpsc::UnboundedSender<Command>,
    /// The type of the run's client, which only a launch of the same type adopts.
    client: TypeId,
    /// The running client's wake target, set once the run is live.
    target: OnceLock<Arc<dyn CatchUpTarget>>,
    /// The run's answer, an error kept as text so every joined entry gets a copy.
    outcome: watch::Sender<Option<Result<BackgroundOutcome, String>>>,
}

impl Run {
    /// Where the run stands now.
    fn stage(&self) -> Stage {
        *self.stage.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Move the run to `stage`.
    fn set_stage(&self, stage: Stage) {
        *self.stage.lock().unwrap_or_else(PoisonError::into_inner) = stage;
    }

    /// The latest instant the owner answers by, its deadline and its close.
    fn answer_bound(&self) -> Instant {
        *self.deadline.borrow() + CLOSE_BOUND
    }
}

/// An open launch client.
struct Opened {
    id: u64,
    /// The replica path, `None` until a launch that learns its account by signing in has opened.
    path: Option<String>,
    target: Option<Arc<dyn CatchUpTarget>>,
}

/// Who holds the registry.
enum Holder {
    Idle,
    /// One background run on the replica at `path`.
    Run {
        path: String,
        run: Arc<Run>,
        id: u64,
    },
    /// Every launch client open in the process.
    Foreground(Vec<Opened>),
}

/// The registry's state behind its lock.
struct Slots {
    holder: Holder,
    next_id: u64,
}

impl Slots {
    /// A fresh id for a holder.
    fn next(&mut self) -> u64 {
        self.next_id = self.next_id.wrapping_add(1);
        self.next_id
    }
}

/// The registry of one process, or of one test.
pub(crate) struct Registry {
    slots: Mutex<Slots>,
    changed: watch::Sender<u64>,
}

/// The registry every build in this process shares.
pub(crate) static PROCESS: LazyLock<Arc<Registry>> = LazyLock::new(|| Arc::new(Registry::new()));

/// How a launch goes on.
pub(crate) enum LaunchClaim {
    /// Open as usual, holding its own entry.
    Open(ForegroundSlot),
    /// Take the running client.
    Adopt(Handover),
}

/// A launch client's entry in the registry, removed when dropped.
pub(crate) struct ForegroundSlot {
    registry: Arc<Registry>,
    id: u64,
}

impl ForegroundSlot {
    /// Record the replica the client signed into and its wake target.
    pub(crate) fn opened(&self, path: Option<String>, target: Arc<dyn CatchUpTarget>) {
        let mut slots = self.registry.slots();
        if let Holder::Foreground(open) = &mut slots.holder
            && let Some(entry) = open.iter_mut().find(|entry| entry.id == self.id)
        {
            entry.path = path;
            entry.target = Some(target);
        }
    }

    /// Wrap `pump` so this entry leaves the registry when the pump ends.
    pub(crate) fn held_by(self, pump: CorePump) -> CorePump {
        Box::pin(async move {
            pump.await;
            drop(self);
        })
    }
}

impl Drop for ForegroundSlot {
    fn drop(&mut self) {
        let mut slots = self.registry.slots();
        let Holder::Foreground(open) = &mut slots.holder else {
            return;
        };
        let before = open.len();
        open.retain(|entry| entry.id != self.id);
        if open.len() == before {
            return;
        }
        if open.is_empty() {
            slots.holder = Holder::Idle;
        }
        drop(slots);
        self.registry.bump();
    }
}

/// The owner's hold on a run, which frees the registry and answers joined entries however the owner's future ends.
struct RunGuard {
    registry: Arc<Registry>,
    run: Arc<Run>,
    id: u64,
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        self.run.outcome.send_if_modified(|outcome| {
            outcome.is_none() && {
                *outcome = Some(Ok(BackgroundOutcome::Unreached));
                true
            }
        });
        let mut slots = self.registry.slots();
        if matches!(slots.holder, Holder::Run { id, .. } if id == self.id) {
            slots.holder = Holder::Idle;
            drop(slots);
            self.registry.bump();
        }
    }
}

impl Registry {
    /// An empty registry.
    pub(crate) fn new() -> Self {
        Self {
            slots: Mutex::new(Slots {
                holder: Holder::Idle,
                next_id: 0,
            }),
            changed: watch::channel(0).0,
        }
    }

    /// The registry's state, locked.
    fn slots(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tell every waiter the registry changed.
    fn bump(&self) {
        self.changed
            .send_modify(|version| *version = version.wrapping_add(1));
    }

    /// The wake targets of the launch clients open on `path`, or `None` when no launch client is open.
    pub(crate) fn foreground(&self, path: Option<&str>) -> Option<Vec<Arc<dyn CatchUpTarget>>> {
        let Holder::Foreground(open) = &self.slots().holder else {
            return None;
        };
        Some(
            open.iter()
                .filter(|entry| path.is_some() && entry.path.as_deref() == path)
                .filter_map(|entry| entry.target.clone())
                .collect(),
        )
    }

    /// The wake targets of every open client.
    #[cfg(all(feature = "pushups", not(target_family = "wasm")))]
    pub(crate) fn push_targets(&self) -> Vec<Arc<dyn CatchUpTarget>> {
        match &self.slots().holder {
            Holder::Idle => Vec::new(),
            Holder::Run { run, .. } => run.target.get().cloned().into_iter().collect(),
            Holder::Foreground(open) => open
                .iter()
                .filter_map(|entry| entry.target.clone())
                .collect(),
        }
    }

    /// Decide how a launch for the replica at `path` goes on, `None` when the launch learns its account only by signing in, adopting a run only when its client is a `Client`.
    ///
    /// # Errors
    ///
    /// [`ClientError::ReplicaBusy`] when a run outlives its deadline by more than the close bound.
    pub(crate) async fn claim_launch<Client: 'static>(
        self: &Arc<Self>,
        path: Option<&str>,
    ) -> Result<LaunchClaim, ClientError> {
        loop {
            let mut changed = self.changed.subscribe();
            let (run, same) = {
                let mut slots = self.slots();
                if let Holder::Run {
                    path: held, run, ..
                } = &slots.holder
                {
                    let same = path == Some(held.as_str()) && run.client == TypeId::of::<Client>();
                    (Arc::clone(run), same)
                } else {
                    let id = slots.next();
                    let entry = Opened {
                        id,
                        path: path.map(str::to_owned),
                        target: None,
                    };
                    if let Holder::Foreground(open) = &mut slots.holder {
                        open.push(entry);
                    } else {
                        slots.holder = Holder::Foreground(vec![entry]);
                    }
                    drop(slots);
                    self.bump();
                    return Ok(LaunchClaim::Open(ForegroundSlot {
                        registry: Arc::clone(self),
                        id,
                    }));
                }
            };
            let bound = run.answer_bound() + CLOSE_BOUND;
            match (same, run.stage()) {
                (true, Stage::Live) => {
                    let (reply, answer) = oneshot::channel();
                    if run.commands.send(Command::Adopt(reply)).is_ok()
                        && let Ok(Ok(handover)) = tokio::time::timeout(CLOSE_BOUND, answer).await
                    {
                        return Ok(LaunchClaim::Adopt(handover));
                    }
                }
                (false, Stage::Starting | Stage::Live) => {
                    let _ = run.commands.send(Command::Preempt);
                }
                (_, Stage::Starting | Stage::Closing) => {}
            }
            // A run that could not answer is ending, and its guard moves the registry on.
            if tokio::time::timeout_at(bound, changed.changed())
                .await
                .is_err()
            {
                return Err(ClientError::ReplicaBusy(
                    "a background run on this device outlived its deadline".to_owned(),
                ));
            }
        }
    }

    /// Run the background catch-up for the replica at `path` until `deadline`, opening the client through `start` only when the registry is idle.
    ///
    /// # Errors
    ///
    /// [`ClientError`] from the start, other than the refusals the outcome names.
    pub(crate) async fn run_in_background<Client, Start>(
        self: &Arc<Self>,
        path: String,
        deadline: Instant,
        start: Start,
    ) -> Result<BackgroundOutcome, ClientError>
    where
        Client: RunClient,
        Start: Future<Output = Result<Started<Client>, ClientError>>,
    {
        let (guard, commands) = loop {
            let mut changed = self.changed.subscribe();
            match self.decide_entry(&path, deadline, TypeId::of::<Client>()) {
                Entry::Owner(guard, commands) => {
                    self.bump();
                    break (guard, commands);
                }
                Entry::Foreground(targets) => {
                    for target in targets {
                        target.catch_up().await;
                    }
                    return Ok(BackgroundOutcome::Foreground);
                }
                Entry::Join(run, target) => {
                    if let Some(target) = target {
                        target.catch_up().await;
                    }
                    return join(&run).await;
                }
                Entry::Wait => {}
            }
            if tokio::time::timeout_at(deadline, changed.changed())
                .await
                .is_err()
            {
                return Ok(BackgroundOutcome::Unreached);
            }
        };
        let outcome = self.drive(&guard, commands, start).await;
        let _ = guard
            .run
            .outcome
            .send(Some(outcome.as_ref().copied().map_err(ToString::to_string)));
        outcome
    }

    /// What a background entry for `path` with a `client` typed client does with the registry as it stands, taking it when it is idle.
    fn decide_entry(self: &Arc<Self>, path: &str, deadline: Instant, client: TypeId) -> Entry {
        let mut slots = self.slots();
        if matches!(slots.holder, Holder::Idle) {
            let (commands_sender, commands) = mpsc::unbounded_channel();
            let run = Arc::new(Run {
                stage: Mutex::new(Stage::Starting),
                deadline: watch::channel(deadline).0,
                commands: commands_sender,
                client,
                target: OnceLock::new(),
                outcome: watch::channel(None).0,
            });
            let id = slots.next();
            slots.holder = Holder::Run {
                path: path.to_owned(),
                run: Arc::clone(&run),
                id,
            };
            let guard = RunGuard {
                registry: Arc::clone(self),
                run,
                id,
            };
            return Entry::Owner(guard, commands);
        }
        match &slots.holder {
            Holder::Foreground(open) => Entry::Foreground(
                open.iter()
                    .filter(|entry| entry.path.as_deref() == Some(path))
                    .filter_map(|entry| entry.target.clone())
                    .collect(),
            ),
            Holder::Run {
                path: held, run, ..
            } if held == path && run.stage() != Stage::Closing => {
                run.deadline.send_modify(|at| *at = (*at).max(deadline));
                Entry::Join(Arc::clone(run), run.target.get().cloned())
            }
            Holder::Run { .. } | Holder::Idle => Entry::Wait,
        }
    }

    /// Close the run when its deadline, read under the slots lock, has passed, so no entry joins a closing run.
    fn expire(&self, run: &Run) -> bool {
        {
            let _slots = self.slots();
            if Instant::now() < *run.deadline.borrow() {
                return false;
            }
            run.set_stage(Stage::Closing);
        }
        self.bump();
        true
    }

    /// The owner's half of a run, from its start to its answer.
    async fn drive<Client, Start>(
        self: &Arc<Self>,
        guard: &RunGuard,
        mut commands: mpsc::UnboundedReceiver<Command>,
        start: Start,
    ) -> Result<BackgroundOutcome, ClientError>
    where
        Client: RunClient,
        Start: Future<Output = Result<Started<Client>, ClientError>>,
    {
        let run = &guard.run;
        let mut start = pin!(start);
        // A launch only asks a live run to hand over, so a stray adoption request is dropped here.
        let started = loop {
            tokio::select! {
                biased;
                () = passed(run) => {
                    if self.expire(run) {
                        break None;
                    }
                }
                command = commands.recv() => {
                    if matches!(command, Some(Command::Preempt)) {
                        break None;
                    }
                }
                started = &mut start => break Some(started),
            }
        };
        let (mut client, mut pump) = match started {
            Some(Ok(Started::Opened(client, pump))) => (client, pump),
            Some(Ok(Started::NoIdentity)) => return Ok(BackgroundOutcome::NoIdentity),
            Some(Err(ClientError::Locked)) => return Ok(BackgroundOutcome::Gated),
            // A refresh the server never answered is a run that never reached it.
            Some(Err(ClientError::Auth(_))) | None => return Ok(BackgroundOutcome::Unreached),
            Some(Err(error)) => return Err(error),
        };
        {
            let _slots = self.slots();
            let _ = run.target.set(client.catch_up_target());
            run.set_stage(Stage::Live);
        }
        self.bump();
        loop {
            let command = tokio::select! {
                biased;
                () = &mut pump => return Ok(BackgroundOutcome::Ended),
                command = commands.recv() => command,
                () = passed(run) => {
                    if !self.expire(run) {
                        continue;
                    }
                    None
                }
            };
            let Some(Command::Adopt(reply)) = command else {
                return Ok(self.close(run, client, pump).await);
            };
            match self.hand_over(client, pump, reply) {
                Ok(verdict) => {
                    return Ok(
                        match tokio::time::timeout_at(run.answer_bound(), verdict).await {
                            Ok(Ok(false) | Err(_)) => BackgroundOutcome::Gated,
                            // The launch holds the client whether or not it answered in time.
                            Ok(Ok(true)) | Err(_) => BackgroundOutcome::Adopted,
                        },
                    );
                }
                // The launch stopped waiting, so the run keeps its client.
                Err((kept, kept_pump)) => (client, pump) = (kept, kept_pump),
            }
        }
    }

    /// Hand the client to an adopting launch, or back to the run when the launch stopped waiting, under one hold of the slots lock.
    fn hand_over<Client: RunClient>(
        self: &Arc<Self>,
        client: Client,
        pump: CorePump,
        reply: oneshot::Sender<Handover>,
    ) -> Result<oneshot::Receiver<bool>, (Client, CorePump)> {
        let target = client.catch_up_target();
        let (verdict, answer) = oneshot::channel();
        let mut slots = self.slots();
        let id = slots.next();
        let previous = core::mem::replace(&mut slots.holder, Holder::Idle);
        let path = match &previous {
            Holder::Run { path, .. } => Some(path.clone()),
            Holder::Idle | Holder::Foreground(_) => None,
        };
        slots.holder = Holder::Foreground(vec![Opened {
            id,
            path,
            target: Some(target),
        }]);
        let handover = Handover {
            client: Box::new(client),
            pump,
            slot: ForegroundSlot {
                registry: Arc::clone(self),
                id,
            },
            verdict,
        };
        match reply.send(handover) {
            Ok(()) => {
                drop(slots);
                self.bump();
                Ok(answer)
            }
            Err(handover) => {
                slots.holder = previous;
                drop(slots);
                let Handover {
                    client, pump, slot, ..
                } = handover;
                // Its entry is gone, so the slot's drop leaves the restored run in place.
                drop(slot);
                let client = *client
                    .downcast::<Client>()
                    .unwrap_or_else(|_| unreachable!("the run boxed its own client"));
                Err((client, pump))
            }
        }
    }

    /// Close the run's client and answer by whether it ever attached.
    async fn close<Client: RunClient>(
        &self,
        run: &Run,
        client: Client,
        pump: CorePump,
    ) -> BackgroundOutcome {
        {
            let _slots = self.slots();
            run.set_stage(Stage::Closing);
        }
        self.bump();
        close_driving(client.close(), pump).await;
        if client.has_attached() {
            BackgroundOutcome::CaughtUp
        } else {
            BackgroundOutcome::Unreached
        }
    }
}

/// Close a client while driving its pump, within the close bound.
pub(crate) async fn close_driving(close: impl Future<Output = ()>, pump: CorePump) {
    if tokio::time::timeout(CLOSE_BOUND, async { tokio::join!(close, pump) })
        .await
        .is_err()
    {
        tracing::warn!("a closing client outlived its close bound");
    }
}

/// What a background entry does with the registry.
enum Entry {
    /// It took the registry, with its guard and its command queue.
    Owner(RunGuard, mpsc::UnboundedReceiver<Command>),
    /// Launch clients hold it, with the wake targets of those on the same replica.
    Foreground(Vec<Arc<dyn CatchUpTarget>>),
    /// A run for the same replica holds it, with the running client's wake target once live.
    Join(Arc<Run>, Option<Arc<dyn CatchUpTarget>>),
    /// Another run holds it.
    Wait,
}

/// The answer of a run this entry joined, bounded past the latest instant its owner answers by.
async fn join(run: &Run) -> Result<BackgroundOutcome, ClientError> {
    let mut outcome = run.outcome.subscribe();
    loop {
        if let Some(answer) = outcome.borrow_and_update().clone() {
            return answer.map_err(ClientError::Session);
        }
        let bound = run.answer_bound() + CLOSE_BOUND;
        match tokio::time::timeout_at(bound, outcome.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return Ok(BackgroundOutcome::Unreached),
        }
    }
}

/// Resolves once the run's deadline, which joined entries may move later, has passed.
async fn passed(run: &Run) {
    let mut deadline = run.deadline.subscribe();
    loop {
        let at = *deadline.borrow_and_update();
        tokio::select! {
            biased;
            changed = deadline.changed() => {
                if changed.is_err() {
                    return;
                }
            }
            () = tokio::time::sleep_until(at) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use core::future::Future;
    use core::pin::Pin;
    use core::time::Duration;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use tokio::sync::{Notify, oneshot};
    use tokio::time::Instant;

    use std::any::TypeId;

    use super::{
        BackgroundOutcome, Entry, Holder, LaunchClaim, Registry, RunClient, Stage, Started,
    };
    use crate::ClientError;
    use crate::builder::CorePump;
    use crate::live::CatchUpTarget;

    const REPLICA: &str = "/data/connetto-a";
    const OTHER: &str = "/data/connetto-b";

    /// Counts the wakes a client answered.
    #[derive(Default)]
    struct Pokes(AtomicUsize);

    impl CatchUpTarget for Pokes {
        fn catch_up(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(async {})
        }
    }

    /// A client whose link attachment the test decides, and whose pump ends
    /// at its close or when the test ends it.
    struct Fake {
        attached: Arc<AtomicBool>,
        closed: Arc<Notify>,
        closes: Arc<AtomicUsize>,
        pokes: Arc<Pokes>,
    }

    /// The test's view of a fake client.
    #[derive(Clone)]
    struct Probe {
        attached: Arc<AtomicBool>,
        closed: Arc<Notify>,
        closes: Arc<AtomicUsize>,
        pokes: Arc<Pokes>,
    }

    impl RunClient for Fake {
        fn has_attached(&self) -> bool {
            self.attached.load(Ordering::Relaxed)
        }

        fn close(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            self.closes.fetch_add(1, Ordering::Relaxed);
            self.closed.notify_one();
            Box::pin(async {})
        }

        fn catch_up_target(&self) -> Arc<dyn CatchUpTarget> {
            Arc::clone(&self.pokes) as Arc<dyn CatchUpTarget>
        }
    }

    /// A fake client, its pump and the test's view of both.
    fn fake(attached: bool) -> (Fake, CorePump, Probe) {
        let probe = Probe {
            attached: Arc::new(AtomicBool::new(attached)),
            closed: Arc::new(Notify::new()),
            closes: Arc::new(AtomicUsize::new(0)),
            pokes: Arc::new(Pokes::default()),
        };
        let closed = Arc::clone(&probe.closed);
        let pump: CorePump = Box::pin(async move { closed.notified().await });
        let client = Fake {
            attached: Arc::clone(&probe.attached),
            closed: Arc::clone(&probe.closed),
            closes: Arc::clone(&probe.closes),
            pokes: Arc::clone(&probe.pokes),
        };
        (client, pump, probe)
    }

    /// Start a run on `path` that opens `client` once `opened` fires.
    fn spawn_run(
        registry: &Arc<Registry>,
        path: &str,
        deadline: Instant,
        start: impl Future<Output = Result<Started<Fake>, ClientError>> + Send + 'static,
    ) -> tokio::task::JoinHandle<Result<BackgroundOutcome, ClientError>> {
        let registry = Arc::clone(registry);
        let path = path.to_owned();
        tokio::spawn(async move { registry.run_in_background(path, deadline, start).await })
    }

    /// Whether nothing holds the registry.
    fn idle(registry: &Registry) -> bool {
        matches!(registry.slots().holder, Holder::Idle)
    }

    /// Claim a launch that must open its own client.
    async fn open(registry: &Arc<Registry>, path: Option<&str>) -> super::ForegroundSlot {
        let LaunchClaim::Open(slot) = registry
            .claim_launch::<Fake>(path)
            .await
            .expect("the claim")
        else {
            panic!("the launch opens its own client");
        };
        slot
    }

    /// A start that opens `client` with `pump` at once.
    fn opened(
        client: Fake,
        pump: CorePump,
    ) -> core::future::Ready<Result<Started<Fake>, ClientError>> {
        core::future::ready(Ok(Started::Opened(client, pump)))
    }

    /// Let the spawned tasks run up to their next wait.
    async fn settle() {
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_run_that_attached_closes_at_its_deadline_and_answers_caught_up() {
        let registry = Arc::new(Registry::new());
        let (client, pump, probe) = fake(true);
        let run = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            opened(client, pump),
        );
        let outcome = run.await.expect("the run task").expect("the run answers");
        assert_eq!(outcome, BackgroundOutcome::CaughtUp);
        assert_eq!(
            probe.closes.load(Ordering::Relaxed),
            1,
            "the deadline closed the client"
        );
        assert!(idle(&registry), "the run freed the slot");
    }

    #[tokio::test(start_paused = true)]
    async fn a_run_that_never_attached_answers_unreached() {
        let registry = Arc::new(Registry::new());
        let (client, pump, _probe) = fake(false);
        let run = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            opened(client, pump),
        );
        assert_eq!(
            run.await.expect("the run task").expect("the run answers"),
            BackgroundOutcome::Unreached
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_deadline_during_the_start_stops_it_and_answers_unreached() {
        let registry = Arc::new(Registry::new());
        let run = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(1),
            core::future::pending(),
        );
        assert_eq!(
            run.await.expect("the run task").expect("the run answers"),
            BackgroundOutcome::Unreached
        );
        assert!(idle(&registry));
    }

    #[tokio::test(start_paused = true)]
    async fn the_start_refusals_answer_their_outcomes() {
        let deadline = Instant::now() + Duration::from_secs(30);
        let cases: [(Result<Started<Fake>, ClientError>, BackgroundOutcome); 3] = [
            (Err(ClientError::Locked), BackgroundOutcome::Gated),
            (Ok(Started::NoIdentity), BackgroundOutcome::NoIdentity),
            (
                Err(ClientError::Auth("refresh refused".to_owned())),
                BackgroundOutcome::Unreached,
            ),
        ];
        for (start, expected) in cases {
            let registry = Arc::new(Registry::new());
            let run = spawn_run(&registry, REPLICA, deadline, async move { start });
            assert_eq!(
                run.await.expect("the run task").expect("the run answers"),
                expected
            );
            assert!(idle(&registry));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_pump_that_ends_by_itself_answers_ended() {
        let registry = Arc::new(Registry::new());
        let (client, _pump, probe) = fake(true);
        let (end, ended) = oneshot::channel::<()>();
        let pump: CorePump = Box::pin(async move {
            let _ = ended.await;
        });
        let run = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            opened(client, pump),
        );
        settle().await;
        end.send(()).expect("the pump waits");
        assert_eq!(
            run.await.expect("the run task").expect("the run answers"),
            BackgroundOutcome::Ended
        );
        assert_eq!(probe.closes.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_second_entry_for_the_same_replica_joins_and_moves_the_deadline_later() {
        let registry = Arc::new(Registry::new());
        let start = Instant::now();
        let (client, pump, _probe) = fake(true);
        let first = spawn_run(
            &registry,
            REPLICA,
            start + Duration::from_secs(10),
            opened(client, pump),
        );
        settle().await;
        let second = spawn_run(&registry, REPLICA, start + Duration::from_secs(20), async {
            panic!("a joined entry never opens a client")
        });
        let first = first.await.expect("the run task").expect("the run answers");
        let second = second
            .await
            .expect("the joined task")
            .expect("the join answers");
        assert_eq!(
            (first, second),
            (BackgroundOutcome::CaughtUp, BackgroundOutcome::CaughtUp)
        );
        assert!(
            Instant::now() >= start + Duration::from_secs(20),
            "the run lasted until the later deadline"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_entry_for_another_replica_queues_and_runs_once_the_first_ends() {
        let registry = Arc::new(Registry::new());
        let start = Instant::now();
        let (first_client, first_pump, _first) = fake(true);
        let first = spawn_run(
            &registry,
            REPLICA,
            start + Duration::from_secs(10),
            opened(first_client, first_pump),
        );
        settle().await;
        let (second_client, second_pump, second_probe) = fake(true);
        let second = spawn_run(
            &registry,
            OTHER,
            start + Duration::from_secs(25),
            opened(second_client, second_pump),
        );
        assert_eq!(
            first.await.expect("the run task").expect("answers"),
            BackgroundOutcome::CaughtUp
        );
        assert_eq!(
            second.await.expect("the queued task").expect("answers"),
            BackgroundOutcome::CaughtUp
        );
        assert_eq!(
            second_probe.closes.load(Ordering::Relaxed),
            1,
            "the queued run opened and closed"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_queued_entry_whose_deadline_passes_answers_unreached() {
        let registry = Arc::new(Registry::new());
        let start = Instant::now();
        let (client, pump, _probe) = fake(true);
        let first = spawn_run(
            &registry,
            REPLICA,
            start + Duration::from_secs(30),
            opened(client, pump),
        );
        settle().await;
        let second = spawn_run(&registry, OTHER, start + Duration::from_secs(5), async {
            panic!("a queued entry past its deadline never opens")
        });
        assert_eq!(
            second.await.expect("the queued task").expect("answers"),
            BackgroundOutcome::Unreached
        );
        assert_eq!(
            first.await.expect("the run task").expect("answers"),
            BackgroundOutcome::CaughtUp
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_of_the_same_replica_adopts_the_live_run_and_takes_the_slot() {
        let registry = Arc::new(Registry::new());
        let (client, pump, probe) = fake(true);
        let run = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            opened(client, pump),
        );
        settle().await;
        let LaunchClaim::Adopt(handover) = registry
            .claim_launch::<Fake>(Some(REPLICA))
            .await
            .expect("the claim")
        else {
            panic!("a live run on the same replica is adopted");
        };
        handover
            .verdict
            .send(true)
            .expect("the run waits for the verdict");
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::Adopted
        );
        assert_eq!(
            probe.closes.load(Ordering::Relaxed),
            0,
            "an adopted client stays open"
        );

        // The adopted client is the foreground one now, and a push pokes it.
        let entry = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            async { panic!("an entry beside a foreground client never opens") },
        );
        assert_eq!(
            entry.await.expect("the entry").expect("answers"),
            BackgroundOutcome::Foreground
        );
        assert_eq!(probe.pokes.0.load(Ordering::Relaxed), 1);
        drop(handover.slot);
        assert!(
            idle(&registry),
            "the launch's slot frees when its pump ends"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_adoption_answers_gated() {
        let registry = Arc::new(Registry::new());
        let (client, pump, _probe) = fake(true);
        let run = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            opened(client, pump),
        );
        settle().await;
        let LaunchClaim::Adopt(handover) = registry
            .claim_launch::<Fake>(Some(REPLICA))
            .await
            .expect("the claim")
        else {
            panic!("a live run on the same replica is adopted");
        };
        handover
            .verdict
            .send(false)
            .expect("the run waits for the verdict");
        drop(handover.slot);
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::Gated
        );
        assert!(idle(&registry));
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_of_another_replica_closes_the_run_first() {
        let registry = Arc::new(Registry::new());
        let (client, pump, probe) = fake(false);
        let run = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            opened(client, pump),
        );
        settle().await;
        let claim = registry
            .claim_launch::<Fake>(Some(OTHER))
            .await
            .expect("the claim");
        assert!(
            matches!(claim, LaunchClaim::Open(_)),
            "the launch opens once the run closed"
        );
        assert_eq!(probe.closes.load(Ordering::Relaxed), 1);
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::Unreached
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_entry_beside_a_foreground_client_of_another_replica_opens_nothing() {
        let registry = Arc::new(Registry::new());
        let LaunchClaim::Open(slot) = registry
            .claim_launch::<Fake>(Some(REPLICA))
            .await
            .expect("the claim")
        else {
            panic!("an idle registry lets a launch open");
        };
        let pokes = Arc::new(Pokes::default());
        slot.opened(None, Arc::clone(&pokes) as Arc<dyn CatchUpTarget>);
        let entry = spawn_run(
            &registry,
            OTHER,
            Instant::now() + Duration::from_secs(30),
            async { panic!("an entry beside a foreground client never opens") },
        );
        assert_eq!(
            entry.await.expect("the entry").expect("answers"),
            BackgroundOutcome::Foreground
        );
        assert_eq!(
            pokes.0.load(Ordering::Relaxed),
            0,
            "another replica's client is not woken"
        );
        let beside = open(&registry, Some(OTHER)).await;
        drop(slot);
        assert!(
            !idle(&registry),
            "the launch beside still holds the registry"
        );
        drop(beside);
        assert!(idle(&registry), "the last launch client frees the registry");
    }

    /// A client type other than [`Fake`], whose close and pump never finish.
    struct Stuck;

    impl RunClient for Stuck {
        fn has_attached(&self) -> bool {
            false
        }

        fn close(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(core::future::pending())
        }

        fn catch_up_target(&self) -> Arc<dyn CatchUpTarget> {
            Arc::new(Pokes::default())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_with_another_client_type_closes_the_run_and_opens_its_own() {
        let registry = Arc::new(Registry::new());
        let (client, pump, probe) = fake(true);
        let run = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            opened(client, pump),
        );
        settle().await;
        let claim = registry
            .claim_launch::<Stuck>(Some(REPLICA))
            .await
            .expect("the claim");
        assert!(
            matches!(claim, LaunchClaim::Open(_)),
            "the launch opens its own client once the run closed"
        );
        assert_eq!(probe.closes.load(Ordering::Relaxed), 1);
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::CaughtUp
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_that_stops_waiting_for_a_handover_leaves_the_run_its_client() {
        let registry = Arc::new(Registry::new());
        let (client, pump, probe) = fake(true);
        let run = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            opened(client, pump),
        );
        settle().await;
        let mut claim = Box::pin(registry.claim_launch::<Fake>(Some(REPLICA)));
        // One poll sends the adoption request, then the launch gives up.
        core::future::poll_fn(|context| {
            assert!(claim.as_mut().poll(context).is_pending());
            core::task::Poll::Ready(())
        })
        .await;
        drop(claim);
        settle().await;
        assert_eq!(
            probe.closes.load(Ordering::Relaxed),
            0,
            "the run kept its client open"
        );
        assert!(!idle(&registry), "the run holds the slot again");
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::CaughtUp
        );
        assert!(idle(&registry));
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_behind_a_run_stuck_in_its_close_opens_once_the_close_bound_cuts_it() {
        let registry = Arc::new(Registry::new());
        let start = core::future::ready(Ok(Started::Opened(
            Stuck,
            Box::pin(core::future::pending()) as CorePump,
        )));
        let run = {
            let registry = Arc::clone(&registry);
            tokio::spawn(async move {
                registry
                    .run_in_background(
                        REPLICA.to_owned(),
                        Instant::now() + Duration::from_secs(60),
                        start,
                    )
                    .await
            })
        };
        settle().await;
        let began = Instant::now();
        let claim = registry.claim_launch::<Stuck>(Some(OTHER)).await;
        assert!(matches!(claim, Ok(LaunchClaim::Open(_))));
        assert_eq!(
            Instant::now() - began,
            super::CLOSE_BOUND,
            "the stuck close is cut at its bound"
        );
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::Unreached
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_dropped_entry_frees_the_registry_and_answers_its_joined_entries() {
        let registry = Arc::new(Registry::new());
        let (client, pump, _probe) = fake(true);
        let run = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            opened(client, pump),
        );
        settle().await;
        let joined = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            async { panic!("a joined entry never opens a client") },
        );
        settle().await;
        run.abort();
        let _ = run.await;
        assert!(idle(&registry), "the dropped run freed the registry");
        assert_eq!(
            joined.await.expect("the joined task").expect("answers"),
            BackgroundOutcome::Unreached
        );
        let slot = tokio::time::timeout(Duration::from_secs(1), open(&registry, Some(REPLICA)))
            .await
            .expect("a launch behind a dropped run opens at once");
        drop(slot);
    }

    #[tokio::test(start_paused = true)]
    async fn an_expiry_rereads_a_deadline_a_join_moved_later_and_no_entry_joins_after_it() {
        let registry = Arc::new(Registry::new());
        let now = Instant::now();
        let Entry::Owner(guard, _commands) =
            registry.decide_entry(REPLICA, now, TypeId::of::<Fake>())
        else {
            panic!("an idle registry makes the entry the owner");
        };
        guard.run.set_stage(Stage::Live);
        // The run's timer for `now` has fired, and an entry joins before the run acts on it.
        assert!(matches!(
            registry.decide_entry(REPLICA, now + Duration::from_secs(10), TypeId::of::<Fake>()),
            Entry::Join(..)
        ));
        assert!(!registry.expire(&guard.run), "the joined deadline holds");
        tokio::time::advance(Duration::from_secs(10)).await;
        assert!(registry.expire(&guard.run));
        assert!(
            matches!(
                registry.decide_entry(REPLICA, now + Duration::from_secs(20), TypeId::of::<Fake>()),
                Entry::Wait
            ),
            "an entry waits out a closing run instead of joining it"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_joined_entry_hears_adopted_when_the_launch_answers_after_the_deadline() {
        let registry = Arc::new(Registry::new());
        let (client, pump, _probe) = fake(true);
        let deadline = Instant::now() + Duration::from_secs(10);
        let run = spawn_run(&registry, REPLICA, deadline, opened(client, pump));
        settle().await;
        let joined = spawn_run(&registry, REPLICA, deadline, async {
            panic!("a joined entry never opens a client")
        });
        settle().await;
        let LaunchClaim::Adopt(handover) = registry
            .claim_launch::<Fake>(Some(REPLICA))
            .await
            .expect("the claim")
        else {
            panic!("a live run on the same replica is adopted");
        };
        // The user answers the launch prompt long after the deadline and its close bound.
        tokio::time::sleep_until(deadline + Duration::from_secs(60)).await;
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::Adopted
        );
        assert_eq!(
            joined.await.expect("the joined task").expect("answers"),
            BackgroundOutcome::Adopted
        );
        drop(handover);
    }

    #[tokio::test(start_paused = true)]
    async fn entries_join_and_launches_wait_through_a_starting_run() {
        let registry = Arc::new(Registry::new());
        let (client, pump, probe) = fake(true);
        let start_gate = Arc::new(Notify::new());
        let deadline = Instant::now() + Duration::from_secs(30);
        let run = spawn_run(&registry, REPLICA, deadline, {
            let start_gate = Arc::clone(&start_gate);
            async move {
                start_gate.notified().await;
                Ok(Started::Opened(client, pump))
            }
        });
        settle().await;
        let joined = spawn_run(&registry, REPLICA, deadline, async {
            panic!("a joined entry never opens a client")
        });
        let queued = spawn_run(
            &registry,
            OTHER,
            Instant::now() + Duration::from_secs(5),
            async { panic!("an entry behind a run past its own deadline never opens") },
        );
        let launch = {
            let registry = Arc::clone(&registry);
            tokio::spawn(async move { registry.claim_launch::<Fake>(Some(REPLICA)).await })
        };
        settle().await;
        assert!(
            !launch.is_finished(),
            "the launch waits while the run starts"
        );
        start_gate.notify_one();
        let Ok(LaunchClaim::Adopt(handover)) = launch.await.expect("the launch task") else {
            panic!("the launch adopts once the run is live");
        };
        handover.verdict.send(true).expect("the run waits");
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::Adopted
        );
        assert_eq!(
            joined.await.expect("the joined task").expect("answers"),
            BackgroundOutcome::Adopted
        );
        assert_eq!(
            queued.await.expect("the queued task").expect("answers"),
            BackgroundOutcome::Foreground,
            "the queued entry found the adopting launch's client"
        );
        assert_eq!(probe.pokes.0.load(Ordering::Relaxed), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_of_another_replica_stops_a_start() {
        let registry = Arc::new(Registry::new());
        let run = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            core::future::pending(),
        );
        settle().await;
        let slot = open(&registry, Some(OTHER)).await;
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::Unreached
        );
        drop(slot);
        assert!(idle(&registry));
    }

    /// A client whose close takes `delay`.
    struct SlowClose(Duration);

    impl RunClient for SlowClose {
        fn has_attached(&self) -> bool {
            true
        }

        fn close(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(tokio::time::sleep(self.0))
        }

        fn catch_up_target(&self) -> Arc<dyn CatchUpTarget> {
            Arc::new(Pokes::default())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn entries_and_launches_wait_out_a_closing_run() {
        let registry = Arc::new(Registry::new());
        let deadline = Instant::now() + Duration::from_secs(10);
        let run = {
            let registry = Arc::clone(&registry);
            tokio::spawn(async move {
                registry
                    .run_in_background(
                        REPLICA.to_owned(),
                        deadline,
                        core::future::ready(Ok(Started::Opened(
                            SlowClose(Duration::from_secs(2)),
                            Box::pin(core::future::pending()) as CorePump,
                        ))),
                    )
                    .await
            })
        };
        tokio::time::sleep_until(deadline + Duration::from_secs(1)).await;
        let (client, pump, probe) = fake(true);
        let fresh = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            opened(client, pump),
        );
        settle().await;
        assert_eq!(
            probe.closes.load(Ordering::Relaxed),
            0,
            "the entry waits for the close instead of joining"
        );
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::CaughtUp
        );
        let launch = registry.claim_launch::<SlowClose>(Some(REPLICA)).await;
        assert!(
            matches!(launch, Ok(LaunchClaim::Open(_))),
            "a launch of another client type waits for the fresh run's close"
        );
        assert_eq!(
            fresh.await.expect("the fresh run").expect("answers"),
            BackgroundOutcome::CaughtUp
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_entry_wakes_a_live_run_it_joins() {
        let registry = Arc::new(Registry::new());
        let (client, pump, probe) = fake(true);
        let deadline = Instant::now() + Duration::from_secs(10);
        let run = spawn_run(&registry, REPLICA, deadline, opened(client, pump));
        settle().await;
        let joined = spawn_run(&registry, REPLICA, deadline, async {
            panic!("a joined entry never opens a client")
        });
        settle().await;
        assert_eq!(probe.pokes.0.load(Ordering::Relaxed), 1);
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::CaughtUp
        );
        assert_eq!(
            joined.await.expect("the joined task").expect("answers"),
            BackgroundOutcome::CaughtUp
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_entry_beside_two_launch_clients_wakes_each_on_its_replica() {
        let registry = Arc::new(Registry::new());
        let first = open(&registry, Some(REPLICA)).await;
        let second = open(&registry, None).await;
        let (first_pokes, second_pokes) = (Arc::new(Pokes::default()), Arc::new(Pokes::default()));
        first.opened(
            Some(REPLICA.to_owned()),
            Arc::clone(&first_pokes) as Arc<dyn CatchUpTarget>,
        );
        second.opened(
            Some(REPLICA.to_owned()),
            Arc::clone(&second_pokes) as Arc<dyn CatchUpTarget>,
        );
        let entry = spawn_run(
            &registry,
            REPLICA,
            Instant::now() + Duration::from_secs(30),
            async { panic!("an entry beside launch clients never opens") },
        );
        assert_eq!(
            entry.await.expect("the entry").expect("answers"),
            BackgroundOutcome::Foreground
        );
        assert_eq!(
            (
                first_pokes.0.load(Ordering::Relaxed),
                second_pokes.0.load(Ordering::Relaxed)
            ),
            (1, 1),
            "every client on the replica is woken, the one that learnt its path by signing in too"
        );
        let (end, ended) = oneshot::channel::<()>();
        let pump = first.held_by(Box::pin(async move {
            let _ = ended.await;
        }));
        let pump = tokio::spawn(pump);
        end.send(()).expect("the pump waits");
        pump.await.expect("the pump task");
        assert!(
            !idle(&registry),
            "the second client still holds the registry"
        );
        drop(second);
        assert!(idle(&registry));
    }

    #[cfg(all(feature = "pushups", not(target_family = "wasm")))]
    #[tokio::test(start_paused = true)]
    async fn a_push_wakes_the_live_run_and_nothing_once_it_ends() {
        let registry = Arc::new(Registry::new());
        assert!(registry.push_targets().is_empty());
        let (client, pump, probe) = fake(true);
        let deadline = Instant::now() + Duration::from_secs(10);
        let run = spawn_run(&registry, REPLICA, deadline, opened(client, pump));
        settle().await;
        for target in registry.push_targets() {
            target.catch_up().await;
        }
        assert_eq!(probe.pokes.0.load(Ordering::Relaxed), 1);
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::CaughtUp
        );
        assert!(registry.push_targets().is_empty());
    }
}
