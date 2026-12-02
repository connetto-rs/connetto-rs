//! The process registry of the one client a background run or a launch
//! holds, and the run a push starts in a closed application.
//!
//! The situations and events are `plans/pushups-wake.md`'s run table. One
//! client per process keeps the shared store and the device-scoped stores to
//! one writer, and a launch takes a running background client back instead
//! of opening its replica a second time.

use core::future::Future;
use core::pin::Pin;
use core::time::Duration;
use std::any::{Any, TypeId};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};

use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::ClientError;
use crate::builder::CorePump;
use crate::live::CatchUpTarget;

/// What a background run did with the time it was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackgroundOutcome {
    /// The link attached and the run fetched until its deadline, keeping every frame applied by then.
    CaughtUp,
    /// The replica's secrets sit behind the user-verification gate, so the
    /// run opened nothing and the push only presents.
    Gated,
    /// No stored identity to sign in as, or an account choice that needs
    /// the user, so the run opened nothing.
    NoIdentity,
    /// A launch took the running client over.
    Adopted,
    /// The link never attached before the deadline.
    Unreached,
    /// The client's pump ended by itself, from a revoked device or a session
    /// failure that a reconnect cannot cure.
    Ended,
    /// A launch's client was already open in this process, and was woken when it holds the same replica.
    Foreground,
}

/// How long a closing client may take before whoever waits on it stops.
const CLOSE_BOUND: Duration = Duration::from_secs(5);

/// What the run needs of the client it opens.
pub(crate) trait RunClient: Send + 'static {
    /// Whether the link attached at least once.
    fn has_attached(&self) -> bool;
    /// Close the client.
    fn close(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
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
    /// The pump the run spawned.
    pub(crate) pump: JoinHandle<()>,
    /// The registry slot the launch now holds.
    pub(crate) slot: ForegroundSlot,
    /// Whether the launch's key read accepted the client.
    pub(crate) verdict: oneshot::Sender<bool>,
}

/// One background run's shared state.
struct Run {
    stage: Mutex<Stage>,
    deadline: watch::Sender<Instant>,
    commands: mpsc::UnboundedSender<Command>,
    /// The type of the run's client, which only a launch of the same type adopts.
    client: TypeId,
    /// The run's answer, an error kept as text so every joined entry gets a copy.
    outcome: watch::Sender<Option<Result<BackgroundOutcome, String>>>,
}

impl Run {
    fn stage(&self) -> Stage {
        *self.stage.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Who holds the registry's slot.
enum Holder {
    Run(Arc<Run>),
    /// A launch's client, with its wake target once it opened.
    Foreground(Option<Arc<dyn CatchUpTarget>>),
}

struct Slot {
    /// The replica path, `None` for a launch that learns its account only
    /// by signing in.
    path: Option<String>,
    holder: Holder,
    id: u64,
}

#[derive(Default)]
struct Slots {
    slot: Option<Slot>,
    next_id: u64,
}

/// The registry of one process, or of one test.
pub(crate) struct Registry {
    slots: Mutex<Slots>,
    changed: watch::Sender<u64>,
    /// Serialises a background entry's keyring arming and registration against a launch's claim.
    admission: tokio::sync::Mutex<()>,
}

/// The registry every build in this process shares.
pub(crate) static PROCESS: LazyLock<Arc<Registry>> = LazyLock::new(|| Arc::new(Registry::new()));

/// How a launch goes on.
pub(crate) enum LaunchClaim {
    /// Open as usual, holding the slot.
    Open(ForegroundSlot),
    /// Open as usual beside the launch already holding the slot.
    Beside,
    /// Take the running client.
    Adopt(Handover),
}

/// A launch's hold on the registry, released when dropped.
pub(crate) struct ForegroundSlot {
    registry: Arc<Registry>,
    id: u64,
}

impl ForegroundSlot {
    /// Record the opened client's replica and wake target.
    pub(crate) fn opened(&self, path: Option<String>, target: Arc<dyn CatchUpTarget>) {
        let mut slots = self.registry.slots();
        if let Some(slot) = slots.slot.as_mut().filter(|slot| slot.id == self.id) {
            if path.is_some() {
                slot.path = path;
            }
            slot.holder = Holder::Foreground(Some(target));
        }
    }
}

impl Drop for ForegroundSlot {
    fn drop(&mut self) {
        self.registry.release(self.id);
    }
}

impl Registry {
    pub(crate) fn new() -> Self {
        Self {
            slots: Mutex::new(Slots::default()),
            changed: watch::channel(0).0,
            admission: tokio::sync::Mutex::new(()),
        }
    }

    /// Take the admission, bounded so a stalled keyring read never stalls a
    /// launch for good.
    ///
    /// # Errors
    ///
    /// [`ClientError::ReplicaBusy`] when the admission stays held past the
    /// close bound.
    pub(crate) async fn admit(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, ClientError> {
        tokio::time::timeout(CLOSE_BOUND, self.admission.lock())
            .await
            .map_err(|_| {
                ClientError::ReplicaBusy(
                    "a background run on this device held its admission too long".to_owned(),
                )
            })
    }

    /// Whether no run or launch holds the slot.
    pub(crate) fn is_idle(&self) -> bool {
        self.slots().slot.is_none()
    }

    fn slots(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tell every waiter the slot changed.
    fn bump(&self) {
        self.changed
            .send_modify(|version| *version = version.wrapping_add(1));
    }

    /// Empty the slot when `id` still holds it.
    fn release(&self, id: u64) {
        let mut slots = self.slots();
        if slots.slot.as_ref().is_some_and(|slot| slot.id == id) {
            slots.slot = None;
            drop(slots);
            self.bump();
        }
    }

    /// Take the slot for `holder`, handing back its id.
    fn take(slots: &mut Slots, path: Option<String>, holder: Holder) -> u64 {
        slots.next_id = slots.next_id.wrapping_add(1);
        let id = slots.next_id;
        slots.slot = Some(Slot { path, holder, id });
        id
    }

    /// Decide how a launch for the replica at `path` goes on, `None` when the
    /// launch learns its account only by signing in, adopting a run only
    /// when its client is a `Client`.
    ///
    /// # Errors
    ///
    /// [`ClientError::ReplicaBusy`] when a run outlives its deadline by more
    /// than the close bound.
    pub(crate) async fn claim_launch<Client: 'static>(
        self: &Arc<Self>,
        path: Option<&str>,
    ) -> Result<LaunchClaim, ClientError> {
        loop {
            let admission = self.admit().await?;
            let (run, same, mut changed) = {
                let mut slots = self.slots();
                let changed = self.changed.subscribe();
                match &slots.slot {
                    None => {
                        let id = Self::take(
                            &mut slots,
                            path.map(str::to_owned),
                            Holder::Foreground(None),
                        );
                        drop(slots);
                        self.bump();
                        return Ok(LaunchClaim::Open(ForegroundSlot {
                            registry: Arc::clone(self),
                            id,
                        }));
                    }
                    Some(Slot {
                        holder: Holder::Foreground(_),
                        ..
                    }) => return Ok(LaunchClaim::Beside),
                    Some(Slot {
                        holder: Holder::Run(run),
                        path: held,
                        ..
                    }) => (
                        Arc::clone(run),
                        path.is_some()
                            && held.as_deref() == path
                            && run.client == TypeId::of::<Client>(),
                        changed,
                    ),
                }
            };
            drop(admission);
            let bound = *run.deadline.borrow() + CLOSE_BOUND;
            match (same, run.stage()) {
                (true, Stage::Live) => {
                    let (reply, answer) = oneshot::channel();
                    if run.commands.send(Command::Adopt(reply)).is_ok()
                        && let Ok(Ok(handover)) = tokio::time::timeout(CLOSE_BOUND, answer).await
                    {
                        return Ok(LaunchClaim::Adopt(handover));
                    }
                    // The run ended before it could answer, so the slot moved on.
                    continue;
                }
                (false, Stage::Starting | Stage::Live) => {
                    let _ = run.commands.send(Command::Preempt);
                }
                (_, Stage::Starting | Stage::Closing) => {}
            }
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

    /// Run the background catch-up for the replica at `path` until
    /// `deadline`, opening the client through `start` only when no other run
    /// or launch holds the slot.
    ///
    /// # Errors
    ///
    /// [`ClientError`] from the start, other than the refusals the outcome
    /// names.
    pub(crate) async fn run_in_background<Client, Start>(
        self: &Arc<Self>,
        admission: tokio::sync::MutexGuard<'_, ()>,
        path: String,
        deadline: Instant,
        start: Start,
    ) -> Result<BackgroundOutcome, ClientError>
    where
        Client: RunClient,
        Start: Future<Output = Result<Started<Client>, ClientError>>,
    {
        let mut admission = Some(admission);
        let (run, id, commands) = loop {
            let mut changed = self.changed.subscribe();
            let decision = self.decide_entry(&path, deadline, TypeId::of::<Client>());
            drop(admission.take());
            match decision {
                Entry::Owner(owned) => {
                    self.bump();
                    break owned;
                }
                Entry::Foreground(target) => {
                    if let Some(target) = target {
                        target.catch_up().await;
                    }
                    return Ok(BackgroundOutcome::Foreground);
                }
                Entry::Join(run) => return join(&run).await,
                Entry::Wait => {}
            }
            if tokio::time::timeout_at(deadline, changed.changed())
                .await
                .is_err()
            {
                return Ok(BackgroundOutcome::Unreached);
            }
        };
        let outcome = self.drive(&run, id, commands, start).await;
        let _ = run
            .outcome
            .send(Some(outcome.as_ref().copied().map_err(ToString::to_string)));
        outcome
    }

    /// What a background entry for `path` with a `client` typed client does
    /// with the slot as it stands, taking it when it is free.
    fn decide_entry(&self, path: &str, deadline: Instant, client: TypeId) -> Entry {
        let mut slots = self.slots();
        let Some(slot) = &slots.slot else {
            let (commands_sender, commands) = mpsc::unbounded_channel();
            let run = Arc::new(Run {
                stage: Mutex::new(Stage::Starting),
                deadline: watch::channel(deadline).0,
                commands: commands_sender,
                client,
                outcome: watch::channel(None).0,
            });
            let id = Self::take(
                &mut slots,
                Some(path.to_owned()),
                Holder::Run(Arc::clone(&run)),
            );
            return Entry::Owner((run, id, commands));
        };
        let same = slot.path.as_deref() == Some(path);
        match &slot.holder {
            Holder::Foreground(target) => {
                Entry::Foreground(target.as_ref().filter(|_| same).map(Arc::clone))
            }
            Holder::Run(run) if same && run.stage() != Stage::Closing => {
                run.deadline.send_modify(|at| *at = (*at).max(deadline));
                Entry::Join(Arc::clone(run))
            }
            Holder::Run(_) => Entry::Wait,
        }
    }

    /// The owner's half of a run, from its start to its answer.
    async fn drive<Client, Start>(
        self: &Arc<Self>,
        run: &Arc<Run>,
        id: u64,
        mut commands: mpsc::UnboundedReceiver<Command>,
        start: Start,
    ) -> Result<BackgroundOutcome, ClientError>
    where
        Client: RunClient,
        Start: Future<Output = Result<Started<Client>, ClientError>>,
    {
        let started = tokio::select! {
            biased;
            () = passed(run) => None,
            Some(Command::Preempt) = commands.recv() => None,
            started = start => Some(started),
        };
        let (mut client, pump) = match started {
            Some(Ok(Started::Opened(client, pump))) => (client, pump),
            Some(Ok(Started::NoIdentity)) => {
                return self.end(id, Ok(BackgroundOutcome::NoIdentity));
            }
            Some(Err(ClientError::Locked)) => return self.end(id, Ok(BackgroundOutcome::Gated)),
            // A refresh the server never answered is a run that never reached it.
            Some(Err(ClientError::Auth(_))) | None => {
                return self.end(id, Ok(BackgroundOutcome::Unreached));
            }
            Some(Err(err)) => return self.end(id, Err(err)),
        };
        *run.stage.lock().unwrap_or_else(PoisonError::into_inner) = Stage::Live;
        self.bump();
        let mut pump = tokio::spawn(pump);
        loop {
            let command = tokio::select! {
                biased;
                _ = &mut pump => return self.end(id, Ok(BackgroundOutcome::Ended)),
                command = commands.recv() => command,
                () = passed(run) => None,
            };
            let Some(Command::Adopt(reply)) = command else {
                return self.close(run, id, client, pump).await;
            };
            match self.hand_over(run, id, client, pump, reply) {
                Ok(verdict) => {
                    return Ok(if verdict.await.unwrap_or(false) {
                        BackgroundOutcome::Adopted
                    } else {
                        BackgroundOutcome::Gated
                    });
                }
                // The launch stopped waiting, so the run keeps its client.
                Err((kept, kept_pump)) => (client, pump) = (kept, kept_pump),
            }
        }
    }

    /// Hand the client to an adopting launch, or back to the run when the launch stopped waiting.
    fn hand_over<Client: RunClient>(
        self: &Arc<Self>,
        run: &Arc<Run>,
        id: u64,
        client: Client,
        pump: JoinHandle<()>,
        reply: oneshot::Sender<Handover>,
    ) -> Result<oneshot::Receiver<bool>, (Client, JoinHandle<()>)> {
        let target = client.catch_up_target();
        let adopted = {
            let mut slots = self.slots();
            let path = slots
                .slot
                .as_ref()
                .filter(|slot| slot.id == id)
                .and_then(|slot| slot.path.clone());
            Self::take(&mut slots, path, Holder::Foreground(Some(target)))
        };
        self.bump();
        let (verdict, answer) = oneshot::channel();
        let handover = Handover {
            client: Box::new(client),
            pump,
            slot: ForegroundSlot {
                registry: Arc::clone(self),
                id: adopted,
            },
            verdict,
        };
        match reply.send(handover) {
            Ok(()) => Ok(answer),
            Err(handover) => {
                let Handover {
                    client, pump, slot, ..
                } = handover;
                // The run takes its slot back, so the launch's drop frees nothing.
                {
                    let mut slots = self.slots();
                    if let Some(held) = slots.slot.as_mut().filter(|held| held.id == slot.id) {
                        held.holder = Holder::Run(Arc::clone(run));
                        held.id = id;
                    }
                }
                drop(slot);
                self.bump();
                let client = *client
                    .downcast::<Client>()
                    .unwrap_or_else(|_| unreachable!("the run boxed its own client"));
                Err((client, pump))
            }
        }
    }

    /// Close the run's client and answer by whether it ever attached.
    async fn close<Client: RunClient>(
        self: &Arc<Self>,
        run: &Run,
        id: u64,
        client: Client,
        pump: JoinHandle<()>,
    ) -> Result<BackgroundOutcome, ClientError> {
        *run.stage.lock().unwrap_or_else(PoisonError::into_inner) = Stage::Closing;
        self.bump();
        let _ = tokio::time::timeout(CLOSE_BOUND, client.close()).await;
        let attached = client.has_attached();
        drop(client);
        if tokio::time::timeout(CLOSE_BOUND, pump).await.is_err() {
            tracing::warn!("a background run's pump outlived its close bound");
        }
        self.end(
            id,
            Ok(if attached {
                BackgroundOutcome::CaughtUp
            } else {
                BackgroundOutcome::Unreached
            }),
        )
    }

    /// Free the slot and answer.
    fn end(
        &self,
        id: u64,
        outcome: Result<BackgroundOutcome, ClientError>,
    ) -> Result<BackgroundOutcome, ClientError> {
        self.release(id);
        outcome
    }
}

/// What a background entry does with the slot.
enum Entry {
    /// It took the slot, with the run, its id and its command queue.
    Owner((Arc<Run>, u64, mpsc::UnboundedReceiver<Command>)),
    /// A launch's client holds it, woken when it opened the same replica.
    Foreground(Option<Arc<dyn CatchUpTarget>>),
    /// A run for the same replica holds it.
    Join(Arc<Run>),
    /// Another run holds it.
    Wait,
}

/// The answer of a run this entry joined, bounded by the run's deadline and
/// its close.
async fn join(run: &Run) -> Result<BackgroundOutcome, ClientError> {
    let mut outcome = run.outcome.subscribe();
    loop {
        let bound = *run.deadline.borrow() + CLOSE_BOUND;
        if let Some(answer) = outcome.borrow_and_update().clone() {
            return answer.map_err(ClientError::Session);
        }
        match tokio::time::timeout_at(bound, outcome.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) | Err(_) => return Ok(BackgroundOutcome::Unreached),
        }
    }
}

/// Resolves once the run's deadline, which joined entries may move later,
/// has passed.
async fn passed(run: &Run) {
    let mut deadline = run.deadline.subscribe();
    loop {
        let at = *deadline.borrow_and_update();
        tokio::select! {
            () = tokio::time::sleep_until(at) => return,
            changed = deadline.changed() => {
                if changed.is_err() {
                    return;
                }
            }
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

    use super::{BackgroundOutcome, LaunchClaim, Registry, RunClient, Started};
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
        tokio::spawn(async move {
            let admission = registry.admit().await?;
            registry
                .run_in_background(admission, path, deadline, start)
                .await
        })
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
        assert!(registry.is_idle(), "the run freed the slot");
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
        assert!(registry.is_idle());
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
            assert!(registry.is_idle());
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
            registry.is_idle(),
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
        assert!(registry.is_idle());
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
        assert!(matches!(
            registry
                .claim_launch::<Fake>(Some(OTHER))
                .await
                .expect("the claim"),
            LaunchClaim::Beside
        ));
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
        assert!(!registry.is_idle(), "the run holds the slot again");
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::CaughtUp
        );
        assert!(registry.is_idle());
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_behind_a_run_stuck_in_its_close_answers_replica_busy() {
        let registry = Arc::new(Registry::new());
        let start = core::future::ready(Ok(Started::Opened(
            Stuck,
            Box::pin(core::future::pending()) as CorePump,
        )));
        let run = {
            let registry = Arc::clone(&registry);
            tokio::spawn(async move {
                let admission = registry.admit().await?;
                registry
                    .run_in_background(
                        admission,
                        REPLICA.to_owned(),
                        Instant::now() + Duration::from_secs(1),
                        start,
                    )
                    .await
            })
        };
        settle().await;
        let claim = registry.claim_launch::<Stuck>(Some(OTHER)).await;
        assert!(
            matches!(claim, Err(ClientError::ReplicaBusy(_))),
            "the launch stops waiting once the run outlived its deadline"
        );
        assert_eq!(
            run.await.expect("the run task").expect("answers"),
            BackgroundOutcome::Unreached
        );
        assert!(registry.is_idle(), "the stuck run still frees the slot");
    }

    #[tokio::test(start_paused = true)]
    async fn a_launch_behind_a_held_admission_answers_replica_busy() {
        let registry = Arc::new(Registry::new());
        let _held = registry.admit().await.expect("the admission");
        assert!(matches!(
            registry.claim_launch::<Fake>(Some(REPLICA)).await,
            Err(ClientError::ReplicaBusy(_))
        ));
    }
}
