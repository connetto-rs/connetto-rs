//! The wake hook against scripted servers over loopback pairs. A wake probes
//! a connected link at once, so a silently dead one drops within the answer
//! bound, and a foreground return does the same. An offline client's wake ends
//! the running backoff and dials now, a wake never dials inside a
//! rate-limited refusal's stated window, and a pump that stopped never redials
//! on one.

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Instant;

use connetto_client::{
    ClientBuilder, ClientEvent, ConnettoClient, Moment, ReconnectPolicy, SyncStatus, SyncTuning,
    SystemClock, TransportFactory,
};
use connetto_core::messages::{ControlMessage, FatalError, FatalErrorReason, HandshakeAck, Pong};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Cursor, LoopbackTransport, loopback};
use tokio::sync::{Notify, broadcast, mpsc};

const DDL: &str = "CREATE TABLE orders (id INTEGER PRIMARY KEY, label TEXT);";

/// Far beyond every test's run, so only a wake probes a link.
const PROBE_AFTER: Duration = Duration::from_secs(3600);
const ANSWER_WITHIN: Duration = Duration::from_millis(200);
/// Far beyond every test's run, so only a wake ends a backoff.
const LONG_BACKOFF: Duration = Duration::from_secs(3600);
/// The bound every event wait in these tests runs under.
const BOUND: Duration = Duration::from_secs(5);

/// What one dial's scripted server does.
#[derive(Clone)]
enum Answer {
    /// Acks the handshake, answers probes with their own nonce unless quiet,
    /// and drops the link once the test cuts it.
    Serve { quiet: bool },
    /// Refuses the handshake with `reason` and holds the link.
    Refuse(FatalErrorReason),
    /// The dial itself fails.
    Fail,
}

/// A dial that failed at the dialer.
#[derive(Debug, thiserror::Error)]
#[error("the scripted dial failed")]
struct DialFailed;

/// A dialer answering dial `n` with `script(n)`, reporting each dial's
/// instant and counting the probes every server draws.
struct Scripted {
    dials: u32,
    script: fn(u32) -> Answer,
    dialed: mpsc::UnboundedSender<Instant>,
    pings: Arc<AtomicU32>,
    cut: Arc<Notify>,
}

impl TransportFactory for Scripted {
    type Transport = LoopbackTransport;
    type Error = DialFailed;

    fn connect(&mut self) -> impl Future<Output = Result<LoopbackTransport, DialFailed>> + Send {
        let answer = (self.script)(self.dials);
        self.dials += 1;
        let _ = self.dialed.send(Instant::now());
        let pings = Arc::clone(&self.pings);
        let cut = Arc::clone(&self.cut);
        async move {
            let quiet = match answer {
                Answer::Fail => return Err(DialFailed),
                Answer::Serve { quiet } => quiet,
                Answer::Refuse(reason) => {
                    let (mut server, client_end) = loopback();
                    tokio::spawn(async move {
                        let Ok(Some(_)) = server.recv().await else {
                            return;
                        };
                        let _ = server
                            .send_control(ControlMessage::FatalError(FatalError::new(reason)))
                            .await;
                        let _held = server;
                        core::future::pending::<()>().await;
                    });
                    return Ok(client_end);
                }
            };
            let (mut server, client_end) = loopback();
            tokio::spawn(async move {
                let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_)))) =
                    server.recv().await
                else {
                    return;
                };
                server.send_control(ack()).await.expect("ack the handshake");
                loop {
                    let frame = tokio::select! {
                        () = cut.notified() => return,
                        frame = server.recv() => frame,
                    };
                    let Ok(Some(frame)) = frame else {
                        return;
                    };
                    match frame {
                        IncomingFrame::Control(ControlMessage::Ping(ping)) => {
                            pings.fetch_add(1, Ordering::Relaxed);
                            if !quiet {
                                server
                                    .send_control(ControlMessage::Pong(Pong { nonce: ping.nonce }))
                                    .await
                                    .expect("pong the probe");
                            }
                        }
                        IncomingFrame::Control(ControlMessage::Subscribe(sub)) => {
                            super::support::send_seed_snapshot(&mut server, &sub.sub_id).await;
                        }
                        _ => {}
                    }
                }
            });
            Ok(client_end)
        }
    }
}

fn ack() -> ControlMessage {
    ControlMessage::HandshakeAck(HandshakeAck {
        connection_id: "wake".to_owned(),
        session_token: "wake".to_owned(),
        resume_token: "wake".to_owned(),
        current_cursor: Cursor::new(Vec::new()),
        schema_version: None,
        sunset_at_secs: None,
        courier: false,
        push: false,
        durable: false,
        initial_credits: 64,
        writer: Some(connetto_core::messages::WriterGrant {
            number: 1,
            frontier: 0,
        }),
    })
}

/// A running client over a [`Scripted`] dialer, with what the test watches.
struct Running {
    client: ConnettoClient<LoopbackTransport>,
    events: broadcast::Receiver<ClientEvent>,
    dialed: mpsc::UnboundedReceiver<Instant>,
    pings: Arc<AtomicU32>,
    cut: Arc<Notify>,
    pump: tokio::task::JoinHandle<()>,
}

/// Build a client over `script` and spawn its pump, returning once the first
/// connection stands.
async fn running(script: fn(u32) -> Answer, policy: ReconnectPolicy) -> Running {
    let (dial_reports, mut dialed) = mpsc::unbounded_channel();
    let pings = Arc::new(AtomicU32::new(0));
    let cut = Arc::new(Notify::new());
    let scripted = Scripted {
        dials: 0,
        script,
        dialed: dial_reports,
        pings: Arc::clone(&pings),
        cut: Arc::clone(&cut),
    };
    let (running, pump) = ClientBuilder::new(super::support::bundle(DDL), scripted)
        .with_tuning(
            SyncTuning::default()
                .with_probe_after(PROBE_AFTER)
                .with_answer_within(ANSWER_WITHIN),
        )
        .with_reconnect(policy)
        .with_sleeper(|wait| tokio::time::sleep(wait))
        .connect_with_pump()
        .await
        .expect("the first dial hands back a transport");
    let client = running.client().clone();
    let events = client.events();
    let pump = tokio::spawn(pump);
    next_dial(&mut dialed, "the first dial").await;
    Running {
        client,
        events,
        dialed,
        pings,
        cut,
        pump,
    }
}

/// A policy whose every wait outlasts the test, so only a wake redials.
fn long_backoff() -> ReconnectPolicy {
    ReconnectPolicy::default()
        .with_initial_backoff(LONG_BACKOFF)
        .with_max_backoff(LONG_BACKOFF)
        .with_jitter(false)
}

/// Read events until `matches` accepts one, panicking past [`BOUND`].
async fn next_event(
    events: &mut broadcast::Receiver<ClientEvent>,
    what: &str,
    matches: impl Fn(&ClientEvent) -> bool,
) -> ClientEvent {
    tokio::time::timeout(BOUND, async {
        loop {
            let event = events.recv().await.expect("the pump is running");
            if matches(&event) {
                return event;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what} within {BOUND:?}"))
}

/// The instant of the next dial, panicking past [`BOUND`].
async fn next_dial(dialed: &mut mpsc::UnboundedReceiver<Instant>, what: &str) -> Instant {
    tokio::time::timeout(BOUND, dialed.recv())
        .await
        .unwrap_or_else(|_| panic!("{what} within {BOUND:?}"))
        .expect("the dialer lives as long as the pump")
}

fn connected(event: &ClientEvent) -> bool {
    matches!(event, ClientEvent::SyncStatus(SyncStatus::Connected))
}

fn offline(event: &ClientEvent) -> bool {
    matches!(event, ClientEvent::SyncStatus(SyncStatus::Offline))
}

fn reconnecting(event: &ClientEvent) -> bool {
    matches!(event, ClientEvent::Reconnecting { .. })
}

/// A wake on a connected client probes at once, so a link the server went
/// silent on drops within the answer bound, an hour before the silence
/// clock would have probed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wake_probes_a_connected_link_at_once() {
    let mut run = running(|_| Answer::Serve { quiet: true }, long_backoff()).await;
    next_event(&mut run.events, "the connection never stood", connected).await;
    run.client.catch_up().await;
    next_event(&mut run.events, "the silent link never dropped", offline).await;
    assert_eq!(
        run.pings.load(Ordering::Acquire),
        1,
        "the wake sent one probe into the silence"
    );
}

/// A foreground return probes a connected link the same way a wake does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_foreground_return_probes_a_connected_link() {
    let mut run = running(|_| Answer::Serve { quiet: true }, long_backoff()).await;
    next_event(&mut run.events, "the connection never stood", connected).await;
    run.client.back(Moment::now(&SystemClock)).await;
    next_event(&mut run.events, "the silent link never dropped", offline).await;
    assert_eq!(run.pings.load(Ordering::Acquire), 1);
}

/// An answered wake probe keeps the link, so a wake on a healthy connection
/// costs one round trip and no redial.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answered_wake_probe_keeps_the_link() {
    let mut run = running(|_| Answer::Serve { quiet: false }, long_backoff()).await;
    next_event(&mut run.events, "the connection never stood", connected).await;
    run.client.catch_up().await;
    // Silence assertion, bounded by twice the answer bound the probe runs under.
    let dropped = tokio::time::timeout(
        ANSWER_WITHIN * 2,
        next_event(&mut run.events, "", |event| {
            offline(event) || reconnecting(event)
        }),
    )
    .await;
    assert!(dropped.is_err(), "an answered probe never drops the link");
    assert_eq!(run.pings.load(Ordering::Acquire), 1);
    assert!(
        run.dialed.try_recv().is_err(),
        "no redial on a healthy link"
    );
}

/// A wake on an offline client ends the hour-long backoff and dials now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wake_redials_before_the_backoff_would_end() {
    let mut run = running(|_| Answer::Serve { quiet: false }, long_backoff()).await;
    next_event(&mut run.events, "the connection never stood", connected).await;
    run.cut.notify_one();
    next_event(
        &mut run.events,
        "the cut link never backed off",
        reconnecting,
    )
    .await;
    run.client.catch_up().await;
    next_dial(&mut run.dialed, "the wake never redialed").await;
    next_event(&mut run.events, "the redial never connected", connected).await;
}

/// A wake right after a rate-limited refusal dials no sooner than the window
/// the refusal stated, and still well before the backoff would end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wake_waits_out_a_rate_limited_window() {
    const WINDOW: Duration = Duration::from_millis(800);
    let mut run = running(
        |dial| match dial {
            1 => Answer::Refuse(FatalErrorReason::RateLimited {
                retry_after_ms: u64::try_from(WINDOW.as_millis()).expect("a small window"),
            }),
            _ => Answer::Serve { quiet: false },
        },
        long_backoff(),
    )
    .await;
    next_event(&mut run.events, "the connection never stood", connected).await;
    run.cut.notify_one();
    next_event(
        &mut run.events,
        "the cut link never backed off",
        reconnecting,
    )
    .await;
    run.client.catch_up().await;
    let refused = next_dial(&mut run.dialed, "the wake never redialed").await;
    next_event(
        &mut run.events,
        "the refusal never backed off",
        reconnecting,
    )
    .await;
    run.client.catch_up().await;
    let admitted = next_dial(&mut run.dialed, "the wake after the window never dialed").await;
    assert!(
        admitted.duration_since(refused) >= WINDOW,
        "the wake dialed {:?} after the refusal, inside its {WINDOW:?} window",
        admitted.duration_since(refused)
    );
    next_event(
        &mut run.events,
        "the admitted dial never connected",
        connected,
    )
    .await;
}

/// A pump that stopped, here with its retry budget spent, never redials on
/// a wake, since a push cannot cure what stopped it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stopped_pump_never_redials_on_a_wake() {
    let mut run = running(
        |dial| match dial {
            0 => Answer::Serve { quiet: false },
            _ => Answer::Fail,
        },
        ReconnectPolicy::default()
            .with_initial_backoff(Duration::ZERO)
            .with_jitter(false)
            .with_max_attempts(Some(1)),
    )
    .await;
    next_event(&mut run.events, "the connection never stood", connected).await;
    run.cut.notify_one();
    next_dial(&mut run.dialed, "the one retry never dialed").await;
    tokio::time::timeout(BOUND, &mut run.pump)
        .await
        .expect("the pump stops once its retry budget is spent")
        .expect("the pump task");
    run.client.catch_up().await;
    // Silence assertion, bounded well past the zero backoff a redial would take.
    let redialed = tokio::time::timeout(ANSWER_WITHIN, run.dialed.recv()).await;
    assert!(
        !matches!(redialed, Ok(Some(_))),
        "a stopped pump dialed again on a wake"
    );
}
