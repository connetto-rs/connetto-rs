//! The relay hub's wake. A wake probes a standing upstream at once, so a
//! silent one drops within the answer bound an hour before the silence clock
//! would probe it, and a wake on an offline hub ends its backoff and dials
//! now, never inside a rate-limited refusal's window. A page's wake and a
//! tab's return reach the hub on the visibility channel.
//!
//! Runs in a dedicated worker for the wasm SQLite build.

#![cfg(all(target_family = "wasm", target_os = "unknown"))]

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use connetto_client::{ClientBuilder, ReconnectPolicy, SyncTuning};
use connetto_core::messages::{
    BulkMessage, ControlMessage, FatalError, FatalErrorReason, Handshake, HandshakeAck, Pong,
    SyncStatus, WriterGrant,
};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Cursor, LoopbackError, LoopbackTransport, PROTOCOL_VERSION, loopback};
use connetto_web::visibility::{VISIBILITY_CHANNEL, report_wake, track_visibility};
use connetto_web::workers::sleep;
use connetto_web::{HubReconnect, RelayHub};
use wasm_bindgen_futures::spawn_local;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::BroadcastChannel;

#[path = "hub_mismatch/support.rs"]
mod support;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// Far beyond every test's run, so only a wake probes a link.
const PROBE_AFTER: Duration = Duration::from_secs(3600);
const ANSWER_WITHIN: Duration = Duration::from_millis(200);
/// Far beyond every test's run, so only a wake ends a backoff.
const LONG_BACKOFF: Duration = Duration::from_secs(3600);
/// The bound every wait on the hub runs under.
const BOUND: Duration = Duration::from_secs(5);

/// What one fake upstream does after the handshake.
enum Upstream {
    /// Acknowledges, then never answers a probe.
    Silent,
    /// Acknowledges and answers every probe.
    Answering,
    /// Refuses the handshake with the reason.
    Refusing(FatalErrorReason),
    /// Holds a dial until the test releases its failure.
    FailingDial(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
    ),
    /// Holds a handshake until the test releases its refusal.
    HeldRefusal(
        tokio::sync::oneshot::Sender<()>,
        tokio::sync::oneshot::Receiver<()>,
        FatalErrorReason,
    ),
}

/// Serve one upstream as `behaviour` says, counting the probes it draws.
async fn upstream(mut server: LoopbackTransport, behaviour: Upstream, pings: Rc<Cell<u32>>) {
    let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_)))) = server.recv().await else {
        return;
    };
    let behaviour = match behaviour {
        Upstream::HeldRefusal(entered, release, reason) => {
            let _ = entered.send(());
            bounded(release).await.expect("release refusal");
            Upstream::Refusing(reason)
        }
        behaviour => behaviour,
    };
    if let Upstream::Refusing(reason) = behaviour {
        let _ = server
            .send_control(ControlMessage::FatalError(FatalError::new(reason)))
            .await;
        return;
    }
    server
        .send_control(ControlMessage::HandshakeAck(HandshakeAck {
            connection_id: "wake-upstream".to_owned(),
            session_token: "wake".to_owned(),
            resume_token: String::new(),
            current_cursor: Cursor::new(Vec::new()),
            schema_version: None,
            sunset_at_secs: None,
            courier: false,
            push: false,
            durable: false,
            initial_credits: 64,
            writer: Some(WriterGrant {
                number: 1,
                frontier: 0,
            }),
        }))
        .await
        .expect("handshake ack");
    while let Ok(Some(frame)) = server.recv().await {
        if let IncomingFrame::Control(ControlMessage::Ping(ping)) = frame {
            pings.set(pings.get() + 1);
            if matches!(behaviour, Upstream::Answering) {
                server
                    .send_control(ControlMessage::Pong(Pong { nonce: ping.nonce }))
                    .await
                    .expect("pong");
            }
        }
    }
}

/// A hub over a silent first upstream whose redial `n` answers as
/// `redial(n)`, with a handshaken tab and what the test watches.
struct Running {
    hub: RelayHub,
    tab: LoopbackTransport,
    /// Probes the first upstream drew.
    pings: Rc<Cell<u32>>,
    /// The `Date.now` reading of every redial, in order.
    dialed: Rc<RefCell<Vec<f64>>>,
}

/// Refuses probes independently of the receive half.
struct WakeTransport {
    inner: LoopbackTransport,
    refuse_probe: bool,
}

impl Transport for WakeTransport {
    type Error = LoopbackError;

    /// Sends control frames unless the probe is refused.
    async fn send_control(&mut self, message: ControlMessage) -> Result<(), Self::Error> {
        if self.refuse_probe && matches!(message, ControlMessage::Ping(_)) {
            return Err(LoopbackError::Disconnected);
        }
        self.inner.send_control(message).await
    }

    /// Sends bulk frames.
    async fn send_bulk(&mut self, message: BulkMessage) -> Result<(), Self::Error> {
        self.inner.send_bulk(message).await
    }

    /// Receives upstream frames.
    async fn recv(&mut self) -> Result<Option<IncomingFrame>, Self::Error> {
        self.inner.recv().await
    }

    /// Closes the link.
    async fn close(&mut self) -> Result<(), Self::Error> {
        self.inner.close().await
    }
}

/// Bounds a correlated fixture operation.
async fn bounded<Output>(future: impl Future<Output = Output>) -> Output {
    tokio::select! {
        output = future => output,
        () = sleep(BOUND) => panic!("fixture operation exceeded its bound"),
    }
}

/// Starts a silent link with hour-long retry waits.
async fn running(redial: fn(usize) -> Upstream) -> Running {
    configured(Upstream::Silent, false, LONG_BACKOFF, redial).await
}

/// Starts a hub with controlled upstream and retry behaviour.
async fn configured(
    first: Upstream,
    refuse_probe: bool,
    backoff: Duration,
    mut redial: impl FnMut(usize) -> Upstream + 'static,
) -> Running {
    let pings = Rc::new(Cell::new(0));
    let (worker_upstream, fake_upstream) = loopback();
    spawn_local(upstream(fake_upstream, first, Rc::clone(&pings)));
    let worker = ClientBuilder::new(
        support::schema(),
        support::once(WakeTransport {
            inner: worker_upstream,
            refuse_probe,
        }),
    )
    .with_client_id("hub-wake-worker")
    .with_tuning(
        SyncTuning::default()
            .with_probe_after(PROBE_AFTER)
            .with_answer_within(ANSWER_WITHIN),
    )
    .connect_driven()
    .await
    .expect("worker connect");
    let dialed = Rc::new(RefCell::new(Vec::new()));
    let reconnect = HubReconnect {
        factory: {
            let dialed = Rc::clone(&dialed);
            move || {
                let behaviour = {
                    let mut dialed = dialed.borrow_mut();
                    let behaviour = redial(dialed.len());
                    dialed.push(js_sys::Date::now());
                    behaviour
                };
                async move {
                    if let Upstream::FailingDial(entered, release) = behaviour {
                        let _ = entered.send(());
                        bounded(release).await.expect("release dial");
                        return Err(LoopbackError::Disconnected);
                    }
                    let (server, client) = loopback();
                    spawn_local(upstream(server, behaviour, Rc::new(Cell::new(0))));
                    Ok(WakeTransport {
                        inner: client,
                        refuse_probe: false,
                    })
                }
            }
        },
        sleeper: sleep,
        policy: ReconnectPolicy::default()
            .with_initial_backoff(backoff)
            .with_max_backoff(backoff)
            .with_jitter(false),
        upstream: Vec::new(),
    };
    let (hub, pump, _notices) =
        RelayHub::with_reconnect(worker, ":memory:", reconnect).expect("relay hub");
    spawn_local(async move {
        let _ = pump.await;
    });
    let (mut tab, relay_end) = loopback();
    hub.attach(relay_end);
    tab.send_control(ControlMessage::Handshake(
        Handshake::new(PROTOCOL_VERSION, "wake-tab").with_major(support::major()),
    ))
    .await
    .expect("tab handshake");
    let mut run = Running {
        hub,
        tab,
        pings,
        dialed,
    };
    assert_eq!(next_status(&mut run.tab).await, SyncStatus::Connected);
    run
}

/// The next sync status the tab is told, panicking past [`BOUND`].
async fn next_status(tab: &mut LoopbackTransport) -> SyncStatus {
    let told = async {
        loop {
            match tab.recv().await.expect("tab recv").expect("tab frame") {
                IncomingFrame::Control(ControlMessage::SyncStatus(status)) => return status,
                IncomingFrame::Control(ControlMessage::FatalError(fatal)) => {
                    panic!("the hub closed the tab: {fatal:?}")
                }
                _ => {}
            }
        }
    };
    tokio::select! {
        status = told => status,
        () = sleep(BOUND) => panic!("the tab heard no status within {BOUND:?}"),
    }
}

/// A wake on a connected hub probes at once, so the silent upstream drops
/// within the answer bound.
#[wasm_bindgen_test]
async fn a_wake_probes_a_silent_upstream_at_once() {
    let mut run = running(|_| Upstream::Answering).await;
    run.hub.catch_up();
    assert_eq!(
        next_status(&mut run.tab).await,
        SyncStatus::Offline,
        "the wake's probe found the upstream silent"
    );
    assert_eq!(
        run.pings.get(),
        1,
        "the wake sent one probe into the silence"
    );
}

/// A wake on an offline hub ends the hour-long backoff and dials now.
#[wasm_bindgen_test]
async fn a_wake_ends_the_hubs_backoff() {
    let mut run = running(|_| Upstream::Answering).await;
    run.hub.catch_up();
    assert_eq!(next_status(&mut run.tab).await, SyncStatus::Offline);
    assert!(run.dialed.borrow().is_empty(), "no dial before the wake");
    run.hub.catch_up();
    assert_eq!(
        next_status(&mut run.tab).await,
        SyncStatus::Connected,
        "the wake redialed before the backoff would end"
    );
    assert_eq!(run.dialed.borrow().len(), 1);
}

/// Wakes after a rate-limited refusal dial no sooner than the window the
/// refusal stated, and still well before the backoff would end.
#[wasm_bindgen_test]
async fn wakes_wait_out_a_rate_limited_window() {
    const WINDOW_MS: u32 = 800;
    let mut run = running(|dial| match dial {
        0 => Upstream::Refusing(FatalErrorReason::RateLimited {
            retry_after_ms: u64::from(WINDOW_MS),
        }),
        _ => Upstream::Answering,
    })
    .await;
    run.hub.catch_up();
    assert_eq!(next_status(&mut run.tab).await, SyncStatus::Offline);
    // A wake every few milliseconds, so one lands in every phase the
    // recovery passes through.
    let started = js_sys::Date::now();
    while run.dialed.borrow().len() < 2 {
        assert!(
            js_sys::Date::now() - started < BOUND.as_secs_f64() * 1000.0,
            "the wakes never reached a second dial, dialed {:?}",
            run.dialed.borrow()
        );
        run.hub.catch_up();
        sleep(Duration::from_millis(20)).await;
    }
    let (refused, admitted) = {
        let dialed = run.dialed.borrow();
        (dialed[0], dialed[1])
    };
    assert!(
        admitted - refused >= f64::from(WINDOW_MS),
        "a wake dialed {}ms after the refusal, inside its {WINDOW_MS}ms window",
        admitted - refused
    );
    assert_eq!(next_status(&mut run.tab).await, SyncStatus::Connected);
}

/// A page's wake on the visibility channel reaches the hub, which probes.
#[wasm_bindgen_test]
async fn a_page_wake_reaches_the_hub() {
    let mut run = running(|_| Upstream::Answering).await;
    track_visibility(run.hub.clone());
    report_wake();
    assert_eq!(
        next_status(&mut run.tab).await,
        SyncStatus::Offline,
        "the page's wake probed the silent upstream"
    );
}

/// A tab's return on the visibility channel makes the hub probe.
#[wasm_bindgen_test]
async fn a_tab_return_makes_the_hub_probe() {
    let mut run = running(|_| Upstream::Answering).await;
    track_visibility(run.hub.clone());
    let channel = BroadcastChannel::new(VISIBILITY_CHANNEL).expect("open the visibility channel");
    channel
        .post_message(&wasm_bindgen::JsValue::from_str("vis:returning-tab:v"))
        .expect("post the visibility report");
    assert_eq!(
        next_status(&mut run.tab).await,
        SyncStatus::Offline,
        "the return probed the silent upstream"
    );
}

/// A wake during a failed dial ends the next retry wait.
#[wasm_bindgen_test]
async fn a_wake_during_connecting_survives_failure() {
    held_failure(false).await;
}

/// A wake during a refused attach ends the next retry wait at its floor.
#[wasm_bindgen_test]
async fn a_wake_during_attaching_survives_refusal() {
    held_failure(true).await;
}

/// Releases a failed recovery only after its wake has reached the hub.
async fn held_failure(attaching: bool) {
    let (entered, arriving) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel();
    let mut held = Some(if attaching {
        Upstream::HeldRefusal(
            entered,
            released,
            FatalErrorReason::RateLimited {
                retry_after_ms: 200,
            },
        )
    } else {
        Upstream::FailingDial(entered, released)
    });
    let mut run = configured(Upstream::Silent, false, LONG_BACKOFF, move |_| {
        held.take().unwrap_or(Upstream::Answering)
    })
    .await;
    run.hub.catch_up();
    assert_eq!(next_status(&mut run.tab).await, SyncStatus::Offline);
    run.hub.catch_up();
    bounded(arriving).await.expect("recovery entered");
    run.hub.catch_up();
    sleep(Duration::from_millis(30)).await;
    let refused = js_sys::Date::now();
    release.send(()).expect("release recovery");
    assert_eq!(next_status(&mut run.tab).await, SyncStatus::Connected);
    let dialed = run.dialed.borrow();
    assert_eq!(dialed.len(), 2);
    if attaching {
        assert!(
            dialed[1] - refused >= 200.0,
            "the refusal floor was bypassed"
        );
    }
}

/// A healthy link answers a wake without going offline or redialing.
#[wasm_bindgen_test]
async fn a_wake_leaves_an_answering_link_up() {
    let mut run = configured(Upstream::Answering, false, LONG_BACKOFF, |_| {
        Upstream::Answering
    })
    .await;
    run.hub.catch_up();
    tokio::select! {
        status = next_status(&mut run.tab) => panic!("unexpected status {status:?}"),
        () = sleep(ANSWER_WITHIN * 3) => {}
    }
    assert_eq!(run.pings.get(), 1);
    assert!(run.dialed.borrow().is_empty());
}

/// A failed probe send tells the tab it is offline and allows a redial.
#[wasm_bindgen_test]
async fn an_unsendable_probe_recovers() {
    let mut run = configured(Upstream::Answering, true, Duration::from_millis(20), |_| {
        Upstream::Answering
    })
    .await;
    run.hub.catch_up();
    assert_eq!(next_status(&mut run.tab).await, SyncStatus::Offline);
    assert_eq!(next_status(&mut run.tab).await, SyncStatus::Connected);
    assert_eq!(run.pings.get(), 0);
    assert_eq!(run.dialed.borrow().len(), 1);
}

/// A terminal refusal closes the hub and subsequent wakes dial nothing.
#[wasm_bindgen_test]
async fn a_wake_cannot_reopen_a_terminally_refused_hub() {
    let mut run = running(|_| {
        Upstream::Refusing(FatalErrorReason::MajorMismatch {
            server: support::major(),
            client: None,
        })
    })
    .await;
    run.hub.catch_up();
    assert_eq!(next_status(&mut run.tab).await, SyncStatus::Offline);
    run.hub.catch_up();
    bounded(async {
        loop {
            if let Some(IncomingFrame::Control(ControlMessage::FatalError(_))) =
                run.tab.recv().await.expect("tab recv")
            {
                break;
            }
        }
    })
    .await;
    run.hub.catch_up();
    sleep(Duration::from_millis(30)).await;
    assert_eq!(run.dialed.borrow().len(), 1);
}

/// Wakes inside a floor covering the wait do not escape into the next retry.
#[wasm_bindgen_test]
async fn a_floor_covering_the_wait_drops_wakes() {
    let mut run = configured(
        Upstream::Silent,
        false,
        Duration::from_millis(200),
        |dial| {
            if dial == 0 {
                Upstream::Refusing(FatalErrorReason::RateLimited {
                    retry_after_ms: 400,
                })
            } else if dial == 1 {
                Upstream::Refusing(FatalErrorReason::ServerShuttingDown)
            } else {
                Upstream::Answering
            }
        },
    )
    .await;
    run.hub.catch_up();
    assert_eq!(next_status(&mut run.tab).await, SyncStatus::Offline);
    run.hub.catch_up();
    bounded(async {
        while run.dialed.borrow().is_empty() {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    for _ in 0..5 {
        sleep(Duration::from_millis(20)).await;
        run.hub.catch_up();
    }
    assert_eq!(run.dialed.borrow().len(), 1);
    assert_eq!(next_status(&mut run.tab).await, SyncStatus::Connected);
    {
        let dialed = run.dialed.borrow();
        assert_eq!(dialed.len(), 3);
        assert!(dialed[1] - dialed[0] >= 400.0);
        assert!(
            dialed[2] - dialed[1] >= 200.0,
            "a dropped wake escaped its floor"
        );
    }
    tokio::select! {
        status = next_status(&mut run.tab) => panic!("unexpected status {status:?}"),
        () = sleep(ANSWER_WITHIN * 2) => {}
    }
    assert_eq!(run.dialed.borrow().len(), 3);
}
