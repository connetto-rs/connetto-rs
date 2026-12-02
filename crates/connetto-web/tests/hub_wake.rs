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
    ControlMessage, FatalError, FatalErrorReason, Handshake, HandshakeAck, Pong, SyncStatus,
    WriterGrant,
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
#[derive(Clone)]
enum Upstream {
    /// Acknowledges, then never answers a probe.
    Silent,
    /// Acknowledges and answers every probe.
    Answering,
    /// Refuses the handshake with the reason.
    Refusing(FatalErrorReason),
}

/// Serve one upstream as `behaviour` says, counting the probes it draws.
async fn upstream(mut server: LoopbackTransport, behaviour: Upstream, pings: Rc<Cell<u32>>) {
    let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_)))) = server.recv().await else {
        return;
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

async fn running(redial: fn(usize) -> Upstream) -> Running {
    let pings = Rc::new(Cell::new(0));
    let (worker_up, fake_up) = loopback();
    spawn_local(upstream(fake_up, Upstream::Silent, Rc::clone(&pings)));
    let worker = ClientBuilder::new(support::schema(), support::once(worker_up))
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
                let (server, client) = loopback();
                spawn_local(upstream(server, behaviour, Rc::new(Cell::new(0))));
                async move { Ok::<LoopbackTransport, LoopbackError>(client) }
            }
        },
        sleeper: sleep,
        policy: ReconnectPolicy::default()
            .with_initial_backoff(LONG_BACKOFF)
            .with_max_backoff(LONG_BACKOFF)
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
