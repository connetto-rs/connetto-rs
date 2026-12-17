//! The relay hub's pump ends once no handle and no tab can reach it.
//!
//! Runs in a dedicated worker for the wasm SQLite build.

#![cfg(all(target_family = "wasm", target_os = "unknown"))]

use core::time::Duration;

use connetto_client::ClientBuilder;
use connetto_web::{MessageTransport, RelayHub};
use futures_channel::oneshot;
use wasm_bindgen_futures::spawn_local;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::MessagePort;

#[path = "hub_mismatch/support.rs"]
mod support;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// Dropping the last handle leaves the pump serving the attached tab, and the
/// tab going away then ends the pump while the upstream stays open.
#[wasm_bindgen_test]
async fn the_pump_ends_when_the_last_handle_and_tab_are_gone() {
    let (upstream, _close) = support::FakeUpstream::scripted(support::Script::accepting(true));
    let worker = ClientBuilder::new(support::schema(), support::once(upstream))
        .with_client_id("hub-lifetime-worker")
        .connect_driven()
        .await
        .expect("worker connect");
    let (hub, pump, _notices) = RelayHub::new(worker, ":memory:").expect("hub meta");
    let channel = web_sys::MessageChannel::new().expect("message channel");
    hub.attach(MessageTransport::<MessagePort>::new(channel.port1()));
    let (ended_tx, ended) = oneshot::channel();
    spawn_local(async move {
        let _ = ended_tx.send(pump.await.map_err(|error| error.to_string()));
    });
    let mut tab = MessageTransport::<MessagePort>::new(channel.port2());

    drop(hub);
    support::handshake(&mut tab).await;
    drop(tab);

    let outcome = tokio::select! {
        outcome = ended => outcome.expect("the pump reports its end"),
        () = connetto_web::workers::sleep(Duration::from_secs(5)) => {
            panic!("the pump outlived its last handle and tab by five seconds")
        }
    };
    assert_eq!(outcome, Ok(()), "the pump ends cleanly");
}
