//! Page push bindings and visibility reach the hub's upstream.
#![cfg(all(target_family = "wasm", target_os = "unknown"))]

use connetto_client::ClientBuilder;
use connetto_core::messages::push::Token;
use connetto_core::messages::{
    ControlMessage, HandshakeAck, Pong, Presence, PushBinding, WriterGrant,
};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Cursor, loopback};
use connetto_web::visibility::{VISIBILITY_CHANNEL, track_visibility};
use connetto_web::{RelayHub, workers::sleep};
use core::time::Duration;
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::spawn_local;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::BroadcastChannel;

#[path = "hub_mismatch/support.rs"]
mod support;
wasm_bindgen_test_configure!(run_in_dedicated_worker);

async fn bounded<Output>(future: impl Future<Output = Output>) -> Output {
    tokio::select! {
        output = future => output,
        () = sleep(Duration::from_secs(5)) => panic!("push fixture deadline"),
    }
}

#[wasm_bindgen_test]
async fn page_binding_and_visibility_reach_upstream() {
    let (client, mut server) = loopback();
    let (reports, mut receiver) = tokio::sync::mpsc::unbounded_channel();
    spawn_local(async move {
        bounded(async move {
            assert!(matches!(
                server.recv().await,
                Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_))))
            ));
            server
                .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                    connection_id: "push".into(),
                    session_token: "push".into(),
                    resume_token: "push".into(),
                    current_cursor: Cursor::new(Vec::new()),
                    schema_version: None,
                    sunset_at_secs: None,
                    courier: false,
                    push: true,
                    durable: false,
                    initial_credits: 64,
                    writer: Some(WriterGrant {
                        number: 1,
                        frontier: 0,
                    }),
                }))
                .await
                .expect("ack");
            while let Ok(Some(frame)) = server.recv().await {
                match frame {
                    IncomingFrame::Control(
                        message @ (ControlMessage::BindPush(_) | ControlMessage::Presence(_)),
                    ) => {
                        let _ = reports.send(message);
                    }
                    IncomingFrame::Control(ControlMessage::Ping(ping)) => {
                        server
                            .send_control(ControlMessage::Pong(Pong { nonce: ping.nonce }))
                            .await
                            .expect("pong");
                    }
                    _ => {}
                }
            }
        })
        .await;
    });
    let worker =
        bounded(ClientBuilder::new(support::schema(), support::once(client)).connect_driven())
            .await
            .expect("worker");
    assert_eq!(
        bounded(receiver.recv()).await,
        Some(ControlMessage::Presence(Presence { foreground: true }))
    );
    let (hub, pump, _notices) = RelayHub::new(worker, ":memory:").expect("hub");
    spawn_local(async move {
        let _ = pump.await;
    });
    track_visibility(hub);
    assert_eq!(
        bounded(receiver.recv()).await,
        Some(ControlMessage::Presence(Presence { foreground: false }))
    );
    let binding = PushBinding {
        token: Token::Fcm {
            token: "page-token".into(),
            keys: None,
        },
        alerts: true,
    };
    connetto_web::push::report_binding(&binding).expect("binding report");
    assert_eq!(
        bounded(receiver.recv()).await,
        Some(ControlMessage::BindPush(binding))
    );
    let channel = BroadcastChannel::new(VISIBILITY_CHANNEL).expect("visibility channel");
    channel
        .post_message(&JsValue::from_str("vis:push-tab:v"))
        .expect("visible");
    assert_eq!(
        bounded(receiver.recv()).await,
        Some(ControlMessage::Presence(Presence { foreground: true }))
    );
    channel
        .post_message(&JsValue::from_str("vis:push-tab:h"))
        .expect("hidden");
    assert_eq!(
        bounded(receiver.recv()).await,
        Some(ControlMessage::Presence(Presence { foreground: false }))
    );
    channel
        .post_message(&JsValue::from_str("vis:push-tab:v"))
        .expect("visible");
    assert_eq!(
        bounded(receiver.recv()).await,
        Some(ControlMessage::Presence(Presence { foreground: true }))
    );
}
