//! Push binding and presence over a loopback connection.

use connetto_client::{ClientBuilder, ConnettoClient, Moment, SystemClock, TransportFactory};
use connetto_core::messages::push::Token;
use connetto_core::messages::{ControlMessage, HandshakeAck, Pong, Presence, PushBinding};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Cursor, LoopbackTransport, loopback};
use core::time::Duration;
use std::sync::Arc;
use tokio::sync::{Notify, mpsc};

const BOUND: Duration = Duration::from_secs(5);
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Scripted {
    push: bool,
    reports: mpsc::UnboundedSender<ControlMessage>,
    cut: Arc<Notify>,
}

impl TransportFactory for Scripted {
    type Transport = LoopbackTransport;
    type Error = std::convert::Infallible;

    fn connect(&mut self) -> impl Future<Output = Result<LoopbackTransport, Self::Error>> + Send {
        let (mut server, client) = loopback();
        let reports = self.reports.clone();
        let cut = Arc::clone(&self.cut);
        let push = self.push;
        tokio::spawn(async move {
            tokio::time::timeout(BOUND, async move {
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
                        push,
                        durable: false,
                        initial_credits: 64,
                        writer: Some(connetto_core::messages::WriterGrant {
                            number: 1,
                            frontier: 0,
                        }),
                    }))
                    .await
                    .expect("handshake ack");
                loop {
                    let frame = tokio::select! {
                        () = cut.notified() => break,
                        frame = server.recv() => frame,
                    };
                    match frame {
                        Ok(Some(IncomingFrame::Control(
                            message @ (ControlMessage::BindPush(_) | ControlMessage::Presence(_)),
                        ))) => {
                            let _ = reports.send(message);
                        }
                        Ok(Some(IncomingFrame::Control(ControlMessage::Ping(ping)))) => {
                            server
                                .send_control(ControlMessage::Pong(Pong { nonce: ping.nonce }))
                                .await
                                .expect("pong");
                        }
                        Ok(Some(_)) => {}
                        _ => break,
                    }
                }
            })
            .await
            .ok();
        });
        core::future::ready(Ok(client))
    }
}

fn token(value: &str) -> Token {
    Token::Fcm {
        token: value.into(),
        keys: None,
    }
}

async fn running(
    push: bool,
) -> (
    ConnettoClient<LoopbackTransport>,
    mpsc::UnboundedReceiver<ControlMessage>,
    Arc<Notify>,
    tokio::task::JoinHandle<()>,
) {
    let (reports, receiver) = mpsc::unbounded_channel();
    let cut = Arc::new(Notify::new());
    let (running, pump) = ClientBuilder::new(
        super::support::bundle("CREATE TABLE orders (id INTEGER PRIMARY KEY, label TEXT);"),
        Scripted {
            push,
            reports,
            cut: Arc::clone(&cut),
        },
    )
    .with_sleeper(tokio::time::sleep)
    .connect_with_pump()
    .await
    .expect("client");
    let client = running.client().clone();
    let mut events = client.events();
    let pump = tokio::spawn(pump);
    tokio::time::timeout(BOUND, async {
        loop {
            if matches!(
                events.recv().await.expect("client event"),
                connetto_client::ClientEvent::SyncStatus(connetto_client::SyncStatus::Connected)
            ) {
                break;
            }
        }
    })
    .await
    .expect("attach deadline");
    (client, receiver, cut, pump)
}

async fn next(receiver: &mut mpsc::UnboundedReceiver<ControlMessage>) -> ControlMessage {
    tokio::time::timeout(BOUND, receiver.recv())
        .await
        .expect("frame deadline")
        .expect("frame")
}

#[tokio::test]
async fn push_binding_attach_changes_presence_and_reattach() {
    let _serial = SERIAL.lock().await;
    connetto_client::push::set_alerts(true);
    connetto_client::push::set_token(token("first"));
    let (client, mut receiver, cut, pump) = running(true).await;
    assert_eq!(
        next(&mut receiver).await,
        ControlMessage::BindPush(PushBinding {
            token: token("first"),
            alerts: true
        })
    );
    assert_eq!(
        next(&mut receiver).await,
        ControlMessage::Presence(Presence { foreground: true })
    );
    connetto_client::push::set_token(token("second"));
    assert_eq!(
        next(&mut receiver).await,
        ControlMessage::BindPush(PushBinding {
            token: token("second"),
            alerts: true
        })
    );
    // Repeating the stored values is no change, so the next frame carries the alerts change.
    connetto_client::push::set_token(token("second"));
    connetto_client::push::set_alerts(true);
    connetto_client::push::set_alerts(false);
    assert_eq!(
        next(&mut receiver).await,
        ControlMessage::BindPush(PushBinding {
            token: token("second"),
            alerts: false
        })
    );
    client.away(Moment::now(&SystemClock)).await;
    assert_eq!(
        next(&mut receiver).await,
        ControlMessage::Presence(Presence { foreground: false })
    );
    client.back(Moment::now(&SystemClock)).await;
    assert_eq!(
        next(&mut receiver).await,
        ControlMessage::Presence(Presence { foreground: true })
    );
    cut.notify_one();
    assert_eq!(
        next(&mut receiver).await,
        ControlMessage::BindPush(PushBinding {
            token: token("second"),
            alerts: false
        })
    );
    assert_eq!(
        next(&mut receiver).await,
        ControlMessage::Presence(Presence { foreground: true })
    );
    client.close().await;
    tokio::time::timeout(BOUND, pump)
        .await
        .expect("pump deadline")
        .expect("pump");
}

#[tokio::test]
async fn push_binding_disabled_server_receives_neither_frame() {
    let _serial = SERIAL.lock().await;
    connetto_client::push::set_token(token("disabled"));
    let (client, mut receiver, _cut, pump) = running(false).await;
    connetto_client::push::set_token(token("changed"));
    client.away(Moment::now(&SystemClock)).await;
    client.back(Moment::now(&SystemClock)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), receiver.recv())
            .await
            .is_err()
    );
    client.close().await;
    tokio::time::timeout(BOUND, pump)
        .await
        .expect("pump deadline")
        .expect("pump");
}

#[cfg(feature = "native-transport")]
#[tokio::test(start_paused = true)]
async fn push_binding_background_run_attaches_background() {
    let _serial = SERIAL.lock().await;
    let directory = tempfile::tempdir().expect("replica directory");
    let (reports, mut receiver) = mpsc::unbounded_channel();
    let dialer = Scripted {
        push: true,
        reports,
        cut: Arc::new(Notify::new()),
    };
    let outcome = connetto_client::NativeClientBuilder::new(
        "ws://127.0.0.1:1",
        super::support::bundle("CREATE TABLE orders (id INTEGER PRIMARY KEY, label TEXT);"),
    )
    .with_dialer(dialer)
    .signed_in(
        connetto_client::HeldCredential::new(
            connetto_client::Grant::new("user:ec6be4dd-d3b1-59e8-ac39-d20d5d456e24"),
            &connetto_test_harness::ids::user("push"),
        )
        .expect("credential"),
    )
    .durable(
        directory.path(),
        connetto_client::MemoryKeyStore::default(),
        connetto_client::MemoryRefreshStore::default(),
    )
    .catch_up_in_background(tokio::time::Instant::now() + Duration::from_millis(300));
    assert_eq!(
        tokio::time::timeout(BOUND, Box::pin(outcome))
            .await
            .expect("run deadline")
            .expect("run"),
        connetto_client::BackgroundOutcome::CaughtUp
    );
    let presence = loop {
        match next(&mut receiver).await {
            ControlMessage::Presence(presence) => break presence,
            ControlMessage::BindPush(_) => {}
            other => panic!("unexpected push report {other:?}"),
        }
    };
    assert!(!presence.foreground);
}
