//! A push's background run on a durable native build, against a server that
//! acks the handshake. The run closes at its deadline once the link attached,
//! and a launch of the same replica in the same process takes the running
//! client over instead of dialing a second one.

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use connetto_client::Custody;
use connetto_client::{
    AttachContent, BackgroundOutcome, ClientError, ClientEvent, ConnettoClient, ContentPlace,
    Grant, HeldCredential, MemoryKeyStore, MemoryRefreshStore, NativeClientBuilder, SyncSchema,
    SyncStatus, TransportFactory,
};
use connetto_core::messages::{ControlMessage, HandshakeAck, Pong};
use connetto_core::traits::{IncomingFrame, MaybeSend, ReplicaKeyStore, Transport};
use connetto_core::{Cursor, LoopbackTransport, ReplicaKey, loopback};
use tempfile::tempdir;

const DDL: &str = "-- connetto:major 1
CREATE TABLE notes (id INT PRIMARY KEY, label TEXT);";

/// The bound every wait in these tests runs under.
const BOUND: Duration = Duration::from_secs(10);

/// The schema every build in these tests syncs.
fn schema() -> SyncSchema {
    SyncSchema::new(
        connetto_translate::translate::<String>(connetto_translate::Documents::new(
            DDL,
            "",
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ))
        .expect("translate the sources"),
    )
}

/// A server end that acks the handshake and answers probes until the client
/// closes.
fn acking_transport() -> LoopbackTransport {
    counting_transport(Arc::new(AtomicUsize::new(0)))
}

/// Like [`acking_transport`], counting every probe in `pings`.
fn counting_transport(pings: Arc<AtomicUsize>) -> LoopbackTransport {
    let (mut server, client_end) = loopback();
    tokio::spawn(async move {
        let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_)))) = server.recv().await
        else {
            return;
        };
        server
            .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                connection_id: "background".to_owned(),
                session_token: "background".to_owned(),
                resume_token: "background".to_owned(),
                current_cursor: Cursor::from(Vec::new()),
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
            }))
            .await
            .expect("ack the handshake");
        loop {
            match server.recv().await {
                Ok(Some(IncomingFrame::Control(ControlMessage::Ping(ping)))) => {
                    pings.fetch_add(1, Ordering::Relaxed);
                    let _ = server
                        .send_control(ControlMessage::Pong(Pong { nonce: ping.nonce }))
                        .await;
                }
                Ok(Some(_)) => {}
                _ => return,
            }
        }
    });
    client_end
}

/// No server answers this dialer.
#[derive(Debug, thiserror::Error)]
#[error("no server")]
struct NoServer;

/// Hands out one transport, counting every dial.
struct Counted {
    transport: Option<LoopbackTransport>,
    dials: Arc<AtomicUsize>,
}

impl TransportFactory for Counted {
    type Transport = LoopbackTransport;
    type Error = NoServer;

    fn connect(&mut self) -> impl Future<Output = Result<LoopbackTransport, NoServer>> + MaybeSend {
        self.dials.fetch_add(1, Ordering::Relaxed);
        std::future::ready(self.transport.take().ok_or(NoServer))
    }
}

/// A key store the background run and the launch share, as the platform's
/// store is shared between them.
#[derive(Clone)]
struct SharedKeyStore(Arc<MemoryKeyStore>);

impl ReplicaKeyStore for SharedKeyStore {
    type Error = ClientError;

    fn load(
        &self,
        name: &str,
    ) -> impl Future<Output = Result<Option<ReplicaKey>, Self::Error>> + MaybeSend {
        self.0.load(name)
    }

    fn store(
        &self,
        name: &str,
        key: &ReplicaKey,
    ) -> impl Future<Output = Result<(), Self::Error>> + MaybeSend {
        self.0.store(name, key)
    }

    fn clear(&self, name: &str) -> impl Future<Output = Result<(), Self::Error>> + MaybeSend {
        self.0.clear(name)
    }

    fn protection(&self) -> Custody {
        self.0.protection()
    }
}

/// The held credential every build in these tests signs in with.
fn credential() -> HeldCredential {
    HeldCredential::new(
        Grant::new("user:515e93c6-3782-59db-96be-ad5b8cf872a5"),
        &connetto_test_harness::ids::user("bob"),
    )
    .expect("the credential holds")
}

// The clock is paused so the deadline only passes once the run has nothing left to do, however slow the host.
#[tokio::test(start_paused = true)]
async fn a_background_run_that_attached_answers_caught_up_at_its_deadline() {
    let dir = tempdir().expect("a temp dir");
    let dials = Arc::new(AtomicUsize::new(0));
    let outcome = Box::pin(
        NativeClientBuilder::new("ws://127.0.0.1:1", schema())
            .with_dialer(Counted {
                transport: Some(acking_transport()),
                dials: Arc::clone(&dials),
            })
            .signed_in(credential())
            .durable(
                dir.path(),
                MemoryKeyStore::default(),
                MemoryRefreshStore::default(),
            )
            .catch_up_in_background(tokio::time::Instant::now() + Duration::from_millis(300)),
    );
    let outcome = tokio::time::timeout(BOUND, outcome)
        .await
        .expect("the run ends within its bound")
        .expect("the run answers");
    assert_eq!(outcome, BackgroundOutcome::CaughtUp);
    assert_eq!(dials.load(Ordering::Relaxed), 1);
}

#[tokio::test(start_paused = true)]
async fn a_background_run_that_never_reached_a_server_answers_unreached() {
    let dir = tempdir().expect("a temp dir");
    let outcome = Box::pin(
        NativeClientBuilder::new("ws://127.0.0.1:1", schema())
            .with_dialer(Counted {
                transport: None,
                dials: Arc::new(AtomicUsize::new(0)),
            })
            .signed_in(credential())
            .durable(
                dir.path(),
                MemoryKeyStore::default(),
                MemoryRefreshStore::default(),
            )
            .catch_up_in_background(tokio::time::Instant::now() + Duration::from_millis(300)),
    );
    let outcome = tokio::time::timeout(BOUND, outcome)
        .await
        .expect("the run ends within its bound")
        .expect("the run answers");
    assert_eq!(outcome, BackgroundOutcome::Unreached);
}

#[tokio::test]
async fn a_launch_of_the_same_replica_takes_the_running_client_over() {
    let dir = tempdir().expect("a temp dir");
    let keys = SharedKeyStore(Arc::new(MemoryKeyStore::default()));
    // Both are spawned, since an application drives each from a multi-threaded runtime's task.
    let run = tokio::spawn(
        NativeClientBuilder::new("ws://127.0.0.1:1", schema())
            .with_dialer(Counted {
                transport: Some(acking_transport()),
                dials: Arc::new(AtomicUsize::new(0)),
            })
            .signed_in(credential())
            .durable(dir.path(), keys.clone(), MemoryRefreshStore::default())
            .catch_up_in_background(tokio::time::Instant::now() + Duration::from_secs(3600)),
    );
    let launch_dials = Arc::new(AtomicUsize::new(0));
    let launch_builder = NativeClientBuilder::new("ws://127.0.0.1:1", schema())
        .with_dialer(Counted {
            transport: None,
            dials: Arc::clone(&launch_dials),
        })
        .signed_in(credential())
        .durable(dir.path(), keys.clone(), MemoryRefreshStore::default());
    let launch = tokio::spawn(async move {
        // The run registers on its first poll, before the launch claims.
        tokio::task::yield_now().await;
        Box::pin(launch_builder.connect()).await
    });
    let (outcome, client) = tokio::time::timeout(BOUND, async { tokio::join!(run, launch) })
        .await
        .expect("the launch and the run end within their bound");
    let outcome = outcome.expect("the run's task completes");
    let client = client.expect("the launch's task completes");
    assert_eq!(
        outcome.expect("the run answers"),
        BackgroundOutcome::Adopted
    );
    let client = client.expect("the launch adopts the running client");
    assert_eq!(
        launch_dials.load(Ordering::Relaxed),
        0,
        "the launch dialed nothing"
    );
    client.client().catch_up().await;
    client.close().await;
}

/// A key store whose every read the user dismissed.
struct DismissedKeys;

impl ReplicaKeyStore for DismissedKeys {
    type Error = ClientError;

    fn load(
        &self,
        _name: &str,
    ) -> impl Future<Output = Result<Option<ReplicaKey>, Self::Error>> + MaybeSend {
        std::future::ready(Err(ClientError::Locked))
    }

    fn store(
        &self,
        _name: &str,
        _key: &ReplicaKey,
    ) -> impl Future<Output = Result<(), Self::Error>> + MaybeSend {
        std::future::ready(Err(ClientError::Locked))
    }

    fn clear(&self, _name: &str) -> impl Future<Output = Result<(), Self::Error>> + MaybeSend {
        std::future::ready(Ok(()))
    }

    fn protection(&self) -> Custody {
        Custody::Verified
    }
}

#[tokio::test]
async fn a_launch_whose_key_read_is_dismissed_fails_and_the_run_answers_gated() {
    let dir = tempdir().expect("a temp dir");
    let keys = SharedKeyStore(Arc::new(MemoryKeyStore::default()));
    let run = tokio::spawn(
        NativeClientBuilder::new("ws://127.0.0.1:1", schema())
            .with_dialer(Counted {
                transport: Some(acking_transport()),
                dials: Arc::new(AtomicUsize::new(0)),
            })
            .signed_in(credential())
            .durable(dir.path(), keys, MemoryRefreshStore::default())
            .catch_up_in_background(tokio::time::Instant::now() + Duration::from_secs(3600)),
    );
    let launch_builder = NativeClientBuilder::new("ws://127.0.0.1:1", schema())
        .with_dialer(Counted {
            transport: None,
            dials: Arc::new(AtomicUsize::new(0)),
        })
        .signed_in(credential())
        .durable(dir.path(), DismissedKeys, MemoryRefreshStore::default());
    let launch = tokio::spawn(async move {
        tokio::task::yield_now().await;
        Box::pin(launch_builder.connect()).await
    });
    let (outcome, client) = tokio::time::timeout(BOUND, async { tokio::join!(run, launch) })
        .await
        .expect("the launch and the run end within their bound");
    assert!(
        matches!(
            client.expect("the launch's task completes"),
            Err(ClientError::Locked)
        ),
        "the launch fails as a fresh launch whose key read was dismissed"
    );
    assert_eq!(
        outcome
            .expect("the run's task completes")
            .expect("the run answers"),
        BackgroundOutcome::Gated
    );
}

#[tokio::test]
async fn a_push_beside_an_open_client_wakes_it_and_answers_foreground() {
    let dir = tempdir().expect("a temp dir");
    let keys = SharedKeyStore(Arc::new(MemoryKeyStore::default()));
    let pings = Arc::new(AtomicUsize::new(0));
    let (client, pump) = Box::pin(
        NativeClientBuilder::new("ws://127.0.0.1:1", schema())
            .with_dialer(Counted {
                transport: Some(counting_transport(Arc::clone(&pings))),
                dials: Arc::new(AtomicUsize::new(0)),
            })
            .signed_in(credential())
            .durable(dir.path(), keys.clone(), MemoryRefreshStore::default())
            .connect_with_pump(),
    )
    .await
    .expect("the launch opens");
    let mut events = client.client().events();
    let pump = tokio::spawn(pump);
    tokio::time::timeout(BOUND, async {
        while !matches!(
            events.recv().await,
            Ok(ClientEvent::SyncStatus(SyncStatus::Connected))
        ) {}
    })
    .await
    .expect("the launch attaches");
    let before = pings.load(Ordering::Relaxed);

    let outcome = tokio::time::timeout(
        BOUND,
        Box::pin(
            NativeClientBuilder::new("ws://127.0.0.1:1", schema())
                .with_dialer(Counted {
                    transport: None,
                    dials: Arc::new(AtomicUsize::new(0)),
                })
                .signed_in(credential())
                .durable(dir.path(), keys, MemoryRefreshStore::default())
                .catch_up_in_background(tokio::time::Instant::now() + BOUND),
        ),
    )
    .await
    .expect("the entry answers at once")
    .expect("the entry answers");
    assert_eq!(outcome, BackgroundOutcome::Foreground);
    tokio::time::timeout(BOUND, async {
        while pings.load(Ordering::Relaxed) <= before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the wake probed the open client's link");
    client.close().await;
    tokio::time::timeout(BOUND, pump)
        .await
        .expect("the pump ends after the close")
        .expect("the pump task");
}

/// A content layer that builds nothing, so a build with it has another client type.
struct NoContent;

impl AttachContent<LoopbackTransport> for NoContent {
    type Handle = NoContent;

    fn attach(
        self,
        _client: ConnettoClient<LoopbackTransport>,
        _root_key: [u8; 32],
        _place: ContentPlace,
    ) -> impl Future<Output = Result<NoContent, ClientError>> + MaybeSend {
        std::future::ready(Ok(NoContent))
    }
}

#[tokio::test]
async fn a_launch_with_another_client_type_closes_the_run_and_opens_its_own() {
    let dir = tempdir().expect("a temp dir");
    let keys = SharedKeyStore(Arc::new(MemoryKeyStore::default()));
    let run = tokio::spawn(
        NativeClientBuilder::new("ws://127.0.0.1:1", schema())
            .with_dialer(Counted {
                transport: Some(acking_transport()),
                dials: Arc::new(AtomicUsize::new(0)),
            })
            .signed_in(credential())
            .durable(dir.path(), keys.clone(), MemoryRefreshStore::default())
            .catch_up_in_background(tokio::time::Instant::now() + Duration::from_secs(3600)),
    );
    let launch_dials = Arc::new(AtomicUsize::new(0));
    let launch_builder = NativeClientBuilder::new("ws://127.0.0.1:1", schema())
        .with_dialer(Counted {
            transport: Some(acking_transport()),
            dials: Arc::clone(&launch_dials),
        })
        .with_content(NoContent)
        .signed_in(credential())
        .durable(dir.path(), keys, MemoryRefreshStore::default());
    let launch = tokio::spawn(async move {
        tokio::task::yield_now().await;
        Box::pin(launch_builder.connect()).await
    });
    let (outcome, client) = tokio::time::timeout(BOUND, async { tokio::join!(run, launch) })
        .await
        .expect("the launch and the run end within their bound");
    let client = client
        .expect("the launch's task completes")
        .expect("the launch opens its own client");
    assert!(
        matches!(
            outcome
                .expect("the run's task completes")
                .expect("the run answers"),
            BackgroundOutcome::CaughtUp | BackgroundOutcome::Unreached
        ),
        "the launch closed the run instead of adopting it"
    );
    assert!(
        launch_dials.load(Ordering::Relaxed) >= 1,
        "the launch dialed its own link"
    );
    client.close().await;
}
