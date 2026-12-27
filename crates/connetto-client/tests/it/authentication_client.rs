//! Client-side authentication (docs/architecture/11-authentication.md): a
//! rejected credential at the handshake surfaces as [`ClientError::Auth`] so
//! the driver routes to re-login, and identity continuity is enforced by which
//! replica file the client opens, so a re-authentication to a different
//! `user_id` is an account switch onto its own replica rather than a resume
//! onto another identity's data.

use std::collections::VecDeque;
use std::future::{Future, ready};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use connetto_client::{
    AccessTokenSource, ClientBuilder, ClientError, ClientEvent, DataDir, Grant, HeldCredential,
    MemoryRefreshStore, ReconnectPolicy, ReplicaKey,
};
use connetto_core::Cursor;
use connetto_core::auth::CapabilitySubject;
use connetto_core::messages::{BulkMessage, ControlMessage, FatalErrorReason, HandshakeAck};
use connetto_core::test_support::{FakeTransport, FakeTransportError};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_server::{AuthConfig, TokenAuthority};
use diesel::prelude::*;
const SQLITE_DDL: &str = "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)";

diesel::table! {
    /// Test table for items in the replica.
    items (id) {
        /// Item identifier, the primary key.
        id -> Integer,
        /// Item label text.
        label -> Nullable<Text>,
    }
}

#[tokio::test]
async fn handshake_with_refused_grant_still_succeeds() {
    // A refused grant changes nothing on the wire: the run simply continues
    // unidentified and connect returns Ok.
    let transport = FakeTransport::accepting();
    let result = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(transport),
    )
    .signed_in(super::support::held("token"))
    .connect_driven()
    .await;
    assert!(
        result.is_ok(),
        "a refused grant must not close the connection"
    );
}

/// A peer that refuses the handshake says why, whether it is a server on
/// another protocol version or a browser relay hub rejecting a malformed tab,
/// and the caller receives that reason rather than a bare sequencing error.
#[tokio::test]
async fn a_handshake_refusal_surfaces_its_reason() {
    for reason in [
        FatalErrorReason::ProtocolVersionMismatch {
            expected: 9,
            got: 1,
        },
        FatalErrorReason::ProtocolViolation {
            detail: "second handshake".to_owned(),
        },
    ] {
        let result = ClientBuilder::new(
            super::support::bundle(SQLITE_DDL),
            super::support::Once::new(FakeTransport::refusing(reason.clone())),
        )
        .signed_in(super::support::held("token"))
        .connect_driven()
        .await;
        match result {
            Err(ClientError::Refused { reason: got }) => assert_eq!(got, reason),
            Err(other) => panic!("expected the refusal's reason, got {other:?}"),
            Ok(_) => panic!("a refused handshake connected"),
        }
    }
}

/// First-boot onto `cred`'s durable replica, write `label`, and leave the
/// captured mutation queued, since the fake server acknowledges the handshake
/// and nothing else. Returns the pending sequence numbers, captured before the
/// connection drops.
async fn first_boot_with_a_queued_row(
    dir: &Path,
    cred: &HeldCredential,
    key: &ReplicaKey,
    label: &str,
) -> Vec<u64> {
    let mut conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(FakeTransport::accepting()),
    )
    .signed_in(cred.clone())
    .durable(
        DataDir::new(dir.to_path_buf()),
        super::support::key_store_with(cred, key.clone()).await,
        MemoryRefreshStore::default(),
    )
    .connect_driven()
    .await
    .expect("first connect");
    assert!(
        conn.unsynced().is_empty(),
        "no unsynced work on a fresh replica"
    );
    diesel::insert_into(items::table)
        .values((items::id.eq(1), items::label.eq(label)))
        .execute(conn.conn())
        .expect("insert");
    conn.push().await.expect("upload the captured mutation");
    let unsynced = conn.unsynced();
    assert!(
        !unsynced.is_empty(),
        "the unacknowledged mutation stays pending"
    );
    unsynced.into_iter().map(|entry| entry.seq).collect()
}

/// Phase E4 acceptance, the native half of the account switch.
///
/// Each identity owns a replica named from its own id, encrypted under its own
/// key. A switch opens a different file, so the arriving identity can read none
/// of the departing one's rows and inherit none of its pending mutations, the
/// departing replica is neither deleted nor readable with the arriving key, and
/// switching back resumes from the file that was left alone.
///
/// The keys here are two fixed values rather than minted ones, because the link
/// from an identity to its own key is what `native_auth.rs` and `teardown.rs`
/// prove. What this test owes is that the two replicas are mutually opaque given
/// distinct keys.
#[tokio::test]
async fn each_identity_opens_its_own_replica() {
    let dir = tempfile::tempdir().expect("tempdir");
    let data_dir = || DataDir::new(dir.path().to_path_buf());

    // The replica an identity owns is named from the id itself, so two
    // identities on one device never name the same file.
    let alice = super::support::held("alice");
    let bob = super::support::held("bob");
    assert_ne!(
        alice.replica_name(),
        bob.replica_name(),
        "distinct identities select distinct replicas"
    );
    assert_eq!(
        alice.replica_name(),
        super::support::held("alice").replica_name(),
        "one identity always returns to the same replica",
    );

    let alice_key = ReplicaKey::from_bytes([0x11; ReplicaKey::LEN]);
    let bob_key = ReplicaKey::from_bytes([0x22; ReplicaKey::LEN]);

    // Alice syncs a row into her replica and leaves a mutation queued, since the
    // fake server acknowledges the handshake and nothing else.
    let alice_unsynced =
        first_boot_with_a_queued_row(dir.path(), &alice, &alice_key, "alice-row").await;

    // Bob authenticates on the same device. His boot derives a different file,
    // so he starts on an empty replica and can neither read Alice's rows nor
    // inherit her pending mutations.
    let mut conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(FakeTransport::accepting()),
    )
    .signed_in(bob.clone())
    .durable(
        data_dir(),
        super::support::key_store_with(&bob, bob_key.clone()).await,
        MemoryRefreshStore::default(),
    )
    .connect_driven()
    .await
    .expect("connect bob");
    let seen: Vec<Option<String>> = items::table
        .select(items::label)
        .load(conn.conn())
        .expect("read bob");
    assert!(seen.is_empty(), "bob's replica holds none of alice's rows");
    assert!(
        conn.unsynced().is_empty(),
        "and none of her pending mutations either"
    );
    drop(conn);

    // Neither replica was deleted by the switch: a returning identity resumes
    // rather than re-syncing, which is why a wipe has to be explicit.
    assert!(
        dir.path().join(alice.replica_name()).exists()
            && dir.path().join(bob.replica_name()).exists(),
        "a switch deletes nothing"
    );

    // The files are mutually opaque. Naming the other identity's replica while
    // holding this identity's key does not read it, so a switch cannot degrade
    // into a cross-identity resume even if the file selection were wrong.
    let crossed = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(FakeTransport::accepting()),
    )
    .signed_in(bob.clone())
    .durable(
        data_dir(),
        super::support::key_store_with(&bob, alice_key.clone()).await,
        MemoryRefreshStore::default(),
    )
    .connect_driven()
    .await;
    match crossed {
        Err(ClientError::ReplicaUndecryptable(_)) => {}
        Err(other) => panic!("expected ReplicaUndecryptable, got {other:?}"),
        Ok(_) => panic!("one identity's key must not open another's replica"),
    }

    // Alice's own replica is untouched by the switch and resumes with her data
    // and her queued mutation, which is the fast return the per-replica key
    // exists to make possible.
    let mut conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(FakeTransport::accepting()),
    )
    .signed_in(alice.clone())
    .durable(
        data_dir(),
        super::support::key_store_with(&alice, alice_key.clone()).await,
        MemoryRefreshStore::default(),
    )
    .connect_driven()
    .await
    .expect("reconnect alice");
    let seen: Vec<Option<String>> = items::table
        .select(items::label)
        .load(conn.conn())
        .expect("read alice");
    assert_eq!(seen, vec![Some("alice-row".to_owned())]);
    assert_eq!(
        conn.unsynced()
            .into_iter()
            .map(|entry| entry.seq)
            .collect::<Vec<_>>(),
        alice_unsynced,
        "her unuploaded mutation survived the switch and replays"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_routes_rejected_credential_to_relogin() {
    // The live session drops, and the token source returns an Auth error:
    // the driver must stop retrying and signal re-login.
    let credential =
        super::support::held("token").with_token_source(AccessTokenSource::new(|| async {
            Err(ClientError::Auth("credential no longer valid".to_owned()))
        }));
    let factory = || async { Ok::<FakeTransport, FakeTransportError>(FakeTransport::accepting()) };
    let policy = ReconnectPolicy::new()
        .with_initial_backoff(Duration::from_millis(1))
        .with_max_backoff(Duration::from_millis(5))
        .with_max_attempts(Some(5));
    let (client, pump) = ClientBuilder::new(super::support::bundle(SQLITE_DDL), factory)
        .with_reconnect(policy)
        .with_sleeper(|d| tokio::time::sleep(d))
        .signed_in(credential)
        .connect_with_pump()
        .await
        .expect("initial connect");
    let mut events = client.client().events();
    tokio::spawn(pump);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let event = tokio::time::timeout_at(deadline, events.recv())
            .await
            .expect("re-login signal before timeout")
            .expect("event stream open");
        match event {
            ClientEvent::AuthenticationRequired => break,
            ClientEvent::Closed => panic!("closed instead of routing to re-login"),
            _ => {}
        }
    }
    drop(client);
}

/// A session revoked mid-connection reaches the application as its own event
/// carrying the reason, and the driver then routes to re-login.
///
/// Before this, the client classified any mid-session close as a protocol
/// violation and its pump exited silently, so the app learned nothing and never
/// reconnected. The reason is the whole point: it is what tells a restart apart
/// from a sign-out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mid_session_close_surfaces_its_reason_then_routes_to_relogin() {
    let revoked_once = Arc::new(AtomicBool::new(false));
    let factory = move || {
        let revoked_once = Arc::clone(&revoked_once);
        async move {
            if revoked_once.swap(true, Ordering::Relaxed) {
                Ok::<FakeTransport, FakeTransportError>(FakeTransport::accepting())
            } else {
                Ok(FakeTransport::accepting_then_closing(
                    FatalErrorReason::SessionRevoked,
                ))
            }
        }
    };
    let credential =
        super::support::held("token").with_token_source(AccessTokenSource::new(|| async {
            Err(ClientError::Auth("credential no longer valid".to_owned()))
        }));
    // A revoked session causes the token source to fail on the next reconnect,
    // routing to re-login rather than an endless retry.
    let policy = ReconnectPolicy::new()
        .with_initial_backoff(Duration::from_millis(1))
        .with_max_backoff(Duration::from_millis(5))
        .with_max_attempts(Some(5));
    let (client, pump) = ClientBuilder::new(super::support::bundle(SQLITE_DDL), factory)
        .with_reconnect(policy)
        .with_sleeper(|d| tokio::time::sleep(d))
        .signed_in(credential)
        .connect_with_pump()
        .await
        .expect("initial connect");
    let mut events = client.client().events();
    tokio::spawn(pump);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut closed_because = None;
    loop {
        let event = tokio::time::timeout_at(deadline, events.recv())
            .await
            .expect("the close and the re-login signal before timeout")
            .expect("event stream open");
        match event {
            ClientEvent::ServerClosed { reason } => closed_because = Some(reason),
            ClientEvent::AuthenticationRequired => break,
            ClientEvent::Closed => panic!("the pump gave up instead of routing to re-login"),
            _ => {}
        }
    }
    assert_eq!(
        closed_because,
        Some(FatalErrorReason::SessionRevoked),
        "the app is told why the server closed, not merely that it did"
    );
    drop(client);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconnect_retries_a_transient_refresh_fault() {
    // The live session drops and every reconnect refreshes the access token
    // through a token source that fails transiently, as a network blip or a 5xx
    // from /auth/refresh would. The driver must keep retrying and eventually
    // exhaust its attempts, never routing a transient fault to interactive
    // re-login.
    let credential =
        super::support::held("token").with_token_source(AccessTokenSource::new(|| async {
            Err(ClientError::Transport(
                "refresh endpoint returned 503".to_owned(),
            ))
        }));
    let factory = || async { Ok::<FakeTransport, FakeTransportError>(FakeTransport::accepting()) };
    let policy = ReconnectPolicy::new()
        .with_initial_backoff(Duration::from_millis(1))
        .with_max_backoff(Duration::from_millis(5))
        .with_max_attempts(Some(3));
    let (client, pump) = ClientBuilder::new(super::support::bundle(SQLITE_DDL), factory)
        .with_reconnect(policy)
        .with_sleeper(|d| tokio::time::sleep(d))
        .signed_in(credential)
        .connect_with_pump()
        .await
        .expect("initial connect");
    let mut events = client.client().events();
    tokio::spawn(pump);

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut saw_reconnecting = false;
    loop {
        let event = tokio::time::timeout_at(deadline, events.recv())
            .await
            .expect("an event before timeout")
            .expect("event stream open");
        match event {
            ClientEvent::Reconnecting { .. } => saw_reconnecting = true,
            ClientEvent::AuthenticationRequired => {
                panic!("a transient refresh fault must not force re-login")
            }
            // Exhausting the retry budget ends in a plain close, not re-login.
            ClientEvent::Closed => break,
            _ => {}
        }
    }
    assert!(saw_reconnecting, "the driver retried before giving up");
    drop(client);
}

/// A transport that accepts the handshake and keeps the grants it carried.
#[derive(Clone, Default)]
struct GrantRecorder {
    grants: Arc<Mutex<Vec<String>>>,
    inbox: Arc<Mutex<VecDeque<IncomingFrame>>>,
}

impl Transport for GrantRecorder {
    type Error = FakeTransportError;

    fn send_control(
        &mut self,
        message: ControlMessage,
    ) -> impl Future<Output = Result<(), FakeTransportError>> {
        if let ControlMessage::Handshake(handshake) = message {
            self.grants.lock().expect("grants lock").extend(
                handshake
                    .grants
                    .iter()
                    .map(|grant| grant.as_str().to_owned()),
            );
            self.inbox
                .lock()
                .expect("inbox lock")
                .push_back(IncomingFrame::Control(ControlMessage::HandshakeAck(
                    HandshakeAck {
                        connection_id: "recorder".to_owned(),
                        session_token: "recorder".to_owned(),
                        resume_token: "recorder".to_owned(),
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
                    },
                )));
        }
        ready(Ok(()))
    }

    fn send_bulk(
        &mut self,
        _message: BulkMessage,
    ) -> impl Future<Output = Result<(), FakeTransportError>> {
        ready(Ok(()))
    }

    fn recv(&mut self) -> impl Future<Output = Result<Option<IncomingFrame>, FakeTransportError>> {
        ready(Ok(self.inbox.lock().expect("inbox lock").pop_front()))
    }

    fn close(&mut self) -> impl Future<Output = Result<(), FakeTransportError>> {
        ready(Ok(()))
    }
}

/// R45 step 3: a share key whose expiry has passed is not presented again.
///
/// A grant is a signed, unencrypted JWT, so the client reads `exp` out of one
/// it already holds with no key and no round trip. Both keys are really minted
/// and really signed, differing only in when they were issued, so the check is
/// exercised against the claim shape connetto actually produces.
///
/// The live key travelling is half the assertion: withholding everything would
/// silence the refusals just as well and break every share in the process.
#[tokio::test]
async fn an_expired_share_key_is_not_presented_and_a_live_one_is() {
    let authority = TokenAuthority::generate(&AuthConfig::default()).expect("keypair");
    let hour = Duration::from_secs(3600);
    let dead = authority
        .mint_capability(
            connetto_core::test_support::share_link("share:expired"),
            SystemTime::now() - 2 * hour,
            hour,
        )
        .expect("mint the expired key");
    let alive = authority
        .mint_capability(
            connetto_core::test_support::share_link("share:live"),
            SystemTime::now(),
            hour,
        )
        .expect("mint the live key");

    let transport = GrantRecorder::default();
    let keys = vec![
        (
            Grant::new(dead),
            CapabilitySubject::new(connetto_core::test_support::share_link("share:expired")),
        ),
        (
            Grant::new(alive.clone()),
            CapabilitySubject::new(connetto_core::test_support::share_link("share:live")),
        ),
    ];
    let _conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(transport.clone()),
    )
    .with_share_keys(keys)
    .signed_in(super::support::held("token"))
    .connect_driven()
    .await
    .expect("connect");

    assert_eq!(
        *transport.grants.lock().expect("grants lock"),
        vec![
            "user:938198f9-8fc3-50d8-9bc2-35a4df153963".to_owned(),
            alive
        ],
        "the dead share key stayed home and the live one travelled"
    );
}
