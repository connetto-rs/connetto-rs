//! The R76 slice 1 proofs, on loopback, with every certificate minted here.
//!
//! Each proof drives the public surface alone, except the silent-peer case,
//! which also completes a raw TLS peer through the crate's own client config
//! so it can stop reading and sending after the handshake.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;

use crate::frame::{PeerFrame, read_frame, write_frame};
use crate::node::{EXCHANGE_QUEUE, SlotState, client_config_for};
use crate::test_support::{DAY, Deployment, Issuer, Peer, events, node, serve, whole_second};
use crate::{
    CloseReason, LinkError, Liveness, Node, PeerEvent, PeerSendError, Refusal, SocketPrep,
    SystemClock, Trust,
};
use connetto_core::device_cert::{AttestationLevel, DeviceIdentity, Revoked, certificate_key_id};
use connetto_core::exchange::{
    EndOutcome, Frontier, ManifestRow, Offer, Origin, RetractCause, Retraction, SignedOffer,
};
use connetto_core::messages::{MutationRejectReason, WriterRef};
use connetto_core::schema::{Major, SchemaVersion};
use connetto_exchange::{MAX_MANIFEST_ROWS, Message, Transfer};
use socket2::SockRef;
use tokio::sync::mpsc;
use tokio::time;

/// The fixture account named `name`, the same UUID the test harness derives.
pub(crate) fn user(name: &str) -> rosetta_uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes()).into()
}

/// Every attestation level, the deployment default.
fn all_levels() -> Vec<AttestationLevel> {
    AttestationLevel::ALL.into_iter().collect()
}

/// A trust over one deployment root accepting every level.
fn trust_root(root_der: Vec<u8>) -> Trust {
    Trust {
        roots: vec![root_der],
        accepted: all_levels(),
    }
}

/// A wall clock shifted by a fixed offset, for the clock proofs.
#[derive(Debug)]
struct ShiftedClock {
    /// The offset from the real wall clock.
    offset: Duration,
}

impl crate::Clock for ShiftedClock {
    fn now(&self) -> SystemTime {
        SystemTime::now() + self.offset
    }
}

/// A clock fixed at a moment, for the epoch proofs.
#[derive(Debug)]
struct FixedClock(SystemTime);

impl crate::Clock for FixedClock {
    fn now(&self) -> SystemTime {
        self.0
    }
}

/// A trust over `roots` accepting `accepted`, behind `clock`.
fn node_on(
    roots: Vec<Vec<u8>>,
    accepted: Vec<AttestationLevel>,
    clock: Arc<dyn crate::Clock>,
    events: mpsc::UnboundedSender<PeerEvent>,
) -> Node {
    Node::new(Trust { roots, accepted }, clock, events).expect("the roots hold keys")
}

/// A node on one deployment root and the system clock, with its links'
/// liveness bounds set.
fn node_liveness(
    root_der: Vec<u8>,
    events: mpsc::UnboundedSender<PeerEvent>,
    liveness: Liveness,
) -> Node {
    Node::with_liveness(
        Trust {
            roots: vec![root_der],
            accepted: all_levels(),
        },
        Arc::new(SystemClock),
        events,
        liveness,
    )
    .expect("the roots hold keys")
}

/// Collect `count` events, failing if ten seconds run out.
pub(crate) async fn next_events(
    rx: &mut mpsc::UnboundedReceiver<PeerEvent>,
    count: usize,
) -> Vec<PeerEvent> {
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(numberless(
            time::timeout(Duration::from_secs(10), rx.recv())
                .await
                .expect("the event arrives")
                .expect("the channel stays open"),
        ));
    }
    out
}

/// `event` with its link number zeroed, since a test compares what an
/// event names and the node numbers its links itself.
pub(crate) fn numberless(event: PeerEvent) -> PeerEvent {
    match event {
        PeerEvent::Linked {
            peer,
            public_key,
            bot_list,
            expires_at,
            ..
        } => PeerEvent::Linked {
            peer,
            link: 0,
            public_key,
            bot_list,
            expires_at,
        },
        PeerEvent::LinkReplaced {
            peer,
            public_key,
            bot_list,
            expires_at,
            ..
        } => PeerEvent::LinkReplaced {
            peer,
            link: 0,
            public_key,
            bot_list,
            expires_at,
        },
        PeerEvent::Media { peer, message, .. } => PeerEvent::Media {
            peer,
            link: 0,
            message,
        },
        other => other,
    }
}

/// Wait for one event matching `keep`, draining the ones that do not.
pub(crate) async fn await_event(
    rx: &mut mpsc::UnboundedReceiver<PeerEvent>,
    bound: Duration,
    mut keep: impl FnMut(&PeerEvent) -> bool,
) -> PeerEvent {
    let deadline = time::sleep(bound);
    tokio::pin!(deadline);
    loop {
        let event = tokio::select! {
            event = rx.recv() => event.expect("the channel stays open"),
            () = &mut deadline => panic!("the expected event never arrived"),
        };
        if keep(&event) {
            return numberless(event);
        }
    }
}

/// Assert that no event arrives within `bound`.
async fn no_events(rx: &mut mpsc::UnboundedReceiver<PeerEvent>, bound: Duration) {
    assert!(
        time::timeout(bound, rx.recv()).await.is_err(),
        "an event arrived that nothing expected"
    );
}

/// A raw TLS peer over loopback, through the crate's own client config, so
/// the test can stop reading and sending after the handshake.
async fn raw_peer_connect(
    root_der: Vec<u8>,
    peer: &Peer,
    addr: SocketAddr,
) -> tokio_rustls::TlsStream<tokio::net::TcpStream> {
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .expect("the loopback connects");
    let crls = Arc::new(parking_lot::RwLock::new(Arc::from(
        Vec::<crate::verify::Crl>::new().into_boxed_slice(),
    )));
    let config = client_config_for(
        &trust_root(root_der),
        Arc::new(SystemClock),
        Some(peer.key_id()),
        crls,
        &peer.identity(),
    );
    let connector = tokio_rustls::TlsConnector::from(config);
    let domain =
        rustls::pki_types::ServerName::try_from("connetto-peer").expect("a valid dial name");
    connector
        .connect(domain, tcp)
        .await
        .expect("the handshake completes")
        .into()
}

/// Proof 1.
#[tokio::test]
async fn two_nodes_link_and_a_kept_list_reaches_the_other() {
    let now = whole_second();
    let deployment = Deployment::new(1, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alice = deployment.device(
        &issuer,
        crate::tests::user("alice"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let bob = deployment.device(
        &issuer,
        crate::tests::user("bob"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);

    // Bob keeps a list Alice's Hello will lack.
    let (list, signer) = deployment.issuer_list(&issuer, 1, &[], now);
    b.keep_list(list.clone(), signer.clone());

    let addr = serve(&b, &bob);
    let _ = serve(&a, &alice);
    let peer = a.link(addr).await.expect("the link completes");
    assert_eq!(peer, bob.identity);

    assert_eq!(next_events(&mut a_rx, 1).await, vec![linked_event(&bob)]);
    assert_eq!(next_events(&mut b_rx, 1).await, vec![linked_event(&alice)]);

    // Bob's kept list reaches Alice as the raw ListReceived event.
    assert_eq!(
        next_events(&mut a_rx, 1).await,
        vec![PeerEvent::ListReceived { list, signer }]
    );

    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

/// Proof 2.
#[tokio::test]
async fn a_foreign_root_is_refused_both_directions() {
    let now = whole_second();
    let home = Deployment::new(2, now);
    let foreign = Deployment::new(3, now);
    let home_issuer = home.add_issuer(now, [1; 16]);
    let foreign_issuer = foreign.add_issuer(now, [1; 16]);

    let host = home.device(
        &home_issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let stranger = foreign.device(
        &foreign_issuer,
        crate::tests::user("stranger"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );

    let (h_tx, mut h_rx) = events();
    let (f_tx, mut f_rx) = events();
    let home_node = node(home.root_der(), h_tx);
    let foreign_node = node(foreign.root_der(), f_tx);

    let addr = serve(&home_node, &host);
    serve(&foreign_node, &stranger);

    // The foreign device dials home, and its own verifier refuses the home
    // chain, which reaches a root it does not ship.
    let err = foreign_node.link(addr).await.expect_err("refused");
    assert!(
        matches!(err, LinkError::Refused(Refusal::Untrusted)),
        "the dialer answers its own typed refusal, got {err:?}"
    );

    // The refused inbound handshake raises nothing on either side.
    no_events(&mut h_rx, Duration::from_secs(1)).await;
    no_events(&mut f_rx, Duration::from_secs(1)).await;

    // A dialer that trusts home but presents a foreign-rooted certificate
    // meets home's refusal as the peer's alert.
    let (d_tx, mut d_rx) = events();
    let dialer = node(home.root_der(), d_tx);
    serve(&dialer, &stranger);
    let err = dialer.link(addr).await.expect_err("refused");
    assert!(
        matches!(err, LinkError::RefusedByPeer(_)),
        "the peer's alert reaches the dialer, got {err:?}"
    );

    // The refused dial raises nothing on the dialer either.
    no_events(&mut d_rx, Duration::from_secs(1)).await;

    home_node.stop(CloseReason::Closed);
    foreign_node.stop(CloseReason::Closed);
    dialer.stop(CloseReason::Closed);
}

/// Proof 3, R74 proof 4.
#[tokio::test]
async fn a_root_list_revoking_an_issuer_closes_and_refuses() {
    let now = whole_second();
    let deployment = Deployment::new(4, now);
    let issuer_one = deployment.add_issuer(now, [1; 16]);
    let issuer_two = deployment.add_issuer(now, [2; 16]);

    // One device under each issuer.
    let under_one = deployment.device(
        &issuer_one,
        crate::tests::user("under-one"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let under_two = deployment.device(
        &issuer_two,
        crate::tests::user("under-two"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);

    let a_addr = serve(&a, &under_one);
    let b_addr = serve(&b, &under_two);

    // The two link both ways, and the duplicate rule keeps one link each.
    let (a_to_b, b_to_a) = tokio::join!(a.link(b_addr), b.link(a_addr));
    assert_eq!(a_to_b.as_ref().ok(), Some(&under_two.identity));
    assert_eq!(b_to_a.as_ref().ok(), Some(&under_one.identity));
    assert_eq!(
        next_events(&mut a_rx, 1).await,
        vec![linked_event(&under_two)]
    );
    assert_eq!(
        next_events(&mut b_rx, 1).await,
        vec![linked_event(&under_one)]
    );

    // The root signs a list revoking issuer one, and both nodes keep it.
    let (list, signer) = deployment.root_list(
        1,
        &[Revoked {
            serial: issuer_one.serial.to_vec(),
            at: now,
        }],
        now,
    );
    a.keep_list(list.clone(), signer.clone());
    b.keep_list(list, signer);

    // B's peer, under one, is now revoked, so b closes the live link with
    // PeerRevoked, and a sees the close as its peer's.
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(
            event,
            PeerEvent::Unlinked {
                reason: CloseReason::PeerRevoked,
                ..
            }
        )
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: under_one.identity.clone(),
            reason: CloseReason::PeerRevoked
        }
    );
    let event = await_event(&mut a_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: under_two.identity.clone(),
            reason: CloseReason::Closed
        }
    );

    // A new link from b to a is refused by b's verifier, which now reads
    // the revoked issuer out of a's chain.
    let err = b.link(a_addr).await.expect_err("refused");
    assert!(matches!(err, LinkError::Refused(Refusal::Revoked)));

    // A new link from a to b passes a's verifier and meets b's alert.
    let err = a.link(b_addr).await.expect_err("refused");
    assert!(
        matches!(err, LinkError::RefusedByPeer(_)),
        "the peer's alert reaches the dialer, got {err:?}"
    );

    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

/// Proof 4.
#[tokio::test]
async fn a_leaf_list_closes_its_link_and_forwards_to_a_third() {
    let now = whole_second();
    let deployment = Deployment::new(5, now);
    let issuer = deployment.add_issuer(now, [1; 16]);

    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let gamma = deployment.device(
        &issuer,
        crate::tests::user("gamma"),
        now,
        DAY,
        [3; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let (c_tx, mut c_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let c = node(deployment.root_der(), c_tx);

    serve(&a, &alpha);
    let b_addr = serve(&b, &beta);
    let c_addr = serve(&c, &gamma);

    // A full mesh, one link per pair.
    let (a_to_b, a_to_c, b_to_c) = tokio::join!(a.link(b_addr), a.link(c_addr), b.link(c_addr));
    assert_eq!(a_to_b.as_ref().ok(), Some(&beta.identity));
    assert_eq!(a_to_c.as_ref().ok(), Some(&gamma.identity));
    assert_eq!(b_to_c.as_ref().ok(), Some(&gamma.identity));

    // Alpha keeps a list revoking beta's leaf. It does not name gamma.
    let (list, signer) = deployment.issuer_list(
        &issuer,
        1,
        &[Revoked {
            serial: beta.serial.clone(),
            at: now,
        }],
        now,
    );
    a.keep_list(list.clone(), signer.clone());

    // Alpha's link to beta closes with PeerRevoked.
    let event = await_event(&mut a_rx, Duration::from_secs(10), |event| {
        matches!(
            event,
            PeerEvent::Unlinked {
                peer,
                reason: CloseReason::PeerRevoked
            } if *peer == beta.identity
        )
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: beta.identity.clone(),
            reason: CloseReason::PeerRevoked
        }
    );

    // Beta sees the close as its peer's.
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: alpha.identity.clone(),
            reason: CloseReason::Closed
        }
    );

    // Gamma, linked to alpha and lacking the list, receives it raw.
    let event = await_event(&mut c_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::ListReceived { .. })
    })
    .await;
    assert_eq!(event, PeerEvent::ListReceived { list, signer });

    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
    c.stop(CloseReason::Closed);
}

/// Proof 5, R74 proof 6.
#[tokio::test]
async fn a_clock_outside_the_window_refuses_and_a_small_skew_links() {
    let now = whole_second();
    let deployment = Deployment::new(6, now);
    let issuer = deployment.add_issuer(now, [1; 16]);

    let honest = deployment.device(
        &issuer,
        crate::tests::user("honest"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let skewed = deployment.device(
        &issuer,
        crate::tests::user("skewed"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let tolerant = deployment.device(
        &issuer,
        crate::tests::user("tolerant"),
        now,
        DAY,
        [3; 16],
        AttestationLevel::Unproven,
    );

    let (o_tx, mut o_rx) = events();
    let (s_tx, mut s_rx) = events();
    let honest_node = node(deployment.root_der(), o_tx);
    // The skewed node's clock stands two days ahead.
    let skewed_node = node_on(
        vec![deployment.root_der()],
        all_levels(),
        Arc::new(ShiftedClock { offset: 2 * DAY }),
        s_tx,
    );

    let honest_addr = serve(&honest_node, &honest);
    let skewed_addr = serve(&skewed_node, &skewed);

    // The skewed node dials, and its own clock refuses every peer.
    let err = skewed_node
        .link(honest_addr)
        .await
        .expect_err("refused by the skewed clock");
    assert!(
        matches!(err, LinkError::Refused(Refusal::Expired)),
        "got {err:?}"
    );

    // The honest node dials the skewed one and meets the refusal as the
    // peer's alert.
    let err = honest_node
        .link(skewed_addr)
        .await
        .expect_err("refused by the peer");
    assert!(matches!(err, LinkError::RefusedByPeer(_)), "got {err:?}");

    // No events on either side for the refused handshakes.
    no_events(&mut o_rx, Duration::from_secs(1)).await;
    no_events(&mut s_rx, Duration::from_secs(1)).await;

    // A four-minute skew still links, inside the five-minute tolerance.
    let (t_tx, mut t_rx) = events();
    let tolerant_node = node_on(
        vec![deployment.root_der()],
        all_levels(),
        Arc::new(ShiftedClock {
            offset: 4 * 60 * Duration::from_secs(1),
        }),
        t_tx,
    );
    serve(&tolerant_node, &tolerant);
    let peer = tolerant_node
        .link(honest_addr)
        .await
        .expect("the tolerance covers four minutes");
    assert_eq!(peer, honest.identity);
    assert_eq!(next_events(&mut t_rx, 1).await, vec![linked_event(&honest)]);

    honest_node.stop(CloseReason::Closed);
    skewed_node.stop(CloseReason::Closed);
    tolerant_node.stop(CloseReason::Closed);
}

/// A clock standing seconds after the epoch skips the attempt before the
/// epoch and refuses with a typed reason, and a clock standing before the
/// epoch, where no attempt is representable, refuses the chain.
#[tokio::test]
async fn a_clock_at_the_epoch_refuses_without_a_panic() {
    let now = whole_second();
    let deployment = Deployment::new(22, now);
    let issuer = deployment.add_issuer(now, [1; 16]);

    let honest = deployment.device(
        &issuer,
        crate::tests::user("honest"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let early = deployment.device(
        &issuer,
        crate::tests::user("early"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let pre = deployment.device(
        &issuer,
        crate::tests::user("pre"),
        now,
        DAY,
        [3; 16],
        AttestationLevel::Unproven,
    );

    let (o_tx, mut o_rx) = events();
    let honest_node = node(deployment.root_der(), o_tx);
    // The early node's clock stands ten seconds after the epoch, so its
    // minus-tolerance attempt stands before the epoch.
    let (s_tx, mut s_rx) = events();
    let early_node = node_on(
        vec![deployment.root_der()],
        all_levels(),
        Arc::new(FixedClock(SystemTime::UNIX_EPOCH + Duration::from_secs(10))),
        s_tx,
    );
    // The pre node's clock stands ten minutes before the epoch, so no
    // attempt of its verifier is representable.
    let (p_tx, mut p_rx) = events();
    let pre_node = node_on(
        vec![deployment.root_der()],
        all_levels(),
        Arc::new(FixedClock(
            SystemTime::UNIX_EPOCH - Duration::from_secs(600),
        )),
        p_tx,
    );

    let honest_addr = serve(&honest_node, &honest);
    serve(&early_node, &early);
    serve(&pre_node, &pre);

    // The early clock's dial meets the refusal its verifier stands, with the
    // attempt before the epoch skipped.
    let err = early_node
        .link(honest_addr)
        .await
        .expect_err("refused by the early clock");
    assert!(
        matches!(err, LinkError::Refused(Refusal::NotYetValid)),
        "got {err:?}"
    );

    // The pre clock's dial meets the refusal no representable attempt leaves.
    let err = pre_node
        .link(honest_addr)
        .await
        .expect_err("refused by the pre clock");
    assert!(
        matches!(err, LinkError::Refused(Refusal::Profile)),
        "got {err:?}"
    );

    // No events on either side for the refused handshakes.
    no_events(&mut o_rx, Duration::from_secs(1)).await;
    no_events(&mut s_rx, Duration::from_secs(1)).await;
    no_events(&mut p_rx, Duration::from_secs(1)).await;

    honest_node.stop(CloseReason::Closed);
    early_node.stop(CloseReason::Closed);
    pre_node.stop(CloseReason::Closed);
}

/// Proof 6.
#[tokio::test]
async fn an_unaccepted_attestation_level_is_refused() {
    let now = whole_second();
    let deployment = Deployment::new(7, now);
    let issuer = deployment.add_issuer(now, [1; 16]);

    let unproven = deployment.device(
        &issuer,
        crate::tests::user("unproven"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let proven_a = deployment.device(
        &issuer,
        crate::tests::user("proven-a"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::ChipProven,
    );
    let proven_b = deployment.device(
        &issuer,
        crate::tests::user("proven-b"),
        now,
        DAY,
        [3; 16],
        AttestationLevel::ChipProven,
    );

    let (o_tx, mut o_rx) = events();
    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    // The open node accepts every level and presents the unproven device.
    let open = node(deployment.root_der(), o_tx);
    // The strict nodes accept only chip-proven and present chip-proven devices.
    let strict_a = node_on(
        vec![deployment.root_der()],
        vec![AttestationLevel::ChipProven],
        Arc::new(SystemClock),
        a_tx,
    );
    let strict_b = node_on(
        vec![deployment.root_der()],
        vec![AttestationLevel::ChipProven],
        Arc::new(SystemClock),
        b_tx,
    );

    let open_addr = serve(&open, &unproven);
    let _a_addr = serve(&strict_a, &proven_a);
    let b_addr = serve(&strict_b, &proven_b);

    // A node that does not accept the unproven level refuses that dial, and
    // neither side records the link.
    let err = strict_a.link(open_addr).await.expect_err("refused");
    assert!(
        matches!(
            err,
            LinkError::Refused(Refusal::AttestationRefused(AttestationLevel::Unproven))
        ),
        "got {err:?}"
    );
    no_events(&mut o_rx, Duration::from_secs(1)).await;
    no_events(&mut a_rx, Duration::from_secs(1)).await;

    // Two nodes that both accept the chip-proven level link, and each learns
    // of the other.
    let peer = strict_a
        .link(b_addr)
        .await
        .expect("both accept chip-proven");
    assert_eq!(peer, proven_b.identity);
    assert_eq!(
        next_events(&mut a_rx, 1).await,
        vec![linked_event(&proven_b)]
    );
    assert_eq!(
        next_events(&mut b_rx, 1).await,
        vec![linked_event(&proven_a)]
    );

    open.stop(CloseReason::Closed);
    strict_a.stop(CloseReason::Closed);
    strict_b.stop(CloseReason::Closed);
}

/// Proof 7.
#[tokio::test]
async fn a_silent_peer_closes_with_peer_lost_and_pings_keep_a_link() {
    let now = whole_second();
    let deployment = Deployment::new(8, now);
    let issuer = deployment.add_issuer(now, [1; 16]);

    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let silent = deployment.device(
        &issuer,
        crate::tests::user("silent"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let bob = deployment.device(
        &issuer,
        crate::tests::user("bob"),
        now,
        DAY,
        [3; 16],
        AttestationLevel::Unproven,
    );

    let (h_tx, mut h_rx) = events();
    let host_node = node(deployment.root_der(), h_tx);
    let host_addr = serve(&host_node, &host);

    // A peer that completes the handshake and then stops reading and
    // sending, holding the socket open.
    let mut raw = raw_peer_connect(deployment.root_der(), &silent, host_addr).await;
    let hello = PeerFrame::Hello {
        version: crate::frame::PROTOCOL_VERSION,
        dial: 1,
        numbers: Vec::new(),
    };
    write_frame(&mut raw, &hello)
        .await
        .expect("the hello writes");
    let hello = tokio::time::timeout(crate::node::HELLO_TIMEOUT, read_frame(&mut raw))
        .await
        .expect("the host answers within the bound")
        .expect("a frame arrives")
        .expect("the host sends a hello");
    assert!(matches!(
        hello,
        PeerFrame::Hello {
            version: crate::frame::PROTOCOL_VERSION,
            ..
        }
    ));
    time::pause();

    // The link is live on the host side, and then the silence bound closes
    // it with PeerLost while the host's pings go unanswered.
    let event = await_event(&mut h_rx, Duration::from_secs(120), |event| {
        matches!(
            event,
            PeerEvent::Unlinked {
                reason: CloseReason::PeerLost,
                ..
            }
        )
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: silent.identity.clone(),
            reason: CloseReason::PeerLost
        }
    );
    drop(raw);
    time::resume();

    // A healthy peer answers the pings, and the link lives past its silence
    // bound. A short liveness bound keeps the wait real.
    let (b_tx, mut b_rx) = events();
    let bob_node = node_liveness(
        deployment.root_der(),
        b_tx,
        Liveness {
            ping_every: Duration::from_millis(200),
            silence_limit: Duration::from_secs(2),
        },
    );
    let bob_addr = serve(&bob_node, &bob);
    let peer = host_node.link(bob_addr).await.expect("the link completes");
    assert_eq!(peer, bob.identity);
    assert_eq!(next_events(&mut h_rx, 1).await, vec![linked_event(&bob)]);
    assert_eq!(next_events(&mut b_rx, 1).await, vec![linked_event(&host)]);

    // Past the silence bound, a kept list still crosses the link.
    let (list, signer) = deployment.issuer_list(&issuer, 1, &[], now);
    time::sleep(3 * Duration::from_secs(1)).await;
    host_node.keep_list(list.clone(), signer.clone());
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::ListReceived { .. })
    })
    .await;
    assert_eq!(event, PeerEvent::ListReceived { list, signer });

    host_node.stop(CloseReason::Closed);
    bob_node.stop(CloseReason::Closed);
}

/// Proof 8.
#[tokio::test]
async fn two_devices_dialing_each_other_keep_one_link_each() {
    let now = whole_second();
    let deployment = Deployment::new(9, now);
    let issuer = deployment.add_issuer(now, [1; 16]);

    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);

    let a_addr = serve(&a, &alpha);
    let b_addr = serve(&b, &beta);

    // Both dial at once.
    let (a_to_b, b_to_a) = tokio::join!(a.link(b_addr), b.link(a_addr));
    assert_eq!(a_to_b.as_ref().ok(), Some(&beta.identity));
    assert_eq!(b_to_a.as_ref().ok(), Some(&alpha.identity));

    // Each side's first registration is fresh, so each reports `Linked`.
    assert_eq!(next_events(&mut a_rx, 1).await, vec![linked_event(&beta)]);
    assert_eq!(next_events(&mut b_rx, 1).await, vec![linked_event(&alpha)]);

    // The kept link is the same on both ends, so traffic crosses it both
    // ways, while a disagreeing pair would have closed both.
    let (list_a, signer_a) = deployment.issuer_list(&issuer, 1, &[], now);
    let (list_b, signer_b) = deployment.issuer_list(&issuer, 2, &[], now);
    a.keep_list(list_a.clone(), signer_a.clone());
    b.keep_list(list_b.clone(), signer_b.clone());
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::ListReceived { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::ListReceived {
            list: list_a,
            signer: signer_a
        }
    );
    let event = await_event(&mut a_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::ListReceived { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::ListReceived {
            list: list_b,
            signer: signer_b
        }
    );

    // The replacement reports, when any, land with the registrations, so nothing follows the traffic.
    no_events(&mut a_rx, Duration::from_secs(1)).await;
    no_events(&mut b_rx, Duration::from_secs(1)).await;

    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

/// Proof 9.
#[tokio::test]
async fn serving_again_with_a_new_certificate_keeps_port_and_link() {
    let now = whole_second();
    let deployment = Deployment::new(10, now);
    let issuer = deployment.add_issuer(now, [1; 16]);

    let alice = deployment.device(
        &issuer,
        crate::tests::user("alice"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let bob = deployment.device(
        &issuer,
        crate::tests::user("bob"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);

    let addr = serve(&a, &alice);
    let _ = serve(&b, &bob);
    let peer = b.link(addr).await.expect("the link completes");
    assert_eq!(peer, alice.identity);
    assert_eq!(next_events(&mut b_rx, 1).await, vec![linked_event(&alice)]);
    assert_eq!(next_events(&mut a_rx, 1).await, vec![linked_event(&bob)]);

    // Alice renews, a new serial and window on the same key, and serves
    // again. The port and the live link stay.
    let renewed = deployment.reissue(&issuer, &alice, now, DAY, [17; 16]);
    let served = a
        .serve(SocketAddr::from(([127, 0, 0, 1], 0)), renewed.identity())
        .expect("the re-serve keeps the listener");
    assert_eq!(served, addr);
    assert_eq!(a.local_addr(), Some(addr));

    // The link still carries frames under the swapped certificate.
    let (list, signer) = deployment.issuer_list(&issuer, 1, &[], now);
    a.keep_list(list.clone(), signer.clone());
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::ListReceived { .. })
    })
    .await;
    assert_eq!(event, PeerEvent::ListReceived { list, signer });

    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

#[tokio::test]
async fn a_second_dial_from_the_same_node_keeps_the_same_link() {
    let now = whole_second();
    let deployment = Deployment::new(9, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let _a_addr = serve(&a, &alpha);
    let b_addr = serve(&b, &beta);

    // The first dial links both ends.
    let first = a.link(b_addr).await;
    assert_eq!(first.as_ref().ok(), Some(&beta.identity));
    assert_eq!(next_events(&mut a_rx, 1).await, vec![linked_event(&beta)]);
    assert_eq!(next_events(&mut b_rx, 1).await, vec![linked_event(&alpha)]);

    // A dials the same peer again while the first link is live. The dial
    // counter decides, and the higher dial keeps the slot on both ends.
    let second = a.link(b_addr).await;
    assert_eq!(second.as_ref().ok(), Some(&beta.identity));

    // The replacement reports `LinkReplaced` once per side, and the close itself is silent.
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::LinkReplaced { .. })
    })
    .await;
    assert_eq!(event, link_replaced_event(&alpha));
    no_events(&mut b_rx, Duration::from_secs(1)).await;

    let event = await_event(&mut a_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::LinkReplaced { .. })
    })
    .await;
    assert_eq!(event, link_replaced_event(&beta));
    no_events(&mut a_rx, Duration::from_secs(1)).await;

    // The surviving link still carries traffic.
    let (list, signer) = deployment.issuer_list(&issuer, 1, &[], now);
    a.keep_list(list.clone(), signer.clone());
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::ListReceived { .. })
    })
    .await;
    assert_eq!(event, PeerEvent::ListReceived { list, signer });

    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

#[tokio::test]
async fn dropping_the_last_node_closes_the_listener_and_links() {
    let now = whole_second();
    let deployment = Deployment::new(9, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, _a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let a_addr = serve(&a, &alpha);
    let b_addr = serve(&b, &beta);
    let a_to_b = a.link(b_addr).await;
    assert_eq!(a_to_b.as_ref().ok(), Some(&beta.identity));
    assert_eq!(next_events(&mut b_rx, 1).await, vec![linked_event(&alpha)]);

    // Drop the last handle of a. The stop teardown closes the links and the
    // listener.
    drop(a);

    // b sees the link close with the stop reason.
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: alpha.identity,
            reason: CloseReason::Closed
        }
    );

    // A fresh connect to a's old address is refused once the accept loop
    // stops.
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(a_addr).await.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        tokio::net::TcpStream::connect(a_addr).await.is_err(),
        "the listener should be closed after the node drops"
    );
}

/// A raw peer that completed the handshake and its `Hello` with the node at
/// `addr`.
pub(crate) async fn raw_linked(
    root_der: Vec<u8>,
    peer: &Peer,
    addr: SocketAddr,
) -> tokio_rustls::TlsStream<tokio::net::TcpStream> {
    let mut raw = raw_peer_connect(root_der, peer, addr).await;
    let hello = PeerFrame::Hello {
        version: crate::frame::PROTOCOL_VERSION,
        dial: 1,
        numbers: Vec::new(),
    };
    write_frame(&mut raw, &hello)
        .await
        .expect("the hello writes");
    let answer = time::timeout(crate::node::HELLO_TIMEOUT, read_frame(&mut raw))
        .await
        .expect("the node answers within the bound")
        .expect("a frame arrives");
    assert!(matches!(answer, Some(PeerFrame::Hello { .. })));
    raw
}

#[tokio::test]
async fn an_oversized_or_misplaced_frame_closes_with_protocol() {
    use tokio::io::AsyncWriteExt;

    let now = whole_second();
    let deployment = Deployment::new(10, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let large = deployment.device(
        &issuer,
        crate::tests::user("large"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let again = deployment.device(
        &issuer,
        crate::tests::user("again"),
        now,
        DAY,
        [3; 16],
        AttestationLevel::Unproven,
    );
    let (h_tx, mut h_rx) = events();
    let host_node = node(deployment.root_der(), h_tx);
    let host_addr = serve(&host_node, &host);

    // A length past the ceiling closes before any body is read.
    let mut raw = raw_linked(deployment.root_der(), &large, host_addr).await;
    raw.write_all(&(crate::frame::MAX_FRAME_LEN + 1).to_be_bytes())
        .await
        .expect("the length writes");
    raw.flush().await.expect("the length flushes");
    let event = await_event(&mut h_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: large.identity.clone(),
            reason: CloseReason::Protocol
        }
    );

    // A second `Hello` on a live link breaks the protocol too.
    let mut raw = raw_linked(deployment.root_der(), &again, host_addr).await;
    let hello = PeerFrame::Hello {
        version: crate::frame::PROTOCOL_VERSION,
        dial: 2,
        numbers: Vec::new(),
    };
    write_frame(&mut raw, &hello)
        .await
        .expect("the hello writes");
    let event = await_event(&mut h_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: again.identity.clone(),
            reason: CloseReason::Protocol
        }
    );
}

#[tokio::test]
async fn a_duplicate_close_holds_the_peer_until_the_bound_or_a_stop() {
    let now = whole_second();
    let deployment = Deployment::new(11, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let gone = deployment.device(
        &issuer,
        crate::tests::user("gone"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let held = deployment.device(
        &issuer,
        crate::tests::user("held"),
        now,
        DAY,
        [3; 16],
        AttestationLevel::Unproven,
    );
    let (h_tx, mut h_rx) = events();
    let host_node = node(deployment.root_der(), h_tx);
    let host_addr = serve(&host_node, &host);

    // A peer announcing a duplicate close whose kept link never arrives is
    // reported gone only once the hello bound runs out.
    let mut raw = raw_linked(deployment.root_der(), &gone, host_addr).await;
    assert_eq!(next_events(&mut h_rx, 1).await, vec![linked_event(&gone)]);
    let close = PeerFrame::Close {
        reason: CloseReason::Duplicate,
    };
    write_frame(&mut raw, &close)
        .await
        .expect("the close writes");
    drop(raw);
    time::pause();
    let started = time::Instant::now();
    let event = await_event(&mut h_rx, Duration::from_secs(60), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: gone.identity.clone(),
            reason: CloseReason::Duplicate
        }
    );
    assert!(
        started.elapsed() >= crate::node::HELLO_TIMEOUT,
        "the peer stays reported linked for the hello bound"
    );
    time::resume();

    // A stop during the wait reports the held peer with the stop's reason.
    let mut raw = raw_linked(deployment.root_der(), &held, host_addr).await;
    assert_eq!(next_events(&mut h_rx, 1).await, vec![linked_event(&held)]);
    write_frame(&mut raw, &close)
        .await
        .expect("the close writes");
    drop(raw);
    no_events(&mut h_rx, Duration::from_millis(500)).await;
    host_node.stop(CloseReason::Withdrawn);
    assert_eq!(
        next_events(&mut h_rx, 1).await,
        vec![PeerEvent::Unlinked {
            peer: held.identity.clone(),
            reason: CloseReason::Withdrawn
        }]
    );
}

/// A raw peer linked to the host whose socket holds a list the host
/// forwarded and the peer never read, so dropping it resets the connection.
async fn raw_with_unread_bytes(
    deployment: &Deployment,
    issuer: &Issuer,
    host_node: &Node,
    h_rx: &mut mpsc::UnboundedReceiver<PeerEvent>,
    peer: &Peer,
    host_addr: SocketAddr,
    number: u64,
) -> tokio_rustls::TlsStream<tokio::net::TcpStream> {
    let raw = raw_linked(deployment.root_der(), peer, host_addr).await;
    assert_eq!(next_events(h_rx, 1).await, vec![linked_event(peer)]);
    let (list, signer) = deployment.issuer_list(issuer, number, &[], whole_second());
    host_node.keep_list(list, signer);
    let (tcp, _) = raw.get_ref();
    time::timeout(Duration::from_secs(10), tcp.peek(&mut [0; 1]))
        .await
        .expect("the forwarded list arrives within the bound")
        .expect("the socket peeks");
    raw
}

#[tokio::test]
async fn a_duplicate_close_behind_a_ping_survives_a_reset() {
    let now = whole_second();
    let deployment = Deployment::new(22, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let reset = deployment.device(
        &issuer,
        crate::tests::user("reset"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let hung_up = deployment.device(
        &issuer,
        crate::tests::user("hung-up"),
        now,
        DAY,
        [3; 16],
        AttestationLevel::Unproven,
    );
    let (h_tx, mut h_rx) = events();
    let host_node = node(deployment.root_der(), h_tx);
    let host_addr = serve(&host_node, &host);
    let ping = PeerFrame::Ping;
    let close = PeerFrame::Close {
        reason: CloseReason::Duplicate,
    };

    // A peer that drops its socket resets the connection. With both frames
    // sent first, the host answers the ping into the reset and still finds
    // the close queued behind it.
    let mut raw = raw_with_unread_bytes(
        &deployment,
        &issuer,
        &host_node,
        &mut h_rx,
        &reset,
        host_addr,
        1,
    )
    .await;
    raw.get_ref().0.set_nodelay(true).expect("the socket sets");
    write_frame(&mut raw, &ping).await.expect("the ping writes");
    write_frame(&mut raw, &close)
        .await
        .expect("the close writes");
    drop(raw);
    no_events(&mut h_rx, Duration::from_millis(500)).await;

    // Frames written back to back may still sit unsent when the socket
    // closes, so a hang-up keeps the connection until the host has read them.
    let mut raw = raw_with_unread_bytes(
        &deployment,
        &issuer,
        &host_node,
        &mut h_rx,
        &hung_up,
        host_addr,
        2,
    )
    .await;
    write_frame(&mut raw, &ping).await.expect("the ping writes");
    write_frame(&mut raw, &close)
        .await
        .expect("the close writes");
    crate::link::hang_up(&mut raw).await;
    drop(raw);
    no_events(&mut h_rx, Duration::from_millis(500)).await;

    host_node.stop(CloseReason::Withdrawn);
    let mut gone = next_events(&mut h_rx, 2).await;
    gone.sort_by_key(|event| format!("{event:?}"));
    let mut expected = vec![
        PeerEvent::Unlinked {
            peer: reset.identity.clone(),
            reason: CloseReason::Withdrawn,
        },
        PeerEvent::Unlinked {
            peer: hung_up.identity.clone(),
            reason: CloseReason::Withdrawn,
        },
    ];
    expected.sort_by_key(|event| format!("{event:?}"));
    assert_eq!(gone, expected);
}

#[tokio::test]
async fn a_stale_or_unverified_list_is_neither_kept_nor_forwarded() {
    let now = whole_second();
    let deployment = Deployment::new(12, now);
    let foreign = Deployment::new(13, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let foreign_issuer = foreign.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let gamma = deployment.device(
        &issuer,
        crate::tests::user("gamma"),
        now,
        DAY,
        [3; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, _a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let a_addr = serve(&a, &alpha);
    let b_addr = serve(&b, &beta);
    a.link(b_addr).await.expect("the link opens");
    assert!(matches!(
        next_events(&mut b_rx, 1).await.as_slice(),
        [PeerEvent::Linked { .. }]
    ));

    let (newer, signer) = deployment.issuer_list(&issuer, 2, &[], now);
    a.keep_list(newer.clone(), signer.clone());
    assert_eq!(
        next_events(&mut b_rx, 1).await,
        vec![PeerEvent::ListReceived {
            list: newer.clone(),
            signer: signer.clone()
        }]
    );

    // A lower number, a list under a foreign root, and bytes that are no
    // list at all reach nobody.
    let (older, _) = deployment.issuer_list(&issuer, 1, &[], now);
    a.keep_list(older, signer.clone());
    let (forged, forged_signer) = foreign.issuer_list(&foreign_issuer, 9, &[], now);
    a.keep_list(forged, forged_signer);
    a.keep_list(vec![0x30, 0x00], signer.clone());
    let (unsigned, _) = deployment.issuer_list(&issuer, 3, &[], now);
    a.keep_list(unsigned, vec![0x30, 0x00]);
    no_events(&mut b_rx, Duration::from_millis(500)).await;

    // A peer linking afterwards learns the newer list, the one alpha kept.
    let (c_tx, mut c_rx) = events();
    let c = node(deployment.root_der(), c_tx);
    serve(&c, &gamma);
    c.link(a_addr).await.expect("the link opens");
    let event = await_event(&mut c_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::ListReceived { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::ListReceived {
            list: newer,
            signer
        }
    );
}

#[tokio::test]
async fn a_dial_nobody_answers_or_without_an_identity_fails_typed() {
    let now = whole_second();
    let deployment = Deployment::new(14, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, _a_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let closed = {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("a free port");
        probe.local_addr().expect("its address")
    };

    assert!(matches!(a.link(closed).await, Err(LinkError::NotServing)));
    serve(&a, &alpha);
    assert!(matches!(
        a.link(closed).await,
        Err(LinkError::Unreachable(_))
    ));
}

/// A node whose listener will not bind still dials, and a certificate it
/// renews reaches the peer it dialled.
#[tokio::test]
async fn a_node_whose_listener_will_not_bind_still_dials() {
    let now = whole_second();
    let deployment = Deployment::new(15, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let [alpha, beta] = [("alpha", [1; 16]), ("beta", [2; 16])].map(|(name, serial)| {
        deployment.device(
            &issuer,
            user(name),
            now,
            DAY,
            serial,
            AttestationLevel::Unproven,
        )
    });
    let (a_tx, _a_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let (b_tx, mut b_rx) = events();
    let b = node(deployment.root_der(), b_tx);
    let b_addr = serve(&b, &beta);

    // No interface holds this address, so the bind refuses.
    let unheld = "192.0.2.1:443".parse().expect("a test-net address");
    a.serve(unheld, alpha.identity())
        .expect_err("the listener does not bind");
    a.link(b_addr).await.expect("the node dials");
    assert!(matches!(
        next_events(&mut b_rx, 1).await.as_slice(),
        [PeerEvent::Linked { .. }]
    ));

    let renewed = deployment.reissue(&issuer, &alpha, now, 2 * DAY, [17; 16]);
    a.serve(unheld, renewed.identity())
        .expect_err("the listener still does not bind");
    assert_eq!(
        next_events(&mut b_rx, 1).await,
        vec![PeerEvent::Renewed {
            peer: alpha.identity.clone(),
            expires_at: renewed.not_after(),
        }]
    );
}

/// A peer that closes the link before its hello is unreachable, not a
/// protocol break.
#[tokio::test]
async fn a_peer_that_closes_before_its_hello_is_unreachable() {
    let now = whole_second();
    let deployment = Deployment::new(20, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let peer = deployment.device(
        &issuer,
        crate::tests::user("peer"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let dialer = deployment.device(
        &issuer,
        crate::tests::user("dialer"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    // A raw server on the peer's identity, completing the handshake and
    // closing before the peer's hello.
    let crls = Arc::new(parking_lot::RwLock::new(Arc::from(
        Vec::<crate::verify::Crl>::new().into_boxed_slice(),
    )));
    let config = crate::node::server_config_for(
        &trust_root(deployment.root_der()),
        Arc::new(SystemClock),
        Some(peer.key_id()),
        crls,
        &peer.identity(),
    );
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("the loopback binds");
    let addr = listener.local_addr().expect("its address");
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("the dialer connects");
        let tls = acceptor.accept(tcp).await.expect("the handshake completes");
        drop(tls);
    });
    let (d_tx, _d_rx) = events();
    let dialer_node = node(deployment.root_der(), d_tx);
    let _served = serve(&dialer_node, &dialer);
    let err = dialer_node
        .link(addr)
        .await
        .expect_err("the hello never comes");
    assert!(
        matches!(err, LinkError::Unreachable(_)),
        "a closed peer is unreachable, got {err:?}"
    );
}

/// Decision 13. The listener runs at most 16 inbound handshakes at once and
/// closes a connection beyond that at accept, and a real peer links after
/// the stalled ones give up their sockets.
#[tokio::test]
async fn a_seventeenth_inbound_connection_is_closed_at_accept() {
    use tokio::io::AsyncReadExt;

    let now = whole_second();
    let deployment = Deployment::new(21, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let peer = deployment.device(
        &issuer,
        crate::tests::user("peer"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (h_tx, mut h_rx) = events();
    let host_node = node(deployment.root_der(), h_tx);
    let host_addr = serve(&host_node, &host);

    // Sixteen connections that send nothing, each holding an inbound
    // handshake for the ten-second bound.
    let mut stalled = Vec::with_capacity(16);
    for _ in 0..16 {
        stalled.push(
            tokio::net::TcpStream::connect(host_addr)
                .await
                .expect("it connects"),
        );
    }
    // The seventeenth gets closed at accept, at once.
    let mut seventeenth = tokio::net::TcpStream::connect(host_addr)
        .await
        .expect("it connects");
    let mut eof = [0u8; 8];
    assert_eq!(
        time::timeout(Duration::from_secs(5), seventeenth.read(&mut eof))
            .await
            .expect("the close is readable within the bound")
            .expect("a close ends the read"),
        0,
        "the seventeenth connection is closed at accept"
    );
    // The stalled handshakes give up their sockets, and a real peer links.
    drop(stalled);
    // A bound for the stalled handshakes to notice the close and free their
    // places.
    time::sleep(Duration::from_secs(1)).await;
    let _raw = raw_linked(deployment.root_der(), &peer, host_addr).await;
    let event = await_event(&mut h_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Linked { .. })
    })
    .await;
    assert_eq!(event, linked_event(&peer));
}

#[tokio::test]
async fn a_peer_speaking_another_version_is_refused_both_ways() {
    let now = whole_second();
    let deployment = Deployment::new(15, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let future = deployment.device(
        &issuer,
        crate::tests::user("future"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (h_tx, mut h_rx) = events();
    let host_node = node(deployment.root_der(), h_tx);
    let host_addr = serve(&host_node, &host);

    // A dialler speaking version 2, the exchange without media frames,
    // never links, and the host closes on it.
    let mut raw = raw_peer_connect(deployment.root_der(), &future, host_addr).await;
    let hello = PeerFrame::Hello {
        version: 2,
        dial: 1,
        numbers: Vec::new(),
    };
    write_frame(&mut raw, &hello)
        .await
        .expect("the hello writes");
    let mut ended = false;
    for _ in 0..3 {
        match time::timeout(Duration::from_secs(10), read_frame(&mut raw))
            .await
            .expect("the host answers or closes")
        {
            Ok(Some(PeerFrame::Hello { .. })) => {}
            Ok(None) | Err(_) => {
                ended = true;
                break;
            }
            Ok(Some(other)) => panic!("the host sent {other:?} to a refused peer"),
        }
    }
    assert!(ended, "the host closes on a peer of another version");
    no_events(&mut h_rx, Duration::from_millis(500)).await;

    // A listener speaking version 2 answers the dial with its version.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let future_addr = listener.local_addr().expect("its address");
    let crls = Arc::new(parking_lot::RwLock::new(Arc::from(
        Vec::<crate::verify::Crl>::new().into_boxed_slice(),
    )));
    let config = crate::node::server_config_for(
        &trust_root(deployment.root_der()),
        Arc::new(SystemClock),
        Some(future.key_id()),
        crls,
        &future.identity(),
    );
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("the dial arrives");
        let mut tls = tokio_rustls::TlsAcceptor::from(config)
            .accept(tcp)
            .await
            .expect("the handshake completes");
        write_frame(&mut tls, &hello)
            .await
            .expect("the hello writes");
        let _ = read_frame(&mut tls).await;
    });
    assert!(matches!(
        host_node.link(future_addr).await,
        Err(LinkError::UnsupportedVersion { their: 2 })
    ));
    server.await.expect("the listener task ends");
}

#[tokio::test]
async fn a_large_frame_arriving_between_pings_reaches_the_node_whole() {
    let now = whole_second();
    let deployment = Deployment::new(16, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let sender = deployment.device(
        &issuer,
        crate::tests::user("sender"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (h_tx, mut h_rx) = events();
    // Pings every millisecond, so ticks keep landing while a large frame is
    // still arriving.
    let host_node = node_liveness(
        deployment.root_der(),
        h_tx,
        Liveness {
            ping_every: Duration::from_millis(1),
            silence_limit: DAY,
        },
    );
    let host_addr = serve(&host_node, &host);
    let raw = raw_linked(deployment.root_der(), &sender, host_addr).await;
    assert!(matches!(
        next_events(&mut h_rx, 1).await.as_slice(),
        [PeerEvent::Linked { .. }]
    ));

    // The host's pings are drained so its writes never stall.
    let (mut reader, mut writer) = tokio::io::split(raw);
    let drain =
        tokio::spawn(async move { while let Ok(Some(_)) = read_frame(&mut reader).await {} });
    let list: Vec<u8> = (0..3 * 1024 * 1024_u32)
        .map(|i| u8::try_from(i % 251).expect("below 251"))
        .collect();
    let frame = PeerFrame::List {
        list: serde_bytes::ByteBuf::from(list.clone()),
        signer: serde_bytes::ByteBuf::from(vec![7; 16]),
    };
    for _ in 0..3 {
        write_frame(&mut writer, &frame)
            .await
            .expect("the frame writes");
    }
    for _ in 0..3 {
        let event = await_event(&mut h_rx, Duration::from_secs(10), |_| true).await;
        assert_eq!(
            event,
            PeerEvent::ListReceived {
                list: list.clone(),
                signer: vec![7; 16]
            }
        );
    }
    drain.abort();
}

#[tokio::test]
async fn a_link_closes_when_its_peer_certificate_passes_its_deadline() {
    let now = whole_second();
    let deployment = Deployment::new(16, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    // Bob's certificate ended 296 seconds ago, inside the five-minute
    // tolerance, so the handshake accepts it and Alice's deadline for the
    // link lands four seconds out.
    let bob = deployment.device(
        &issuer,
        crate::tests::user("bob"),
        now - Duration::from_secs(400),
        Duration::from_secs(104),
        [1; 16],
        AttestationLevel::Unproven,
    );
    let alice = deployment.device(
        &issuer,
        crate::tests::user("alice"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let b_addr = serve(&b, &bob);
    serve(&a, &alice);
    assert_eq!(a.link(b_addr).await.ok(), Some(bob.identity.clone()));
    assert!(matches!(
        next_events(&mut a_rx, 1).await.as_slice(),
        [PeerEvent::Linked { .. }]
    ));
    assert!(matches!(
        next_events(&mut b_rx, 1).await.as_slice(),
        [PeerEvent::Linked { .. }]
    ));

    // Alice closes at Bob's deadline, and Bob sees the link end.
    assert_eq!(
        await_event(&mut a_rx, Duration::from_secs(15), |event| {
            matches!(event, PeerEvent::Unlinked { .. })
        })
        .await,
        PeerEvent::Unlinked {
            peer: bob.identity.clone(),
            reason: CloseReason::PeerExpired
        }
    );
    assert_eq!(
        await_event(&mut b_rx, Duration::from_secs(10), |event| {
            matches!(event, PeerEvent::Unlinked { .. })
        })
        .await,
        PeerEvent::Unlinked {
            peer: alice.identity.clone(),
            reason: CloseReason::Closed
        }
    );
}

#[tokio::test]
async fn a_renewal_certificate_keeps_the_link_past_the_old_deadline() {
    let now = whole_second();
    let deployment = Deployment::new(17, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    // Bob's certificate ended 296 seconds ago, inside the five-minute
    // tolerance, so the handshake accepts it and Alice's deadline for the
    // link lands four seconds out.
    let bob = deployment.device(
        &issuer,
        crate::tests::user("bob"),
        now - Duration::from_secs(400),
        Duration::from_secs(104),
        [1; 16],
        AttestationLevel::Unproven,
    );
    let alice = deployment.device(
        &issuer,
        crate::tests::user("alice"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let b_addr = serve(&b, &bob);
    serve(&a, &alice);
    assert_eq!(a.link(b_addr).await.ok(), Some(bob.identity.clone()));
    assert!(matches!(
        next_events(&mut a_rx, 1).await.as_slice(),
        [PeerEvent::Linked { .. }]
    ));
    assert!(matches!(
        next_events(&mut b_rx, 1).await.as_slice(),
        [PeerEvent::Linked { .. }]
    ));

    // Bob renews on the same key and serves again, so Alice receives the
    // renewed chain and moves the link's deadline a day out.
    let renewed = deployment.reissue(&issuer, &bob, now, DAY, [17; 16]);
    let served = b
        .serve(SocketAddr::from(([127, 0, 0, 1], 0)), renewed.identity())
        .expect("the re-serve keeps the listener");
    assert_eq!(served, b_addr);

    // Alice learns the renewed certificate's end, a day out (R78 slice 3a).
    assert_eq!(
        next_events(&mut a_rx, 1).await,
        vec![PeerEvent::Renewed {
            peer: bob.identity.clone(),
            expires_at: renewed.not_after(),
        }]
    );
    assert!(renewed.not_after() > bob.not_after());
    // Past the old deadline, the link is still up and still carries frames.
    no_events(&mut a_rx, Duration::from_secs(7)).await;
    let (list, signer) = deployment.issuer_list(&issuer, 1, &[], now);
    a.keep_list(list.clone(), signer.clone());
    assert_eq!(
        next_events(&mut b_rx, 1).await,
        vec![PeerEvent::ListReceived { list, signer }]
    );
}

#[tokio::test]
async fn a_certificate_for_another_key_closes_with_protocol() {
    let now = whole_second();
    let deployment = Deployment::new(18, now);
    let issuer = deployment.add_issuer(now, [1; 16]);

    let bob = deployment.device(
        &issuer,
        crate::tests::user("bob"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let alice = deployment.device(
        &issuer,
        crate::tests::user("alice"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let carol = deployment.device(
        &issuer,
        crate::tests::user("carol"),
        now,
        DAY,
        [3; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);

    let b_addr = serve(&b, &bob);
    let _ = serve(&a, &alice);
    let peer = a.link(b_addr).await.expect("the link completes");
    assert_eq!(peer, bob.identity);
    assert_eq!(next_events(&mut a_rx, 1).await, vec![linked_event(&bob)]);
    assert_eq!(next_events(&mut b_rx, 1).await, vec![linked_event(&alice)]);

    // Bob serves again with a certificate for Carol's key, so the renewed
    // chain names a different key than the link proved.
    let served = b
        .serve(SocketAddr::from(([127, 0, 0, 1], 0)), carol.identity())
        .expect("the re-serve keeps the listener");
    assert_eq!(served, b_addr);

    // Alice closes the link with Protocol.
    let event = await_event(&mut a_rx, Duration::from_secs(10), |event| {
        matches!(
            event,
            PeerEvent::Unlinked {
                reason: CloseReason::Protocol,
                ..
            }
        )
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: bob.identity.clone(),
            reason: CloseReason::Protocol
        }
    );
    // Bob sees the dropped stream.
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(
            event,
            PeerEvent::Unlinked {
                reason: CloseReason::Closed,
                ..
            }
        )
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: alice.identity.clone(),
            reason: CloseReason::Closed
        }
    );

    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

#[tokio::test]
async fn a_revoked_renewed_chain_closes_with_peer_revoked() {
    let now = whole_second();
    let deployment = Deployment::new(19, now);
    let issuer = deployment.add_issuer(now, [1; 16]);

    let bob = deployment.device(
        &issuer,
        crate::tests::user("bob"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let alice = deployment.device(
        &issuer,
        crate::tests::user("alice"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);

    let b_addr = serve(&b, &bob);
    let _ = serve(&a, &alice);
    let peer = a.link(b_addr).await.expect("the link completes");
    assert_eq!(peer, bob.identity);
    assert_eq!(next_events(&mut a_rx, 1).await, vec![linked_event(&bob)]);
    assert_eq!(next_events(&mut b_rx, 1).await, vec![linked_event(&alice)]);

    // Bob renews with a new serial, and Alice keeps a list revoking that
    // serial. Bob's current chain is unrevoked, so the link stays.
    let renewed = deployment.reissue(&issuer, &bob, now, DAY, [17; 16]);
    let (list, signer) = deployment.issuer_list(
        &issuer,
        1,
        &[Revoked {
            serial: renewed.serial.clone(),
            at: now,
        }],
        now,
    );
    a.keep_list(list.clone(), signer.clone());

    // Bob serves the renewed certificate. Alice verifies the renewed chain
    // and finds the serial revoked, so the link closes with PeerRevoked.
    let served = b
        .serve(SocketAddr::from(([127, 0, 0, 1], 0)), renewed.identity())
        .expect("the re-serve keeps the listener");
    assert_eq!(served, b_addr);

    let event = await_event(&mut a_rx, Duration::from_secs(10), |event| {
        matches!(
            event,
            PeerEvent::Unlinked {
                reason: CloseReason::PeerRevoked,
                ..
            }
        )
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: bob.identity.clone(),
            reason: CloseReason::PeerRevoked
        }
    );
    // Bob sees the dropped stream.
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(
            event,
            PeerEvent::Unlinked {
                reason: CloseReason::Closed,
                ..
            }
        )
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: alice.identity.clone(),
            reason: CloseReason::Closed
        }
    );

    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

#[tokio::test]
async fn a_root_without_a_key_refuses_the_node() {
    let (tx, _rx) = events();
    let refused = Node::new(
        Trust {
            roots: vec![vec![0x30, 0x00]],
            accepted: all_levels(),
        },
        Arc::new(SystemClock),
        tx,
    );
    assert!(matches!(
        refused,
        Err(crate::TrustError::Root { index: 0, .. })
    ));
}

#[tokio::test]
async fn a_stopped_node_dials_nobody() {
    let now = whole_second();
    let deployment = Deployment::new(19, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, _a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    serve(&a, &alpha);
    let b_addr = serve(&b, &beta);

    a.stop(CloseReason::Withdrawn);
    assert!(matches!(a.link(b_addr).await, Err(LinkError::NotServing)));
    no_events(&mut b_rx, Duration::from_millis(500)).await;
}

/// The off standing refuses a node's dials before their sockets, and a dial
/// lands once the standing comes back (R77 slice 8).
#[tokio::test]
async fn a_node_with_its_links_off_dials_nobody() {
    let now = whole_second();
    let deployment = Deployment::new(19, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, _a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    serve(&a, &alpha);
    let b_addr = serve(&b, &beta);

    assert!(a.peer_links_on(), "a fresh node stands its links on");
    a.set_peer_links(false);
    assert!(
        matches!(a.link(b_addr).await, Err(LinkError::LinksOff)),
        "the off standing refuses the dial"
    );
    no_events(&mut b_rx, Duration::from_millis(500)).await;

    a.set_peer_links(true);
    assert_eq!(
        a.link(b_addr).await.expect("the link lands"),
        beta.identity,
        "the coming back dials again"
    );
    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

/// The off standing refuses an incoming link before it registers, the
/// dialer seeing the close, and a dial lands once the standing comes back
/// (R77 slice 8).
#[tokio::test]
async fn a_node_with_its_links_off_refuses_incoming_links() {
    let now = whole_second();
    let deployment = Deployment::new(20, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let a_addr = serve(&a, &alpha);
    serve(&b, &beta);

    a.set_peer_links(false);
    // The dial registers on its own end, and the refusal shows as the
    // dropped stream.
    let identity = b.link(a_addr).await.expect("the dial registers on its end");
    assert_eq!(
        identity, alpha.identity,
        "the dial answers the served identity"
    );
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(
            event,
            PeerEvent::Unlinked {
                reason: CloseReason::Closed,
                ..
            }
        )
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: alpha.identity.clone(),
            reason: CloseReason::Closed
        }
    );
    // Alpha refused before it registered, so it reports nothing of the link.
    no_events(&mut a_rx, Duration::from_millis(500)).await;

    a.set_peer_links(true);
    assert_eq!(
        b.link(a_addr).await.expect("the link lands"),
        alpha.identity,
        "the coming back accepts again"
    );
    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

/// Closing a node's links with its own close keeps the listener serving, so
/// a dial lands on the kept port (R77 slice 8).
#[tokio::test]
async fn closing_a_node_s_links_keeps_its_listener_serving() {
    let now = whole_second();
    let deployment = Deployment::new(21, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let a_addr = serve(&a, &alpha);
    serve(&b, &beta);

    let identity = b.link(a_addr).await.expect("the link lands");
    assert_eq!(identity, alpha.identity);
    assert!(matches!(
        await_event(&mut a_rx, Duration::from_secs(10), |event| {
            matches!(
                event,
                PeerEvent::Linked { peer, .. } if peer == &beta.identity
            )
        })
        .await,
        PeerEvent::Linked { .. }
    ));
    assert!(matches!(
        await_event(&mut b_rx, Duration::from_secs(10), |event| {
            matches!(
                event,
                PeerEvent::Linked { peer, .. } if peer == &alpha.identity
            )
        })
        .await,
        PeerEvent::Linked { .. }
    ));
    a.close_links(CloseReason::Closed);
    let event = await_event(&mut a_rx, Duration::from_secs(10), |event| {
        matches!(
            event,
            PeerEvent::Unlinked {
                reason: CloseReason::Closed,
                ..
            }
        )
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: beta.identity.clone(),
            reason: CloseReason::Closed
        }
    );
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(
            event,
            PeerEvent::Unlinked {
                reason: CloseReason::Closed,
                ..
            }
        )
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: alpha.identity.clone(),
            reason: CloseReason::Closed
        }
    );

    // The listener kept the port, so a dial lands again.
    assert_eq!(
        b.link(a_addr).await.expect("the link lands again"),
        alpha.identity
    );
    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

/// A prep that records every dial target it prepares.
struct RecordingPrep {
    targets: Arc<Mutex<Vec<SocketAddr>>>,
}

impl SocketPrep for RecordingPrep {
    fn prepare(&self, _sock: SockRef<'_>, target: SocketAddr) -> io::Result<()> {
        self.targets.lock().push(target);
        Ok(())
    }
}

/// A prep that refuses every dial socket.
struct RefusingPrep;

impl SocketPrep for RefusingPrep {
    fn prepare(&self, _sock: SockRef<'_>, _target: SocketAddr) -> io::Result<()> {
        Err(io::Error::other("the prep refuses the socket"))
    }
}

/// The dial socket passes through the prep before its connect, and the
/// link still completes.
#[tokio::test]
async fn a_dial_socket_passes_through_its_prep_before_its_connect() {
    let now = whole_second();
    let deployment = Deployment::new(1, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alice = deployment.device(
        &issuer,
        crate::tests::user("alice"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let bob = deployment.device(
        &issuer,
        crate::tests::user("bob"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, _a_rx) = events();
    let (b_tx, _b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let a_addr = serve(&a, &alice);
    serve(&b, &bob);
    let targets = Arc::new(Mutex::new(Vec::new()));
    let prep: Arc<dyn SocketPrep> = Arc::new(RecordingPrep {
        targets: Arc::clone(&targets),
    });
    b.set_socket_prep(Some(prep));
    assert_eq!(
        b.link(a_addr).await.expect("the link completes"),
        alice.identity
    );
    assert_eq!(targets.lock().as_slice(), &[a_addr]);
}

/// A refusing prep stops the dial with `Unreachable`.
#[tokio::test]
async fn a_refusing_prep_refuses_the_dial_as_unreachable() {
    let now = whole_second();
    let deployment = Deployment::new(1, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alice = deployment.device(
        &issuer,
        crate::tests::user("alice"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let bob = deployment.device(
        &issuer,
        crate::tests::user("bob"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, _a_rx) = events();
    let (b_tx, _b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let a_addr = serve(&a, &alice);
    serve(&b, &bob);
    b.set_socket_prep(Some(Arc::new(RefusingPrep)));
    assert!(matches!(
        b.link(a_addr).await,
        Err(LinkError::Unreachable(_))
    ));
    b.set_socket_prep(None);
    assert_eq!(
        b.link(a_addr).await.expect("the link completes"),
        alice.identity
    );
}

/// Reproduction, on the plain link path: two devices from two different
/// issuers of one deployment link while the dialer holds a list signed by
/// its own issuer. The issuers share a subject DN, so webpki treats the
/// kept list as authoritative for the peer's leaf and fails its signature
/// against the peer's issuer key. Failing first: once the verifier
/// disambiguates lists by the issuer's key, not its DN, the link completes.
#[tokio::test]
async fn a_kept_list_from_a_dn_sibling_issuer_does_not_refuse_the_link() {
    let now = whole_second();
    let deployment = Deployment::new(1, now);
    // Two issuers under one deployment: the same subject DN, different keys
    // and serials.
    let issuer_a = deployment.add_issuer(now, [1; 16]);
    let issuer_b = deployment.add_issuer(now, [2; 16]);
    let alice = deployment.device(
        &issuer_a,
        crate::tests::user("alice"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let bob = deployment.device(
        &issuer_b,
        crate::tests::user("bob"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    // The dialer keeps a list signed by its own issuer, a sibling of the
    // peer's issuer under the same root, and the link completes.
    let (a_tx, _a_rx) = events();
    let (b_tx, _b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    serve(&a, &alice);
    let b_addr = serve(&b, &bob);
    let (list, signer) = deployment.issuer_list(&issuer_a, 1, &[], now);
    a.keep_list(list, signer);
    let peer = a.link(b_addr).await.expect("the link completes");
    assert_eq!(peer, bob.identity);

    // Control: the root's list names only the root's DN, so it applies to the
    // peer's issuer, not the peer's leaf, and verifies under the root's key.
    let (a_tx, _a_rx) = events();
    let (b_tx, _b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    serve(&a, &alice);
    let b_addr = serve(&b, &bob);
    let (list, signer) = deployment.root_list(1, &[], now);
    a.keep_list(list, signer);
    let peer = a.link(b_addr).await.expect("the link completes");
    assert_eq!(peer, bob.identity);
}

/// A failure keeps its kind as either typed error, so the app names the
/// refusal, the alert, the protocol break, the tls failure, or the io
/// failure (R76 slice 5a).
#[cfg(feature = "bluetooth")]
#[test]
fn a_failure_keeps_its_kind_in_both_typed_errors() {
    use crate::error::ExchangeError;
    use crate::frame::FrameError;
    use crate::node::{classify_frame, classify_io, classify_rustls};

    // An over-long frame names the ceiling, and an undecodable frame names
    // the break, in both typed errors.
    let link = LinkError::from(classify_frame(FrameError::TooLong));
    assert!(
        matches!(
            &link,
            LinkError::Protocol(message) if *message == "the frame exceeds the ceiling"
        ),
        "the ceiling stays named"
    );
    let exchange = ExchangeError::from(classify_frame(FrameError::TooLong));
    assert!(
        matches!(
            &exchange,
            ExchangeError::Protocol(message) if *message == "the frame exceeds the ceiling"
        ),
        "the ceiling stays named"
    );
    let link = LinkError::from(classify_frame(FrameError::Malformed));
    assert!(
        matches!(
            &link,
            LinkError::Protocol(message) if *message == "the frame does not decode"
        ),
        "the break stays named"
    );
    let exchange = ExchangeError::from(classify_frame(FrameError::Malformed));
    assert!(
        matches!(
            &exchange,
            ExchangeError::Protocol(message) if *message == "the frame does not decode"
        ),
        "the break stays named"
    );

    // A plain io failure keeps its kind end to end.
    let link = LinkError::from(classify_io(io::Error::new(
        io::ErrorKind::BrokenPipe,
        "the socket is gone",
    )));
    assert!(
        matches!(
            &link,
            LinkError::Unreachable(err) if err.kind() == io::ErrorKind::BrokenPipe
        ),
        "the kind stays"
    );
    let exchange = ExchangeError::from(classify_io(io::Error::new(
        io::ErrorKind::BrokenPipe,
        "the socket is gone",
    )));
    assert!(
        matches!(
            &exchange,
            ExchangeError::Io(err) if err.kind() == io::ErrorKind::BrokenPipe
        ),
        "the kind stays"
    );

    // A rustls failure that is neither an alert nor a refusal keeps its
    // kind, and an alert keeps its typed refusal.
    let tls = rustls::Error::General("the handshake failed".into());
    assert!(matches!(
        LinkError::from(classify_rustls(tls.clone())),
        LinkError::Tls(_)
    ));
    assert!(matches!(
        ExchangeError::from(classify_rustls(tls.clone())),
        ExchangeError::Tls(_)
    ));
    let alert = rustls::AlertDescription::CertificateUnknown;
    assert!(matches!(
        LinkError::from(classify_rustls(rustls::Error::AlertReceived(alert))),
        LinkError::RefusedByPeer(got) if got == alert
    ));
    assert!(matches!(
        ExchangeError::from(classify_rustls(rustls::Error::AlertReceived(alert))),
        ExchangeError::RefusedByPeer(got) if got == alert
    ));
    let refusal = Refusal::Untrusted;
    let other = || {
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
            Arc::new(Refusal::Untrusted),
        )))
    };
    assert!(matches!(
        LinkError::from(classify_rustls(other())),
        LinkError::Refused(got) if got == refusal
    ));
    assert!(matches!(
        ExchangeError::from(classify_rustls(other())),
        ExchangeError::Refused(got) if got == refusal
    ));
}

/// A link error keeps every kind as the exchange's typed error, so the app
/// tells a refused bind from a refusal from a silence (R76 slice 5a).
#[cfg(feature = "bluetooth")]
#[test]
fn a_link_error_keeps_its_kind_as_the_exchange_error() {
    use crate::error::ExchangeError;

    assert!(matches!(
        ExchangeError::from(LinkError::NotServing),
        ExchangeError::NotServing
    ));
    assert!(matches!(
        ExchangeError::from(LinkError::Unreachable(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "nothing listens",
        ))),
        ExchangeError::Io(err) if err.kind() == io::ErrorKind::ConnectionRefused
    ));
    assert!(matches!(
        ExchangeError::from(LinkError::Timeout),
        ExchangeError::Timeout
    ));
    assert!(matches!(
        ExchangeError::from(LinkError::Refused(Refusal::Expired)),
        ExchangeError::Refused(Refusal::Expired)
    ));
    let alert = rustls::AlertDescription::BadCertificate;
    assert!(matches!(
        ExchangeError::from(LinkError::RefusedByPeer(alert)),
        ExchangeError::RefusedByPeer(got) if got == alert
    ));
    assert!(matches!(
        ExchangeError::from(LinkError::UnsupportedVersion { their: 2 }),
        ExchangeError::UnsupportedVersion { their: 2 }
    ));
    let protocol = LinkError::Protocol("the frame breaks".into());
    assert!(matches!(
        ExchangeError::from(protocol),
        ExchangeError::Protocol(message) if message == "the frame breaks"
    ));
    let tls = rustls::Error::General("the handshake failed".into());
    assert!(matches!(
        ExchangeError::from(LinkError::Tls(tls)),
        ExchangeError::Tls(_)
    ));
    assert!(matches!(
        ExchangeError::from(LinkError::LinksOff),
        ExchangeError::LinksOff
    ));
}

/// The node's `linked` read stands its live peers, and a close drops the
/// peer with the close (R76).
#[tokio::test]
async fn linked_stands_its_live_peers_and_a_close_drops_one() {
    let now = whole_second();
    let deployment = Deployment::new(23, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);

    assert!(a.linked().is_empty(), "nothing links before the links");
    assert!(b.linked().is_empty(), "nothing links before the links");
    let a_addr = serve(&a, &alpha);
    let b_addr = serve(&b, &beta);

    // The two link both ways, and the duplicate rule keeps one link each.
    let (a_to_b, b_to_a) = tokio::join!(a.link(b_addr), b.link(a_addr));
    assert_eq!(a_to_b.as_ref().ok(), Some(&beta.identity));
    assert_eq!(b_to_a.as_ref().ok(), Some(&alpha.identity));
    assert_eq!(next_events(&mut a_rx, 1).await, vec![linked_event(&beta)]);
    assert_eq!(next_events(&mut b_rx, 1).await, vec![linked_event(&alpha)]);
    let (a_links, b_links) = (a.linked(), b.linked());
    assert_eq!(
        a_links.iter().map(|link| &link.peer).collect::<Vec<_>>(),
        [&beta.identity]
    );
    assert_eq!(
        b_links.iter().map(|link| &link.peer).collect::<Vec<_>>(),
        [&alpha.identity]
    );
    // Both sides keep the same connection, so one side names the other's
    // listener and the other names the dialer's source address.
    assert!(
        (a_links[0].remote == Some(b_addr)) != (b_links[0].remote == Some(a_addr)),
        "the kept link's remotes {:?} and {:?} name one connection",
        a_links[0].remote,
        b_links[0].remote
    );
    assert!(
        [a_links[0].remote, b_links[0].remote]
            .iter()
            .all(|remote| remote.is_some_and(|remote| remote.ip().is_loopback())),
        "both remotes stand on the loopback"
    );

    // B stops, the link closes, and A's read drops B with the close.
    b.stop(CloseReason::Closed);
    await_event(&mut a_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert!(
        a.linked().is_empty(),
        "the closed link's peer drops out of the read"
    );
    no_events(&mut a_rx, Duration::from_millis(500)).await;
    a.stop(CloseReason::Closed);
}

/// A duplicate close holds the peer in the node's `linked` read while its
/// keeper registers, and the kept link's close drops the peer (R76).
#[tokio::test]
async fn a_duplicate_close_holds_the_peer_in_the_link_read() {
    let now = whole_second();
    let deployment = Deployment::new(24, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let gone = deployment.device(
        &issuer,
        crate::tests::user("gone"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (h_tx, mut h_rx) = events();
    let host_node = node(deployment.root_der(), h_tx);
    let host_addr = serve(&host_node, &host);

    // The live link's peer stands in the read.
    let mut raw = raw_linked(deployment.root_der(), &gone, host_addr).await;
    assert_eq!(next_events(&mut h_rx, 1).await, vec![linked_event(&gone)]);
    assert_eq!(peers(host_node.linked()), vec![gone.identity.clone()]);

    // The duplicate close is silent and holds the peer in the read until its
    // kept link registers, which reports the replacement.
    write_frame(
        &mut raw,
        &PeerFrame::Close {
            reason: CloseReason::Duplicate,
        },
    )
    .await
    .expect("the close writes");
    drop(raw);
    no_events(&mut h_rx, Duration::from_millis(500)).await;
    assert_eq!(
        host_node.linked(),
        vec![crate::PeerLink {
            peer: gone.identity.clone(),
            public_key: gone.public_key_info(),
            bot_list: Some(gone.bot_list.clone()),
            remote: None,
            link: None,
        }],
        "the held peer stays in the read without an address"
    );
    let mut raw = raw_linked(deployment.root_der(), &gone, host_addr).await;
    let event = await_event(&mut h_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::LinkReplaced { .. })
    })
    .await;
    assert_eq!(event, link_replaced_event(&gone));
    no_events(&mut h_rx, Duration::from_millis(500)).await;
    assert_eq!(
        peers(host_node.linked()),
        vec![gone.identity.clone()],
        "the keeper's link stands the peer live again"
    );

    // The kept link's close drops the peer from the read.
    write_frame(
        &mut raw,
        &PeerFrame::Close {
            reason: CloseReason::Closed,
        },
    )
    .await
    .expect("the close writes");
    drop(raw);
    await_event(&mut h_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert!(
        host_node.linked().is_empty(),
        "the closed link's peer drops out of the read"
    );
    no_events(&mut h_rx, Duration::from_millis(500)).await;
    host_node.stop(CloseReason::Closed);
}

/// A re-dial whose duplicate close reaches the accepting side first: both
/// sides await the keeper, and the keeper's registration reports the
/// replacement on each, with no unlink (R78 slice 6).
#[tokio::test]
async fn a_duplicate_close_then_a_redial_reports_link_replaced_on_both_sides() {
    let now = whole_second();
    let deployment = Deployment::new(33, now);
    let issuer = deployment.add_issuer(now, [1; 16]);

    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);

    let _a_addr = serve(&a, &alpha);
    let b_addr = serve(&b, &beta);

    let first = a.link(b_addr).await;
    assert_eq!(first.as_ref().ok(), Some(&beta.identity));
    assert_eq!(next_events(&mut a_rx, 1).await, vec![linked_event(&beta)]);
    assert_eq!(next_events(&mut b_rx, 1).await, vec![linked_event(&alpha)]);

    // Both sides finish the close before the re-dial, so both await the keeper.
    a.close(&beta.identity, CloseReason::Duplicate);
    for (node, peer) in [(&a, &beta.identity), (&b, &alpha.identity)] {
        time::timeout(Duration::from_secs(10), async {
            loop {
                if node
                    .linked()
                    .iter()
                    .any(|link| link.peer == *peer && link.remote.is_none())
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the duplicate close reaches the node");
    }

    let second = a.link(b_addr).await;
    assert_eq!(second.as_ref().ok(), Some(&beta.identity));

    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::LinkReplaced { .. })
    })
    .await;
    assert_eq!(event, link_replaced_event(&alpha));
    no_events(&mut b_rx, Duration::from_secs(1)).await;

    let event = await_event(&mut a_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::LinkReplaced { .. })
    })
    .await;
    assert_eq!(event, link_replaced_event(&beta));
    no_events(&mut a_rx, Duration::from_secs(1)).await;

    // The kept link stands on both ends.
    assert_eq!(peers(a.linked()), vec![beta.identity.clone()]);
    assert_eq!(peers(b.linked()), vec![alpha.identity.clone()]);

    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

/// A duplicate close's held peer stays in the node's `linked` read until the
/// hello bound passes without a keeper, and the bound's drop empties the
/// read (R76).
#[tokio::test]
async fn the_hello_bound_drops_a_held_peer_in_the_link_read() {
    let now = whole_second();
    let deployment = Deployment::new(25, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let gone = deployment.device(
        &issuer,
        crate::tests::user("gone"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (h_tx, mut h_rx) = events();
    let host_node = node(deployment.root_der(), h_tx);
    let host_addr = serve(&host_node, &host);

    // The live link's peer stands in the read, and the pause stands before
    // the close, so the keeper's wait runs on the paused clock.
    let mut raw = raw_linked(deployment.root_der(), &gone, host_addr).await;
    assert_eq!(next_events(&mut h_rx, 1).await, vec![linked_event(&gone)]);
    assert_eq!(peers(host_node.linked()), vec![gone.identity.clone()]);
    time::pause();
    let started = time::Instant::now();
    write_frame(
        &mut raw,
        &PeerFrame::Close {
            reason: CloseReason::Duplicate,
        },
    )
    .await
    .expect("the close writes");
    drop(raw);
    no_events(&mut h_rx, Duration::from_millis(500)).await;
    assert_eq!(
        host_node.linked(),
        vec![crate::PeerLink {
            peer: gone.identity.clone(),
            public_key: gone.public_key_info(),
            bot_list: Some(gone.bot_list.clone()),
            remote: None,
            link: None,
        }],
        "the held peer stays in the read without an address"
    );
    await_event(&mut h_rx, Duration::from_secs(60), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert!(
        started.elapsed() >= crate::node::HELLO_TIMEOUT,
        "the peer stays reported linked for the hello bound"
    );
    time::resume();
    assert!(
        host_node.linked().is_empty(),
        "the bound drops the peer the keeper never kept"
    );
    host_node.stop(CloseReason::Closed);
}

/// The five exchange messages a test sends across a link, in send order.
fn exchange_messages(request_id: u64) -> [Message; 5] {
    let major = Major::new(1).expect("a real major");
    [
        Message::Offer(SignedOffer {
            offer: Offer {
                builds: vec![(major, SchemaVersion::from_hash(vec![1, 2, 3]))],
                settled: Some(Frontier {
                    seq: 2,
                    head: [1; 32],
                }),
                newest: Some(Frontier {
                    seq: 5,
                    head: [2; 32],
                }),
                retractions: vec![
                    Retraction {
                        seq: 2,
                        cause: RetractCause::Rejected(MutationRejectReason::Forked),
                    },
                    Retraction {
                        seq: 4,
                        cause: RetractCause::Conflict,
                    },
                    Retraction {
                        seq: 5,
                        cause: RetractCause::Abandoned,
                    },
                ],
            },
            signature: vec![4; 64],
        }),
        Message::Transfer(Transfer::Request {
            request_id,
            from: 3,
            to: 5,
            build: (major, SchemaVersion::from_hash(vec![1, 2, 3])),
        }),
        Message::Transfer(Transfer::Manifest {
            request_id,
            previous: [1; 32],
            rows: vec![
                ManifestRow {
                    seq: 3,
                    major,
                    origin: None,
                    digest: [3; 32],
                },
                ManifestRow {
                    seq: 4,
                    major,
                    origin: Some(Origin {
                        writer: WriterRef::Device([7; 32]),
                        seq: 9,
                    }),
                    digest: [4; 32],
                },
            ],
            last: true,
        }),
        Message::Transfer(Transfer::Body {
            request_id,
            seq: 3,
            changeset: vec![5; 1024],
        }),
        Message::Transfer(Transfer::End {
            request_id,
            outcome: EndOutcome::Complete,
        }),
    ]
}

#[tokio::test]
async fn every_exchange_message_round_trips_its_encoding() {
    let messages = exchange_messages(41);
    let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
    for message in &messages {
        write_frame(&mut tx, &PeerFrame::Exchange(message.clone()))
            .await
            .expect("the frame encodes");
    }
    for message in &messages {
        let read = read_frame(&mut rx)
            .await
            .expect("the frame decodes")
            .expect("the frame stands");
        assert_eq!(read, PeerFrame::Exchange(message.clone()));
    }
}

#[tokio::test]
async fn a_manifest_at_the_row_bound_encodes_under_the_ceiling() {
    let rows = (0..MAX_MANIFEST_ROWS)
        .map(|i| ManifestRow {
            seq: u64::try_from(i).expect("the bound fits a sequence"),
            major: Major::new(1).expect("a real major"),
            origin: None,
            digest: [7; 32],
        })
        .collect::<Vec<_>>();
    let frame = PeerFrame::Exchange(Message::Transfer(Transfer::Manifest {
        request_id: 7,
        previous: [1; 32],
        rows: rows.clone(),
        last: true,
    }));
    let (mut tx, mut rx) = tokio::io::duplex(1024 * 1024);
    write_frame(&mut tx, &frame)
        .await
        .expect("the bound-sized manifest encodes");
    let read = read_frame(&mut rx)
        .await
        .expect("it decodes")
        .expect("it stands");
    assert_eq!(read, frame);
    let PeerFrame::Exchange(Message::Transfer(Transfer::Manifest { rows, .. })) = read else {
        panic!("the round trip keeps the frame")
    };
    assert_eq!(rows.len(), MAX_MANIFEST_ROWS);
}

#[tokio::test]
async fn a_manifest_over_the_row_bound_is_refused_both_ways() {
    use tokio::io::AsyncWriteExt;

    let now = whole_second();
    let deployment = Deployment::new(30, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let over = deployment.device(
        &issuer,
        crate::tests::user("over"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (h_tx, mut h_rx) = events();
    let host_node = node(deployment.root_der(), h_tx);
    let host_addr = serve(&host_node, &host);

    let rows = (0..=MAX_MANIFEST_ROWS)
        .map(|i| ManifestRow {
            seq: u64::try_from(i).expect("the count fits a sequence"),
            major: Major::new(1).expect("a real major"),
            origin: None,
            digest: [7; 32],
        })
        .collect::<Vec<_>>();
    let manifest = Message::Transfer(Transfer::Manifest {
        request_id: 7,
        previous: [1; 32],
        rows,
        last: true,
    });

    // The send refuses the frame before it queues.
    let err = host_node
        .send_exchange(&over.identity, manifest.clone())
        .await
        .expect_err("the bound holds");
    assert!(matches!(err, PeerSendError::FrameAboveBounds { .. }));

    // A decoded frame over the bound closes the link with Protocol.
    let mut raw = raw_linked(deployment.root_der(), &over, host_addr).await;
    let frame = PeerFrame::Exchange(manifest);
    let body = rmp_serde::to_vec_named(&frame).expect("the raw body encodes");
    let len = u32::try_from(body.len()).expect("the body is under the ceiling");
    raw.write_all(&len.to_be_bytes())
        .await
        .expect("the length writes");
    raw.write_all(&body).await.expect("the body writes");
    raw.flush().await.expect("the frame flushes");
    let event = await_event(&mut h_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: over.identity.clone(),
            reason: CloseReason::Protocol
        }
    );
    host_node.stop(CloseReason::Closed);
}

/// Send `messages` from `sender` to `to` and see each reach `rx` in send
/// order, naming `from`.
async fn exchange_reaches_in_order(
    sender: &Node,
    from: &DeviceIdentity,
    to: &DeviceIdentity,
    rx: &mut mpsc::UnboundedReceiver<PeerEvent>,
    messages: [Message; 5],
) {
    for message in &messages {
        sender
            .send_exchange(to, message.clone())
            .await
            .expect("the queue takes it");
    }
    for message in messages {
        let event = await_event(rx, Duration::from_secs(10), |event| {
            matches!(event, PeerEvent::Exchange { .. })
        })
        .await;
        assert_eq!(
            event,
            PeerEvent::Exchange {
                peer: from.clone(),
                message
            }
        );
    }
}

#[tokio::test]
async fn linked_nodes_deliver_each_exchange_message_in_order_naming_the_sender() {
    let now = whole_second();
    let deployment = Deployment::new(29, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alice = deployment.device(
        &issuer,
        crate::tests::user("alice"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let bob = deployment.device(
        &issuer,
        crate::tests::user("bob"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);

    let addr = serve(&b, &bob);
    let _ = serve(&a, &alice);
    let peer = a.link(addr).await.expect("the link completes");
    assert_eq!(peer, bob.identity);
    assert_eq!(next_events(&mut a_rx, 1).await, vec![linked_event(&bob)]);
    assert_eq!(next_events(&mut b_rx, 1).await, vec![linked_event(&alice)]);

    exchange_reaches_in_order(
        &a,
        &alice.identity,
        &bob.identity,
        &mut b_rx,
        exchange_messages(7),
    )
    .await;
    exchange_reaches_in_order(
        &b,
        &bob.identity,
        &alice.identity,
        &mut a_rx,
        exchange_messages(8),
    )
    .await;

    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

#[tokio::test]
async fn a_send_to_an_unlinked_peer_is_refused() {
    let now = whole_second();
    let deployment = Deployment::new(28, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alice = deployment.device(
        &issuer,
        crate::tests::user("alice"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let bob = deployment.device(
        &issuer,
        crate::tests::user("bob"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, _b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let message = exchange_messages(1)[1].clone();

    // No link to bob, so the send is refused with the message handed back.
    let err = a
        .send_exchange(&bob.identity, message.clone())
        .await
        .expect_err("no link stands");
    assert!(
        matches!(err, PeerSendError::Unlinked { message: m } if m == message),
        "the message comes back to its sender"
    );

    // Once the linked link falls, the send is refused the same way.
    let addr = serve(&b, &bob);
    let _ = serve(&a, &alice);
    let peer = a.link(addr).await.expect("the link completes");
    assert_eq!(peer, bob.identity);
    let _ = next_events(&mut a_rx, 1).await;
    b.stop(CloseReason::Closed);
    let event = await_event(&mut a_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: bob.identity.clone(),
            reason: CloseReason::Closed
        }
    );
    let err = a
        .send_exchange(&bob.identity, message)
        .await
        .expect_err("the link fell");
    assert!(matches!(err, PeerSendError::Unlinked { .. }));
    a.stop(CloseReason::Closed);
}

/// A send waiting on a full exchange queue ends in a typed refusal with the
/// frame handed back when the link closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[expect(
    clippy::too_many_lines,
    clippy::await_holding_lock,
    reason = "the held links lock parks the link task, and the scenario is one straight line"
)]
async fn a_sender_blocked_on_a_full_exchange_queue_is_released_when_the_link_closes() {
    let now = whole_second();
    let deployment = Deployment::new(31, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let raw_dev = deployment.device(
        &issuer,
        crate::tests::user("raw"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (h_tx, mut h_rx) = events();
    let host_node = node(deployment.root_der(), h_tx);
    let host_addr = serve(&host_node, &host);

    let mut raw = raw_peer_connect(deployment.root_der(), &raw_dev, host_addr).await;
    let hello = PeerFrame::Hello {
        version: crate::frame::PROTOCOL_VERSION,
        dial: 1,
        numbers: Vec::new(),
    };
    write_frame(&mut raw, &hello)
        .await
        .expect("the hello writes");
    let answer = time::timeout(crate::node::HELLO_TIMEOUT, read_frame(&mut raw))
        .await
        .expect("the host answers within the bound")
        .expect("a frame arrives");
    assert!(matches!(answer, Some(PeerFrame::Hello { .. })));
    let event = await_event(&mut h_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Linked { .. })
    })
    .await;
    assert_eq!(event, linked_event(&raw_dev));

    // The held links lock parks the link task once its List command reaches
    // its lock, and the raw peer stops reading after the list frame crosses.
    let links = host_node.state().links.lock();
    let command = match links.get(&raw_dev.key_id()) {
        Some(SlotState::Live(slot)) => slot.command.clone(),
        _ => panic!("the link is live"),
    };
    let (list, signer) = deployment.issuer_list(&issuer, 1, &[], now);
    let issuer_key = certificate_key_id(&signer).expect("the issuer names a key");
    command
        .send(crate::node::LinkCommand::List {
            list,
            signer,
            issuer: issuer_key,
            number: 1,
        })
        .expect("the command takes");
    let (saw, seen) = tokio::sync::oneshot::channel();
    let raw_task = tokio::spawn(async move {
        let crossed = loop {
            match read_frame(&mut raw).await {
                Ok(Some(PeerFrame::List { .. })) => break true,
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break false,
            }
        };
        let _ = saw.send(crossed);
    });
    assert!(
        seen.await.expect("the raw peer read"),
        "the list frame crossed"
    );

    // The link task is parked on the held lock, so the queue cannot drain.
    for i in 0..EXCHANGE_QUEUE {
        let message = Message::Transfer(Transfer::Request {
            request_id: u64::try_from(i).expect("the queue fits a request id"),
            from: 1,
            to: 1,
            build: (
                Major::new(1).expect("a real major"),
                SchemaVersion::from_hash(vec![1]),
            ),
        });
        host_node
            .send_exchange(&raw_dev.identity, message)
            .await
            .expect("the queue takes it");
    }
    let mut blocked = Box::pin(host_node.send_exchange(
        &raw_dev.identity,
        Message::Transfer(Transfer::Request {
            request_id: 99,
            from: 1,
            to: 1,
            build: (
                Major::new(1).expect("a real major"),
                SchemaVersion::from_hash(vec![1]),
            ),
        }),
    ));
    let waiting = core::future::poll_fn(|cx| {
        core::task::Poll::Ready(core::future::Future::poll(blocked.as_mut(), cx).is_pending())
    })
    .await;
    assert!(waiting, "the send waits on the full queue");
    // The close is queued before the link resumes, so it ends the link before any frame drains.
    command
        .send(crate::node::LinkCommand::Close(CloseReason::Closed))
        .expect("the command takes");
    drop(links);
    let err = blocked.await.expect_err("the link closed while it waited");
    assert!(
        matches!(
            err,
            PeerSendError::LinkClosed { message }
                if matches!(
                    message,
                    Message::Transfer(Transfer::Request {
                        request_id: 99,
                        ..
                    })
                )
        ),
        "the blocked send ends refused, its message handed back"
    );
    let event = await_event(&mut h_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Unlinked { .. })
    })
    .await;
    assert_eq!(
        event,
        PeerEvent::Unlinked {
            peer: raw_dev.identity.clone(),
            reason: CloseReason::Closed
        }
    );
    raw_task.abort();
}

#[tokio::test]
async fn an_exchange_message_before_the_hello_refuses_the_link() {
    let now = whole_second();
    let deployment = Deployment::new(32, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let host = deployment.device(
        &issuer,
        crate::tests::user("host"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let raw_dev = deployment.device(
        &issuer,
        crate::tests::user("raw"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let late = deployment.device(
        &issuer,
        crate::tests::user("late"),
        now,
        DAY,
        [3; 16],
        AttestationLevel::Unproven,
    );

    let (h_tx, mut h_rx) = events();
    let host_node = node(deployment.root_der(), h_tx);
    let host_addr = serve(&host_node, &host);

    // A listener that answers the dial with an exchange message, so the
    // dial reads it where its hello comes.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("a loopback port");
    let addr = listener.local_addr().expect("its address");
    let crls = Arc::new(parking_lot::RwLock::new(Arc::from(
        Vec::<crate::verify::Crl>::new().into_boxed_slice(),
    )));
    let config = crate::node::server_config_for(
        &trust_root(deployment.root_der()),
        Arc::new(SystemClock),
        Some(raw_dev.key_id()),
        crls,
        &raw_dev.identity(),
    );
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("the dial arrives");
        let mut tls = tokio_rustls::TlsAcceptor::from(config)
            .accept(tcp)
            .await
            .expect("the handshake completes");
        let first = read_frame(&mut tls)
            .await
            .expect("the dialer sends its hello")
            .expect("a frame arrives");
        assert!(matches!(first, PeerFrame::Hello { .. }));
        write_frame(
            &mut tls,
            &PeerFrame::Exchange(exchange_messages(1)[2].clone()),
        )
        .await
        .expect("the manifest writes");
        let _ = read_frame(&mut tls).await;
    });
    let err = host_node
        .link(addr)
        .await
        .expect_err("the first frame is not a hello");
    assert!(matches!(err, LinkError::Protocol(_)));
    server.await.expect("the listener task ends");

    // An exchange message before the hello on the inbound side closes the
    // connection, and no link registers.
    let mut raw = raw_peer_connect(deployment.root_der(), &late, host_addr).await;
    write_frame(
        &mut raw,
        &PeerFrame::Exchange(exchange_messages(1)[2].clone()),
    )
    .await
    .expect("the manifest writes");
    let first = time::timeout(crate::node::HELLO_TIMEOUT, read_frame(&mut raw))
        .await
        .expect("the host answers within the bound")
        .expect("a frame arrives");
    assert!(matches!(first, Some(PeerFrame::Hello { .. })));
    let next = read_frame(&mut raw).await.expect("the close reads");
    assert!(
        next.is_none(),
        "the host drops the connection on the misplaced frame"
    );
    no_events(&mut h_rx, Duration::from_millis(500)).await;
    host_node.stop(CloseReason::Closed);
}

/// A linked peer reports the bot list its leaf carries: the wildcard for a
/// person's certificate, the list for a bot's (R77 decision 12).
#[tokio::test]
async fn a_linked_peer_reports_the_bot_list_its_leaf_carries() {
    let now = whole_second();
    let deployment = Deployment::new(77, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device_with_bot_list(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
        "orders:read",
    );
    let (a_tx, _a_rx) = events();
    let (b_tx, _b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let a_addr = serve(&a, &alpha);
    let b_addr = serve(&b, &beta);

    let linked = a.link(b_addr).await.expect("the dial links");
    let links = a.linked();
    let [link] = links.as_slice() else {
        panic!("the node reports the link");
    };
    assert_eq!(link.peer, linked);
    assert_eq!(
        link.bot_list.as_deref(),
        Some("orders:read"),
        "the link reports the peer's list"
    );

    let linked = b.link(a_addr).await.expect("the reverse dial links");
    let links = b.linked();
    let [link] = links.as_slice() else {
        panic!("the node reports the link");
    };
    assert_eq!(link.peer, linked);
    assert_eq!(
        link.bot_list.as_deref(),
        Some(connetto_core::BOT_LIST_WILDCARD),
        "the person's certificate carries the wildcard"
    );
}

/// Both sides of one loopback link report, in their `Linked` event, the
/// peer key their certificate proved, matching the peer's own
/// `SubjectPublicKeyInfo` (R77).
#[tokio::test]
async fn a_link_up_reports_the_peer_key_its_certificate_proved() {
    let now = whole_second();
    let deployment = Deployment::new(78, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );

    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let addr = serve(&b, &beta);
    let _ = serve(&a, &alpha);
    let _ = a.link(addr).await.expect("the dial links");

    // The dialer sees the key the listener's certificate proved.
    let event = await_event(&mut a_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Linked { .. })
    })
    .await;
    assert_eq!(
        event,
        linked_event(&beta),
        "the dialer sees the listener's key"
    );

    // The listener sees the key the dialer's certificate proved.
    let event = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Linked { .. })
    })
    .await;
    assert_eq!(
        event,
        linked_event(&alpha),
        "the listener sees the dialer's key"
    );
    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

/// Closing one peer's link ends it on both sides with the reason named,
/// while the node keeps serving.
#[tokio::test]
async fn closing_one_peer_ends_its_link_on_both_sides() {
    let now = whole_second();
    let deployment = Deployment::new(79, now);
    let issuer = deployment.add_issuer(now, [1; 16]);
    let alpha = deployment.device(
        &issuer,
        crate::tests::user("alpha"),
        now,
        DAY,
        [1; 16],
        AttestationLevel::Unproven,
    );
    let beta = deployment.device(
        &issuer,
        crate::tests::user("beta"),
        now,
        DAY,
        [2; 16],
        AttestationLevel::Unproven,
    );
    let (a_tx, mut a_rx) = events();
    let (b_tx, mut b_rx) = events();
    let a = node(deployment.root_der(), a_tx);
    let b = node(deployment.root_der(), b_tx);
    let addr = serve(&b, &beta);
    let _ = serve(&a, &alpha);
    let linked = a.link(addr).await.expect("the dial links");
    let _ = await_event(&mut b_rx, Duration::from_secs(10), |event| {
        matches!(event, PeerEvent::Linked { .. })
    })
    .await;

    a.close(&linked, CloseReason::Closed);
    let closed = |event: &PeerEvent| {
        matches!(
            event,
            PeerEvent::Unlinked {
                reason: CloseReason::Closed,
                ..
            }
        )
    };
    let _ = await_event(&mut a_rx, Duration::from_secs(10), closed).await;
    let _ = await_event(&mut b_rx, Duration::from_secs(10), closed).await;
    assert!(a.linked().is_empty(), "the closing side keeps no link");
    assert!(a.local_addr().is_some(), "the node still serves");

    a.stop(CloseReason::Closed);
    b.stop(CloseReason::Closed);
}

/// The `Linked` event the node reports when `peer` comes up, the key its
/// certificate proved and the list it carries.
pub(crate) fn linked_event(peer: &Peer) -> PeerEvent {
    PeerEvent::Linked {
        peer: peer.identity.clone(),
        link: 0,
        public_key: peer.public_key_info(),
        bot_list: Some(peer.bot_list.clone()),
        expires_at: peer.not_after(),
    }
}

/// The report a replaced link to `peer` raises, carrying what the new link
/// proved.
pub(crate) fn link_replaced_event(peer: &Peer) -> PeerEvent {
    PeerEvent::LinkReplaced {
        peer: peer.identity.clone(),
        link: 0,
        public_key: peer.public_key_info(),
        bot_list: Some(peer.bot_list.clone()),
        expires_at: peer.not_after(),
    }
}

/// The peers a link read names, without their addresses.
fn peers(links: Vec<crate::PeerLink>) -> Vec<DeviceIdentity> {
    links.into_iter().map(|link| link.peer).collect()
}
