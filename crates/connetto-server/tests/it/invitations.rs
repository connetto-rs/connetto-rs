//! An invitation accepted as a synced write on connetto-schema's core, each
//! person signed in through the mock provider and bound to the email the login
//! verified.

use std::collections::HashSet;

use connetto_client::{ClientEvent, Lifetime};
use connetto_core::PROTOCOL_VERSION;
use connetto_core::messages::{
    BulkMessage, ControlMessage, Grant, Handshake, MutationHeader, MutationPatch,
    MutationRejectReason,
};
use connetto_core::traits::Transport as _;
use connetto_server::WebSocketTransport;
use connetto_test_harness::invitations::{
    BOUND, Device, InvitationServer, Invitations, Login, Memberships, reads,
};
use connetto_test_harness::server_fixture::{PG_SERIAL, served_major};
use connetto_test_harness::{Fixture, isolated_session_keyring};
use tokio::net::TcpStream;
use tokio::sync::broadcast;

use super::lifecycle::next_control;

/// The frame the server settles `login`'s upload of `changeset` with, sent as
/// the first write of a session that skips any replica's judgement.
async fn upload(server: &InvitationServer, login: &Login, changeset: &[u8]) -> ControlMessage {
    let socket = TcpStream::connect(server.address()).await.expect("connect");
    let mut client =
        WebSocketTransport::connect(&format!("ws://{}/sync", server.address()), socket)
            .await
            .expect("websocket");
    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "invitation-proof")
                .with_major(served_major())
                .with_grant(Grant::new(&login.access_token)),
        ))
        .await
        .expect("handshake");
    assert!(matches!(
        next_control(&mut client).await,
        ControlMessage::Challenge(_)
    ));
    assert!(matches!(
        next_control(&mut client).await,
        ControlMessage::HandshakeAck(_)
    ));
    client
        .send_control(ControlMessage::MutationHeader(MutationHeader::new(1, 1)))
        .await
        .expect("send the mutation header");
    client
        .send_bulk(BulkMessage::MutationPatch(MutationPatch::new(
            1,
            zstd::encode_all(changeset, 3).expect("compress"),
        )))
        .await
        .expect("send the mutation patch");
    next_control(&mut client).await
}

fn assert_refused(settled: &ControlMessage) {
    assert!(
        matches!(
            settled,
            ControlMessage::MutationReject(reject)
                if reject.reason == MutationRejectReason::Unauthorized
        ),
        "{settled:?}"
    );
}

/// `rows` ordered as a replica orders them by their leading id.
fn ordered<R>(mut rows: Vec<R>, id: impl Fn(&R) -> rosetta_uuid::Uuid) -> Vec<R> {
    rows.sort_by_key(|row| *id(row).as_bytes());
    rows
}

/// The admin founds an organization and invites the invitee from the admin's
/// own client, the invitee's replica admits the membership naming the
/// invitation, the server applies the upload bound to the invitee's email,
/// core's trigger marks the invitation accepted, and both replicas hold the
/// accepted invitation and the membership.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invitee_accepts_as_a_synced_write() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let server = InvitationServer::start(&fixture).await;
    let admin = server.sign_in("a").await;
    let invitee = server.sign_in("b").await;
    assert_eq!(invitee.verified_email.as_deref(), Some("b@example.test"));
    let admin_id = admin.user_id;
    let mut admin = server.organizer(admin).await;
    let organization = admin.found().await;
    let pending = admin.invite(organization, "b@example.test").await;
    let mut issued = admin.device().follow(Invitations, Lifetime::Element).await;
    let mut members = admin.device().follow(Memberships, Lifetime::Element).await;

    let invitee_id = invitee.user_id;
    let mut device = server.connect(invitee).await;
    let mut invitations = device.follow(Invitations, Lifetime::Element).await;
    reads(
        &mut invitations,
        &[(pending.id, "b@example.test".to_owned(), None)],
    )
    .await;
    device
        .accept(pending, invitee_id)
        .await
        .expect("the replica admits the acceptance");
    let settled = device.settled().await;
    assert!(settled.is_none(), "{settled:?}");
    assert_eq!(pending.accepted_by(&fixture).await, Some(invitee_id));
    let accepted = [(pending.id, "b@example.test".to_owned(), Some(invitee_id))];
    reads(&mut invitations, &accepted).await;
    reads(&mut issued, &accepted).await;
    reads(
        &mut members,
        &ordered(
            vec![(admin_id, None), (invitee_id, Some(pending.id))],
            |(user, _)| *user,
        ),
    )
    .await;
    drop((invitations, issued, members));
    device.close().await;
    admin.close().await;
    server.stop().await;
}

/// Another signed-in person uploading the same membership is refused by the
/// server, and the invitation stays open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_email_cannot_accept() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let server = InvitationServer::start(&fixture).await;
    let admin = server.sign_in("a").await;
    let other = server.sign_in("c").await;
    assert_eq!(other.verified_email.as_deref(), Some("c@example.test"));
    let mut admin = server.organizer(admin).await;
    let organization = admin.found().await;
    let pending = admin.invite(organization, "b@example.test").await;

    assert_refused(
        &upload(
            &server,
            &other,
            &pending.acceptance_changeset(&other.user_id),
        )
        .await,
    );
    assert_eq!(pending.accepted_by(&fixture).await, None);
    admin.close().await;
    server.stop().await;
}

/// A login whose provider gave no email sees only the invitations of the
/// organization it administers, and its upload of another's acceptance is
/// refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_login_without_email_sees_no_invitation() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let server = InvitationServer::start(&fixture).await;
    let admin = server.sign_in("a").await;
    let emailless = server.sign_in_without_email("d").await;
    assert_eq!(emailless.verified_email, None);
    let mut admin = server.organizer(admin).await;
    let organization = admin.found().await;
    let pending = admin.invite(organization, "b@example.test").await;

    assert_refused(
        &upload(
            &server,
            &emailless,
            &pending.acceptance_changeset(&emailless.user_id),
        )
        .await,
    );
    let mut emailless = server.organizer(emailless).await;
    let organization = emailless.found().await;
    let own = emailless.invite(organization, "e@example.test").await;
    let mut invitations = emailless
        .device()
        .follow(Invitations, Lifetime::Element)
        .await;
    reads(
        &mut invitations,
        &[(own.id, "e@example.test".to_owned(), None)],
    )
    .await;
    assert_eq!(pending.accepted_by(&fixture).await, None);
    drop(invitations);
    emailless.close().await;
    admin.close().await;
    server.stop().await;
}

/// An invitation the admin issues from the admin's client after the invitee
/// subscribed reaches the invitee's replica through the live subscription.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_invitee_receives_the_invitation_live() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let server = InvitationServer::start(&fixture).await;
    let admin = server.sign_in("a").await;
    let invitee = server.sign_in("b").await;
    let mut admin = server.organizer(admin).await;
    let organization = admin.found().await;
    let first = admin.invite(organization, "b@example.test").await;

    let device = server.connect(invitee).await;
    let mut invitations = device.follow(Invitations, Lifetime::Element).await;
    reads(
        &mut invitations,
        &[(first.id, "b@example.test".to_owned(), None)],
    )
    .await;
    let second = admin.invite(organization, "b@example.test").await;
    reads(
        &mut invitations,
        &ordered(
            vec![
                (first.id, "b@example.test".to_owned(), None),
                (second.id, "b@example.test".to_owned(), None),
            ],
            |(id, _, _)| *id,
        ),
    )
    .await;
    drop(invitations);
    device.close().await;
    admin.close().await;
    server.stop().await;
}

/// How many grants the replica of `device` shows.
async fn held_grants(device: &Device) -> i64 {
    device
        .client()
        .with_conn(|connection| {
            diesel::RunQueryDsl::get_result(
                diesel::QueryDsl::count(connetto_schema::user_grants::table),
                connection.conn(),
            )
        })
        .await
        .expect("the replica is open")
        .expect("the replica counts its grants")
}

/// The founder's admin grant stays on the replica while the snapshots of a
/// query followed right after the founding apply, so the replica's policies
/// keep admitting the founder's writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_founders_grant_stays_while_a_new_query_snapshots() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let server = InvitationServer::start(&fixture).await;
    let admin = server.sign_in("a").await;
    let admin_id = admin.user_id;
    let mut admin = server.organizer(admin).await;
    admin.found().await;
    assert_eq!(held_grants(admin.device()).await, 1);

    let mut events = admin.device().client().events();
    let members = admin.device().follow(Memberships, Lifetime::Element).await;
    let expected = [(admin_id, None)];
    let mut snapshotting = HashSet::new();
    let mut began = false;
    let deadline = tokio::time::Instant::now() + BOUND;
    while !began || !snapshotting.is_empty() || members.rows() != expected {
        let event = match tokio::time::timeout_at(deadline, events.recv())
            .await
            .unwrap_or_else(|_| panic!("the follow's snapshots end, {snapshotting:?} open"))
        {
            Ok(event) => event,
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => panic!("the client ended"),
        };
        match &event {
            ClientEvent::SnapshotBegin { sub_id } => {
                began = true;
                snapshotting.insert(sub_id.clone());
            }
            ClientEvent::SnapshotEnd { sub_id } => {
                snapshotting.remove(sub_id);
            }
            _ => {}
        }
        assert_eq!(
            held_grants(admin.device()).await,
            1,
            "the grant is gone after {event:?}"
        );
    }
    drop(members);
    admin.close().await;
    server.stop().await;
}
