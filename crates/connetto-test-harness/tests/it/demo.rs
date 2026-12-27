//! The demo deployment the harness proofs run against: the bundle the builds
//! present, the two-account sign-ins, the signed-in build with its peer
//! listener, and the bounded waits on the replica's rows and events.
//!
//! The proofs drive two signed-in accounts, alice and bob, of the demo in
//! `examples/deployment`, whose note rows a team's membership rows settle.

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

use connetto_client::{
    ClientEvent, KeyValue, KeyringAuth, Lifetime, LiveQuery, LiveSpec, NativeClient,
    NativeTransport, SyncSchema, Watchable, provisional::ProvisionalRow,
};
use connetto_core::device_cert::DeviceCertificate;
use connetto_core::messages::MutationRejectReason;
use connetto_core::traits::{MaybeSend, Transport};
use connetto_test_harness::native_client;
use connetto_test_harness::stack::DEMO_DEPLOYMENT;
use diesel::prelude::*;

/// The provider name the server binary registers the containerised identity
/// provider under.
pub const PROVIDER: &str = "dev_idp";
/// The keyring services the two accounts sign in under, one per account.
pub const APP_ALICE: &str = "r77-peer-exchange-alice";
pub const APP_BOB: &str = "r77-peer-exchange-bob";
/// The longest any bounded wait in a scenario runs.
pub const BOUND: Duration = Duration::from_secs(60);
/// The instant the orders rows name, arbitrary since the proofs do not read
/// it back.
pub const ORDER_INSTANT: jiff::Timestamp = jiff::Timestamp::UNIX_EPOCH;

diesel::table! {
    /// The team's note rows, the view the client writes through and reads
    /// back, the same name Postgres serves.
    team_notes (id) {
        /// Primary key the replica mints when the insert omits it.
        id -> Binary,
        /// The team's namespace.
        team_namespace_id -> rosetta_uuid::sql_types::Uuid,
        /// The team the note settles against.
        team_id -> rosetta_uuid::sql_types::Uuid,
        /// Who wrote the note.
        author_id -> rosetta_uuid::sql_types::Uuid,
        /// The note's body.
        body -> Text,
    }
}

diesel::table! {
    /// The order rows, the view the client writes through and reads back.
    orders (id) {
        /// Primary key the replica mints when the insert omits it.
        id -> Binary,
        /// Who the order belongs to.
        owner_id -> Binary,
        /// Item count.
        quantity -> BigInt,
        /// When the order was written, the replica's canonical UTC text.
        created_at -> rosetta_utc::diesel_impls::TimestampUTC,
    }
}

diesel::table! {
    /// The team's membership rows, synced to every replica of the demo.
    team_members (organization_namespace_id, organization_id, team_namespace_id, team_id, user_id) {
        team_namespace_id -> rosetta_uuid::sql_types::Uuid,
        team_id -> rosetta_uuid::sql_types::Uuid,
        organization_namespace_id -> rosetta_uuid::sql_types::Uuid,
        organization_id -> rosetta_uuid::sql_types::Uuid,
        user_id -> rosetta_uuid::sql_types::Uuid,
    }
}

/// The shared demo team namespace.
pub fn team_namespace() -> rosetta_uuid::Uuid {
    connetto_test_harness::ids::user("demo-organization-namespace")
}

/// The deterministic id of a team label.
pub fn team_id(label: &str) -> rosetta_uuid::Uuid {
    connetto_test_harness::ids::user(label)
}

/// The label of a team used by these scenarios.
pub fn team_label(id: rosetta_uuid::Uuid) -> String {
    ["T1", "T2", "T3"]
        .into_iter()
        .find(|label| team_id(label) == id)
        .expect("a scenario team")
        .to_owned()
}

/// The bundle the builds present.
pub fn bundle() -> SyncSchema {
    let artifact = DEMO_DEPLOYMENT
        .read_artifact()
        .expect("the demo's artifact");
    SyncSchema::new(artifact.bundle().clone())
}

/// A fresh-login keyring sign-in as `subject`, the services named by `app_id`.
pub fn fresh_login(base: &str, app_id: &str, subject: &str) -> KeyringAuth {
    native_client::fresh_login(base, PROVIDER, app_id, subject)
}

/// The silent sign-back-in the reconnect phases use.
pub fn last_used(base: &str, app_id: &str) -> KeyringAuth {
    native_client::last_used(base, PROVIDER, app_id)
}

/// A signed-in build over `addr`, the sign-in it names, the data directory
/// it keeps and the deployment root it verifies device certificates against,
/// with the peer link on `peer_listener` and the auto-link off, connected.
pub async fn connect_client(
    addr: SocketAddr,
    sign_in: KeyringAuth,
    dir: &Path,
    root: &[u8],
    peer_listener: SocketAddr,
) -> NativeClient<NativeTransport> {
    connect_client_with_events(addr, sign_in, dir, root, peer_listener)
        .await
        .0
}

/// Subscribes to client events before starting the pump.
pub async fn connect_client_with_events(
    addr: SocketAddr,
    sign_in: KeyringAuth,
    dir: &Path,
    root: &[u8],
    peer_listener: SocketAddr,
) -> (
    NativeClient<NativeTransport>,
    tokio::sync::broadcast::Receiver<ClientEvent>,
) {
    let (client, pump) = native_client::signed_in(
        format!("ws://{addr}/sync"),
        bundle(),
        sign_in,
        dir,
        vec![root.to_owned()],
    )
    .with_peer_listener(peer_listener)
    .with_peer_autolink(false)
    .connect_with_pump()
    .await
    .expect("connects");
    let events = client.client().events();
    tokio::spawn(pump);
    (client, events)
}

/// Connects a durable client with the given content piece.
pub async fn connect_client_with_content<C: connetto_client::AttachContent<NativeTransport>>(
    addr: SocketAddr,
    sign_in: KeyringAuth,
    dir: &Path,
    root: &[u8],
    peer_listener: SocketAddr,
    content: C,
) -> NativeClient<NativeTransport, C::Handle> {
    connetto_client::NativeClientBuilder::new(format!("ws://{addr}/sync"), bundle())
        .with_content(content)
        .signed_in(sign_in)
        .durable(dir)
        .with_deployment_roots(vec![root.to_owned()])
        .with_peer_listener(peer_listener)
        .with_peer_autolink(false)
        .connect()
        .await
        .expect("connects with content")
}

/// Connect, declare the watches, and close, remembering the subscriptions in
/// the durable store. The next build of the same replica re-announces them on
/// its attach, so the server resnapshots the tables then, on the handshake.
pub async fn prime_watches(
    addr: SocketAddr,
    sign_in: KeyringAuth,
    dir: &Path,
    root: &[u8],
    peer_listener: SocketAddr,
) {
    let client = connect_client(addr, sign_in, dir, root, peer_listener).await;
    let _watches = watch_tables(&client).await;
    client.close().await;
}

/// Await an event matching `is` within `deadline`, skipping every other event.
pub async fn next_event(
    events: &mut tokio::sync::broadcast::Receiver<ClientEvent>,
    deadline: Duration,
    is: impl Fn(&ClientEvent) -> bool,
) -> Option<ClientEvent> {
    native_client::next_event(events, deadline, is).await
}

/// Poll `device_certificate` until it holds a certificate, bounded by
/// `deadline`.
pub async fn wait_for_certificate<C>(
    client: &NativeClient<NativeTransport, C>,
    deadline: Duration,
) -> Option<DeviceCertificate> {
    native_client::wait_for_certificate(client, deadline).await
}

/// Poll the device's peer listener until it answers, bounded by `deadline`.
pub async fn wait_peer_address<C>(
    client: &NativeClient<NativeTransport, C>,
    deadline: Duration,
) -> Option<SocketAddr> {
    let until = Instant::now() + deadline;
    while Instant::now() < until {
        if let Some(addr) = client.peer_address() {
            return Some(addr);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    None
}

/// The replica's `team_notes` bodies in order, the view answering the read.
pub async fn note_bodies<C>(client: &NativeClient<NativeTransport, C>) -> Vec<String> {
    client
        .client()
        .with_conn(|conn| {
            team_notes::table
                .select(team_notes::body)
                .order(team_notes::body.asc())
                .load(conn.conn())
                .expect("read the notes")
        })
        .await
        .expect("the read runs")
}

/// The replica's orders owners in order, the view answering the read.
pub async fn orders_owners<C>(client: &NativeClient<NativeTransport, C>) -> Vec<String> {
    let owners: Vec<Vec<u8>> = client
        .client()
        .with_conn(|conn| {
            orders::table
                .select(orders::owner_id)
                .order(orders::owner_id.asc())
                .load(conn.conn())
                .expect("read the orders")
        })
        .await
        .expect("the read runs");
    owners.iter().map(|owner| uuid_text(owner)).collect()
}

/// The canonical text of a user id the replica holds as its 16 bytes.
pub fn uuid_text(bytes: &[u8]) -> String {
    let bytes: [u8; 16] = bytes.try_into().expect("a user id is 16 bytes");
    rosetta_uuid::Uuid::from(bytes).to_string()
}

/// The 16 bytes the replica holds for the user id `text`.
pub fn uuid_bytes(text: &str) -> Vec<u8> {
    let id: rosetta_uuid::Uuid = text.parse().expect("a canonical user id");
    <[u8; 16]>::from(id).to_vec()
}

/// The replica's membership rows in order.
pub async fn roster<C>(client: &NativeClient<NativeTransport, C>) -> Vec<(String, String)> {
    let rows: Vec<(rosetta_uuid::Uuid, rosetta_uuid::Uuid)> = client
        .client()
        .with_conn(|conn| {
            team_members::table
                .filter(team_members::team_namespace_id.eq(team_namespace()))
                .select((team_members::team_id, team_members::user_id))
                .order((team_members::team_id.asc(), team_members::user_id.asc()))
                .load(conn.conn())
                .expect("read the roster")
        })
        .await
        .expect("the read runs");
    let mut rows: Vec<_> = rows
        .into_iter()
        .map(|(team, member)| (team_label(team), member.to_string()))
        .collect();
    rows.sort();
    rows
}

/// The live handles one replica holds for the roster and the notes, kept
/// alive so the subscriptions stay declared while the handles are held.
#[expect(
    dead_code,
    reason = "the fields are the live handles, held to keep the subscriptions declared"
)]
pub struct Watches {
    roster: LiveQuery<(rosetta_uuid::Uuid, rosetta_uuid::Uuid)>,
    notes: LiveQuery<(rosetta_uuid::Uuid, rosetta_uuid::Uuid, String)>,
}

/// The team's membership rows in key order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Roster;

impl LiveSpec for Roster {
    const NAME: &'static str = "roster";
    type Row = (rosetta_uuid::Uuid, rosetta_uuid::Uuid);
    type Handle = LiveQuery<Self::Row>;

    fn query<T>(&self) -> impl Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        team_members::table
            .filter(team_members::team_namespace_id.eq(team_namespace()))
            .select((team_members::team_id, team_members::user_id))
            .order((team_members::team_id.asc(), team_members::user_id.asc()))
    }
}

/// The team's notes in body order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Notes;

impl LiveSpec for Notes {
    const NAME: &'static str = "notes";
    type Row = (rosetta_uuid::Uuid, rosetta_uuid::Uuid, String);
    type Handle = LiveQuery<Self::Row>;

    fn query<T>(&self) -> impl Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        team_notes::table
            .select((team_notes::team_id, team_notes::author_id, team_notes::body))
            .order(team_notes::body.asc())
    }
}

/// Order quantities in owner order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct OrdersByOwner;

impl LiveSpec for OrdersByOwner {
    const NAME: &'static str = "orders_by_owner";
    type Row = (Vec<u8>, i64);
    type Handle = LiveQuery<Self::Row>;

    fn query<T>(&self) -> impl Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        orders::table
            .select((orders::owner_id, orders::quantity))
            .order(orders::owner_id.asc())
    }
}

/// Photo content identities and availability.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PhotoStates;

impl LiveSpec for PhotoStates {
    const NAME: &'static str = "photo_states";
    type Row = (Vec<u8>, Option<String>);
    type Handle = LiveQuery<Self::Row>;

    fn query<T>(&self) -> impl Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        use crate::peer_media::photos;
        photos::table.select((photos::content_id, photos::content_state))
    }
}

/// Waits until `query` holds a row `wanted` accepts, failing with the
/// server's refusal when it refuses the subscription instead.
async fn until_row<R: Clone>(query: &mut LiveQuery<R>, what: &str, wanted: impl Fn(&R) -> bool) {
    tokio::time::timeout(BOUND, async {
        while !query.rows().iter().any(&wanted) {
            if let Err(refusal) = query.changed().await {
                panic!("the {what} subscription was refused: {refusal}");
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the {what} row never arrived within {BOUND:?}"));
}

/// Holds the roster and notes subscriptions on the client's shared session.
pub async fn watch_tables<C>(client: &NativeClient<NativeTransport, C>) -> Watches {
    let owner: rosetta_uuid::Uuid = wait_session(client)
        .await
        .parse()
        .expect("the session names a user id");
    let mut accounts = client
        .client()
        .live(connetto_demo_support::PhotoAccounts, Lifetime::App)
        .await
        .expect("photo accounts follow");
    until_row(&mut accounts, "photo account", |account| account.0 == owner).await;
    let namespace = accounts
        .rows()
        .iter()
        .find(|account| account.0 == owner)
        .map(|account| account.1)
        .expect("the account row");
    let mut projects = client
        .client()
        .live(connetto_demo_support::PhotoProjects, Lifetime::App)
        .await
        .expect("photo projects follow");
    until_row(&mut projects, "photo project", |project| {
        project.0 == namespace && project.1 == owner
    })
    .await;
    until_row(&mut projects, "team photo project", |project| {
        project.0 == team_namespace() && project.1 == team_id(crate::peer_media::TEAM)
    })
    .await;
    let roster = client
        .client()
        .live(Roster, Lifetime::Element)
        .await
        .expect("the roster follows");
    let notes = client
        .client()
        .live(Notes, Lifetime::Element)
        .await
        .expect("the notes follow");
    Watches { roster, notes }
}

/// Poll the replica's membership rows until they hold exactly `expected`,
/// in any order, bounded by `deadline`.
pub async fn wait_roster<C>(
    client: &NativeClient<NativeTransport, C>,
    expected: &[(String, String)],
) -> bool {
    let mut expected = expected.to_vec();
    expected.sort();
    let until = Instant::now() + BOUND;
    loop {
        let rows = roster(client).await;
        if rows == expected || Instant::now() >= until {
            return rows == expected;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Poll `unsynced` until it holds nothing, bounded by `BOUND`.
pub async fn wait_unsynced_empty<C>(client: &NativeClient<NativeTransport, C>) -> bool {
    native_client::wait_unsynced_empty(client, BOUND).await
}

/// Alice's note of `team` with `body`.
pub async fn write_note<C>(
    client: &NativeClient<NativeTransport, C>,
    team: &str,
    author: &str,
    body: &str,
) {
    client
        .client()
        .with_conn(|conn| {
            diesel::insert_into(team_notes::table)
                .values((
                    team_notes::team_namespace_id.eq(team_namespace()),
                    team_notes::team_id.eq(team_id(team)),
                    team_notes::author_id
                        .eq(author.parse::<rosetta_uuid::Uuid>().expect("author UUID")),
                    team_notes::body.eq(body),
                ))
                .execute(conn.conn())
                .expect("the note is captured")
        })
        .await
        .expect("the write is captured");
}

pub async fn read_note_id<C>(
    client: &NativeClient<NativeTransport, C>,
    team: &str,
    body: &str,
) -> Vec<u8> {
    client
        .client()
        .with_conn(|conn| {
            team_notes::table
                .select(team_notes::id)
                .filter(team_notes::team_namespace_id.eq(team_namespace()))
                .filter(team_notes::team_id.eq(team_id(team)))
                .filter(team_notes::body.eq(body))
                .first(conn.conn())
                .expect("the note is read")
        })
        .await
        .expect("the read runs")
}

/// The provisional record of the note with the id its write minted, keyed
/// exactly as the later confirmations and retractions spell it.
pub fn key_of(rows: &[ProvisionalRow], note_id: &[u8]) -> Vec<KeyValue> {
    rows.iter()
        .find(|row| row.key == vec![KeyValue::Blob(note_id.to_owned())])
        .map(|row| row.key.clone())
        .expect("the note's provisional record holds its id as the key")
}

/// Await one apply event per record of `author` on the receiver's stream,
/// bounded by `BOUND`, and assert the app heard every one of them.
pub async fn hear_applies(
    events: &mut tokio::sync::broadcast::Receiver<ClientEvent>,
    rows: &[ProvisionalRow],
    author: &[u8],
) {
    let mut expected: Vec<i64> = rows.iter().map(|row| row.seq).collect();
    expected.sort_unstable();
    expected.dedup();
    let mut heard: Vec<i64> = Vec::new();
    let heard_deadline = Instant::now() + BOUND;
    while heard.len() < expected.len() && Instant::now() < heard_deadline {
        if let Some(ClientEvent::ProvisionalApplied { seq, .. }) =
            next_event(events, Duration::from_millis(200), |event| {
                matches!(
                    event,
                    ClientEvent::ProvisionalApplied {
                        author: event_author, ..
                    } if *event_author == author
                )
            })
            .await
        {
            heard.push(seq);
        }
    }
    heard.sort_unstable();
    assert_eq!(heard, expected, "bob's app hears every apply while offline");
}

/// The server's refusal of the removed team's note on alice's stream, the
/// refusal naming the note, her queue settling and the note rolled back on
/// her replica behind it.
pub async fn expect_removed_note_refusal<C>(
    events: &mut tokio::sync::broadcast::Receiver<ClientEvent>,
    alice: &NativeClient<NativeTransport, C>,
    remaining: &[(String, String)],
    bodies: &[String],
) {
    let rejected = next_event(events, BOUND, |event| {
        matches!(event, ClientEvent::MutationRejected { .. })
    })
    .await
    .expect("the server refuses the removed team's note");
    if let ClientEvent::MutationRejected {
        reason,
        rows: refused,
        ..
    } = &rejected
    {
        assert!(
            matches!(reason, MutationRejectReason::Unauthorized),
            "the removal lands as an unauthorized refusal, the server spelled {reason:?}"
        );
        assert_eq!(
            refused
                .iter()
                .map(|row| row.table.clone())
                .collect::<Vec<_>>(),
            vec!["team_notes".to_owned()],
            "the refusal names the refused note"
        );
    }
    assert!(
        wait_unsynced_empty(alice).await,
        "alice's queue settles behind the applies and the refusal"
    );
    assert_eq!(
        note_bodies(alice).await,
        bodies,
        "alice rolled the refused note back on her own replica"
    );
    assert!(
        wait_roster(alice, remaining).await,
        "alice's snapshot dropped the removed row"
    );
}

/// Alice's one-line order of `quantity` items, owned by her server-minted id.
pub async fn write_order<C>(client: &NativeClient<NativeTransport, C>, owner: &str, quantity: i64) {
    client
        .client()
        .with_conn(|conn| {
            diesel::insert_into(orders::table)
                .values((
                    orders::owner_id.eq(uuid_bytes(owner)),
                    orders::quantity.eq(quantity),
                    orders::created_at.eq(rosetta_utc::TimestampUTC::from(ORDER_INSTANT)),
                ))
                .execute(conn.conn())
                .expect("the order is captured")
        })
        .await
        .expect("the write is captured");
}

/// The sign-in's user id, polled until the session records it, bounded by
/// `deadline`.
pub async fn wait_session<C>(client: &NativeClient<NativeTransport, C>) -> String {
    let until = Instant::now() + BOUND;
    loop {
        if let Some(session) = client.session() {
            return session.user_id().to_string();
        }
        assert!(
            Instant::now() < until,
            "the sign-in never records its session"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Insert the two teams and the two-account roster the membership rows hold,
/// under the server-minted ids the policies compare.
pub async fn seed_roster(fixture: &connetto_test_harness::Fixture, alice: &str, bob: &str) {
    let mut connection = fixture.admin().get().await.expect("admin connection");
    diesel_async::RunQueryDsl::execute(
        diesel::delete(team_members::table)
            .filter(team_members::team_namespace_id.eq(team_namespace())),
        &mut *connection,
    )
    .await
    .expect("clear the seeded roster");
    drop(connection);
    let members = [
        alice.parse().expect("alice UUID"),
        bob.parse().expect("bob UUID"),
    ];
    for team in ["T1", "T2"] {
        connetto_test_harness::demo::seed_team_members(fixture.admin_url(), team, &members)
            .await
            .expect("seed the roster");
    }
}
