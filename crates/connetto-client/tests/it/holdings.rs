//! R11 Part B: each server frame and each subscription change leaves the
//! replica's row holdings as the state table in the Part B record says.
//!
//! A fake server hand-feeds every frame, and each test reads
//! `_connetto_holding` straight off the replica after the event it names.

use std::collections::BTreeSet;

use connetto_client::{
    ClientBuilder, ClientError, ClientEvent, ConnettoClient, ConnettoConnection, Lifetime,
    LiveQuery, SyncTuning,
};
use connetto_core::Cursor;
use connetto_core::messages::{
    BulkMessage, ControlMessage, FullResyncReason, FullResyncRequired, Handshake, HandshakeAck,
    LivePatch, MembershipClosed, MembershipOpened, MutationApplied, MutationReject,
    MutationRejectReason, Pong, RateLimited, SnapshotBegin, SnapshotEnd, SnapshotPatch,
    SubscriptionSpec, TabDeclare, TabDeclareOutcome, WriterGrant,
};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_server::{LoopbackTransport, loopback};
use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use sqlite_diff_rs::{
    DiffOps, Indirect, Insert, PatchDelete, PatchSet, PatchsetFormat, SimpleTable, Update, Value,
};

const DDL: &str = "CREATE TABLE orders (id INTEGER PRIMARY KEY, quantity INTEGER); \
    CREATE TABLE crew_members (id INTEGER PRIMARY KEY, order_id INTEGER); \
    CREATE TABLE reals (id REAL PRIMARY KEY, label TEXT);";
pub(super) const ORDERS: &str = "SELECT * FROM orders WHERE quantity > 0";
pub(super) const TERM: &str =
    "SELECT * FROM orders WHERE id IN (SELECT order_id FROM crew_members WHERE id > 0)";
pub(super) const CREW: &str = "SELECT * FROM crew_members";
pub(super) const LABEL: &str = "connetto-membership:crew_members";
const REFUSE_RELEASE: &str = "CREATE TRIGGER refuse_release BEFORE DELETE ON _connetto_holding \
     BEGIN SELECT RAISE(ABORT, 'the release is refused'); END";

diesel::table! {
    /// The synced table most tests hold rows of.
    orders (id) {
        /// Primary key.
        id -> BigInt,
        /// A column a filter reads.
        quantity -> BigInt,
    }
}

diesel::table! {
    /// The membership table a term over `orders` reads.
    crew_members (id) {
        /// Primary key.
        id -> BigInt,
        /// The order the member may read.
        order_id -> Nullable<BigInt>,
    }
}

diesel::table! {
    /// The replica's record of each snapshot it began.
    #[sql_name = "_connetto_snapshot"]
    snapshot_record (id) {
        /// Subscription or membership label.
        id -> Text,
        /// Whether the snapshot reached its end.
        complete -> Bool,
    }
}

diesel::table! {
    /// The replica's record of each subscription, down to its grace countdown.
    #[sql_name = "_connetto_subscription"]
    subscription_record (id) {
        /// Subscription id.
        id -> Text,
        /// When the last handle dropped.
        stopped_at -> Nullable<BigInt>,
    }
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
struct HeldOrders(i64);

impl connetto_client::LiveSpec for HeldOrders {
    const NAME: &'static str = "held_orders";
    type Row = (i64, i64);
    type Handle = LiveQuery<Self::Row>;

    fn query<TransportType>(
        &self,
    ) -> impl connetto_client::Watchable<TransportType, Self::Row, Handle = Self::Handle>
    + use<TransportType>
    where
        TransportType: Transport + connetto_core::traits::MaybeSend + 'static,
        TransportType::Error: core::fmt::Display,
    {
        orders::table.filter(orders::quantity.gt(self.0))
    }
}

/// Follow `spec` for `lifetime` and answer the subscription it sends with a
/// snapshot of `ids`, returning the handle and the subscription's id.
async fn live_holding(
    client: &ConnettoClient<LoopbackTransport>,
    server: &mut LoopbackTransport,
    spec: HeldOrders,
    lifetime: Lifetime,
    ids: &[i64],
    cursor: u8,
) -> (LiveQuery<(i64, i64)>, String) {
    let mut events = client.events();
    let live = client.live(spec, lifetime).await.expect("declare");
    let sub_id = loop {
        match server.recv().await.expect("the client's next frame") {
            Some(IncomingFrame::Control(ControlMessage::Subscribe(subscribe))) => {
                break subscribe.sub_id;
            }
            Some(_) => {}
            None => panic!("the client closed before subscribing"),
        }
    };
    server
        .send_control(ControlMessage::SnapshotBegin(SnapshotBegin {
            sub_id: sub_id.clone(),
        }))
        .await
        .expect("snapshot begin");
    server
        .send_bulk(BulkMessage::SnapshotPatch(SnapshotPatch::new(
            &sub_id,
            inserts("orders", ids).compressed(),
        )))
        .await
        .expect("snapshot patch");
    server
        .send_control(ControlMessage::SnapshotEnd(SnapshotEnd {
            sub_id: sub_id.clone(),
            cursor: Cursor::new(vec![0, 0, 0, 0, 0, 0, 0, cursor]),
        }))
        .await
        .expect("snapshot end");
    tokio::time::timeout(core::time::Duration::from_secs(5), async {
        loop {
            if matches!(
                events.recv().await.expect("snapshot event"),
                ClientEvent::SnapshotEnd { sub_id: ended, .. } if ended == sub_id
            ) {
                break;
            }
        }
    })
    .await
    .expect("snapshot within the bound");
    (live, sub_id)
}

async fn released(events: &mut tokio::sync::broadcast::Receiver<ClientEvent>, sub_id: &str) {
    tokio::time::timeout(core::time::Duration::from_secs(5), async {
        loop {
            if matches!(
                events.recv().await.expect("release event"),
                ClientEvent::WatchReleased { sub_id: ended } if ended == sub_id
            ) {
                break;
            }
        }
    })
    .await
    .expect("release within the bound");
}

/// One holding as the replica stores it: holder, table, key.
pub(super) type Holding = (String, String, String);

#[derive(QueryableByName)]
struct HoldingRow {
    #[diesel(sql_type = diesel::sql_types::Text)]
    holder: String,
    #[diesel(sql_type = diesel::sql_types::Text)]
    tbl: String,
    #[diesel(sql_type = diesel::sql_types::Text)]
    key: String,
}

pub(super) fn holdings<T>(conn: &mut ConnettoConnection<T>) -> BTreeSet<Holding>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    diesel::sql_query("SELECT holder, tbl, key FROM _connetto_holding")
        .load::<HoldingRow>(conn.conn())
        .expect("read the holdings")
        .into_iter()
        .map(|row| (row.holder, row.tbl, row.key))
        .collect()
}

/// The holdings `entries` name, each a holder, a table and the ids it holds.
pub(super) fn held(entries: &[(&str, &str, &[i64])]) -> BTreeSet<Holding> {
    entries
        .iter()
        .flat_map(|(holder, table, ids)| {
            ids.iter().map(move |id| {
                (
                    (*holder).to_owned(),
                    (*table).to_owned(),
                    format!("(\"id\" IS {id})"),
                )
            })
        })
        .collect()
}

/// The labels whose snapshot the replica records as complete.
fn completed<T>(conn: &mut ConnettoConnection<T>) -> Vec<String>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    snapshot_record::table
        .filter(snapshot_record::complete)
        .select(snapshot_record::id)
        .order(snapshot_record::id)
        .load(conn.conn())
        .expect("read the snapshot records")
}

/// Put the end of `sub_id`'s grace in the past.
fn expire<T>(conn: &mut ConnettoConnection<T>, sub_id: &str)
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    conn.release_subscription(sub_id).expect("release");
    diesel::update(subscription_record::table.find(sub_id))
        .set(subscription_record::stopped_at.eq(subscription_record::stopped_at - 100_000))
        .execute(conn.conn())
        .expect("run the grace out");
}

/// Make the replica refuse `op` on the main table `table`, as a full disk
/// would.
fn refuse<T>(conn: &mut ConnettoConnection<T>, op: &str, table: &str)
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    conn.conn()
        .batch_execute(&format!(
            "CREATE TEMP TRIGGER refuse_{op}_{table} BEFORE {op} ON main.{table} \
             BEGIN SELECT RAISE(ABORT, 'the replica refuses'); END"
        ))
        .expect("install the refusal");
}

fn order_ids<T>(conn: &mut ConnettoConnection<T>) -> Vec<i64>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    orders::table
        .select(orders::id)
        .order(orders::id.asc())
        .load(conn.conn())
        .expect("read the replica")
}

fn member_ids<T>(conn: &mut ConnettoConnection<T>) -> Vec<i64>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    crew_members::table
        .select(crew_members::id)
        .order(crew_members::id.asc())
        .load(conn.conn())
        .expect("read the memberships")
}

fn table(name: &str) -> SimpleTable {
    let second = match name {
        "orders" => "quantity",
        "tags" => "label",
        _ => "order_id",
    };
    SimpleTable::new(name, &[("id", ""), (second, "")], &[0])
}

/// One patch's ops, built in order.
#[derive(Default)]
pub(super) struct Patch(PatchSet<SimpleTable, String, Vec<u8>>);

impl Patch {
    pub(super) fn insert(self, name: &str, id: i64) -> Self {
        let insert = Insert::<_, String, Vec<u8>>::from(table(name))
            .set(0, Value::Integer(id))
            .expect("set id")
            .set(1, Value::Integer(5))
            .expect("set second column");
        Self(self.0.insert(insert))
    }

    /// An insert into `orders` whose patch keys the table on `quantity`,
    /// which the replica does not key on.
    fn insert_keyed_on_quantity(self, id: i64) -> Self {
        let table = SimpleTable::new("orders", &[("id", ""), ("quantity", "")], &[1]);
        let insert = Insert::<_, String, Vec<u8>>::from(table)
            .set(0, Value::Integer(id))
            .expect("set id")
            .set(1, Value::Integer(5))
            .expect("set quantity");
        Self(self.0.insert(insert))
    }

    pub(super) fn update(self, name: &str, id: i64, second: i64) -> Self {
        let update = Update::<_, PatchsetFormat, String, Vec<u8>>::from(table(name))
            .set(0, Value::Integer(id))
            .expect("set id")
            .set(1, Value::Integer(second))
            .expect("set second column");
        Self(self.0.update(update))
    }

    /// A delete of a row gone upstream.
    pub(super) fn delete(self, name: &str, id: i64) -> Self {
        Self(
            self.0
                .delete(PatchDelete::new(table(name), vec![Value::Integer(id)])),
        )
    }

    /// A departure, the row left the addressed subscription (R44).
    pub(super) fn depart(self, name: &str, id: i64) -> Self {
        Self(
            self.0
                .delete(PatchDelete::new(table(name), vec![Value::Integer(id)]).indirect(true)),
        )
    }

    pub(super) fn compressed(self) -> Vec<u8> {
        zstd::encode_all(self.0.build().as_slice(), 3).expect("compress")
    }
}

pub(super) fn inserts(name: &str, ids: &[i64]) -> Patch {
    ids.iter()
        .fold(Patch::default(), |patch, id| patch.insert(name, *id))
}

pub(super) async fn ack_handshake(server: &mut LoopbackTransport) -> Handshake {
    let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(handshake)))) =
        server.recv().await
    else {
        panic!("no handshake");
    };
    server
        .send_control(ControlMessage::HandshakeAck(HandshakeAck {
            connection_id: "holdings".to_owned(),
            session_token: "holdings".to_owned(),
            resume_token: "holdings".to_owned(),
            current_cursor: Cursor::new(Vec::new()),
            schema_version: None,
            sunset_at_secs: None,
            courier: false,
            push: false,
            durable: false,
            initial_credits: 256,
            writer: Some(WriterGrant {
                number: 1,
                frontier: 0,
            }),
        }))
        .await
        .expect("ack");
    handshake
}

/// A connected client and the server end of its wire, which the test drives
/// frame by frame.
pub(super) struct Session {
    pub(super) conn: ConnettoConnection<LoopbackTransport>,
    pub(super) server: LoopbackTransport,
    cursor: u8,
}

impl Session {
    pub(super) async fn connected() -> Self {
        Self::connected_with_tuning(SyncTuning::default()).await
    }

    async fn connected_with_tuning(tuning: SyncTuning) -> Self {
        let (mut server, client_end) = loopback();
        let acked = tokio::spawn(async move {
            ack_handshake(&mut server).await;
            server
        });
        let conn = ClientBuilder::new(
            super::support::bundle(DDL),
            super::support::Once::new(client_end),
        )
        .with_tuning(tuning)
        .signed_in(super::support::held("holdings"))
        .connect_driven()
        .await
        .expect("connect");
        Self {
            conn,
            server: acked.await.expect("the handshake task"),
            cursor: 0,
        }
    }

    /// Bring `conn`, opened with no server, online over a fresh wire.
    pub(super) async fn attach(mut conn: ConnettoConnection<LoopbackTransport>) -> Self {
        let (mut server, client_end) = loopback();
        let acked = tokio::spawn(async move {
            ack_handshake(&mut server).await;
            server
        });
        conn.attach(client_end).await.expect("attach");
        Self {
            conn,
            server: acked.await.expect("the handshake task"),
            cursor: 0,
        }
    }

    async fn reconnect(&mut self) -> Vec<String> {
        self.resume().await.completed_memberships
    }

    /// Drop the wire and connect over a fresh one, returning the handshake
    /// the client resumed with.
    pub(super) async fn resume(&mut self) -> Handshake {
        self.conn.disconnect();
        let (mut server, client) = loopback();
        let (connected, handshake) =
            tokio::join!(self.conn.attach(client), ack_handshake(&mut server));
        connected.expect("resume");
        self.server = server;
        handshake
    }

    /// Whether the client declared `sub_id` on this wire as holding its rows.
    pub(super) async fn declared_complete(&mut self, sub_id: &str) -> bool {
        tokio::time::timeout(core::time::Duration::from_secs(5), async {
            loop {
                match self.server.recv().await.expect("the client's next frame") {
                    Some(IncomingFrame::Control(ControlMessage::Subscribe(subscribe)))
                        if subscribe.sub_id == sub_id =>
                    {
                        break subscribe.snapshot_complete;
                    }
                    Some(_) => {}
                    None => panic!("the client closed before declaring {sub_id}"),
                }
            }
        })
        .await
        .expect("a declaration within the bound")
    }

    fn next_cursor(&mut self) -> Cursor {
        self.cursor += 1;
        Cursor::new(vec![0, 0, 0, 0, 0, 0, 0, self.cursor])
    }

    /// Pump until the client reports the event `wanted` picks out, which is
    /// the one the frame just sent produces.
    pub(super) async fn until(&mut self, what: &str, wanted: impl Fn(&ClientEvent) -> bool) {
        for _ in 0..64 {
            let event = self.conn.pump_one().await.expect("pump");
            assert!(
                !matches!(event, ClientEvent::Closed),
                "closed before {what}"
            );
            if wanted(&event) {
                return;
            }
        }
        panic!("no {what} within 64 events");
    }

    pub(super) async fn control(
        &mut self,
        message: ControlMessage,
        what: &str,
        wanted: impl Fn(&ClientEvent) -> bool,
    ) {
        self.server
            .send_control(message)
            .await
            .expect("send control");
        self.until(what, wanted).await;
    }

    /// A snapshot of `pages` for `sub_id`, each page its own patch.
    pub(super) async fn snapshot(&mut self, sub_id: &str, pages: Vec<Patch>) {
        self.begin(sub_id).await;
        for page in pages {
            self.page(sub_id, page).await;
        }
        self.ended(sub_id).await;
    }

    /// Begin a snapshot of `sub_id`.
    pub(super) async fn begin(&mut self, sub_id: &str) {
        self.control(
            ControlMessage::SnapshotBegin(SnapshotBegin {
                sub_id: sub_id.to_owned(),
            }),
            "the snapshot's begin",
            |event| matches!(event, ClientEvent::SnapshotBegin { .. }),
        )
        .await;
    }

    /// Deliver one page of the snapshot of `sub_id`.
    pub(super) async fn page(&mut self, sub_id: &str, page: Patch) {
        self.server
            .send_bulk(BulkMessage::SnapshotPatch(SnapshotPatch::new(
                sub_id,
                page.compressed(),
            )))
            .await
            .expect("send a page");
        self.until("the page's apply", |event| {
            matches!(event, ClientEvent::SnapshotApplied { .. })
        })
        .await;
    }

    /// End the snapshot or the catch-up of `sub_id`.
    pub(super) async fn ended(&mut self, sub_id: &str) {
        let cursor = self.next_cursor();
        self.control(
            ControlMessage::SnapshotEnd(SnapshotEnd {
                sub_id: sub_id.to_owned(),
                cursor,
            }),
            "the snapshot's end",
            |event| matches!(event, ClientEvent::SnapshotEnd { .. }),
        )
        .await;
    }

    pub(super) async fn live(&mut self, sub_id: &str, patch: Patch) {
        let cursor = self.next_cursor();
        self.live_at(sub_id, cursor, patch).await;
    }

    pub(super) async fn live_at(&mut self, sub_id: &str, cursor: Cursor, patch: Patch) {
        self.server
            .send_bulk(BulkMessage::LivePatch(LivePatch::new(
                sub_id,
                cursor,
                patch.compressed(),
            )))
            .await
            .expect("send a live patch");
        self.until("the live patch's apply", |event| {
            matches!(event, ClientEvent::LivePatch { .. })
        })
        .await;
    }

    pub(super) async fn resync(&mut self, sub_id: &str, reason: FullResyncReason) {
        self.control(
            ControlMessage::FullResyncRequired(FullResyncRequired {
                sub_id: sub_id.to_owned(),
                reason,
            }),
            "the resync notice",
            |event| matches!(event, ClientEvent::FullResync { .. }),
        )
        .await;
    }

    /// Announce the membership subscription over `crew_members` serving `terms`.
    pub(super) async fn membership(&mut self, terms: &[&str]) {
        self.control(
            ControlMessage::MembershipOpened(MembershipOpened {
                sub_id: LABEL.to_owned(),
                member_table: "crew_members".to_owned(),
                terms: terms.iter().map(|term| (*term).to_owned()).collect(),
            }),
            "the membership notice",
            |event| matches!(event, ClientEvent::MembershipOpened { .. }),
        )
        .await;
    }

    /// End the membership subscription over `crew_members`.
    pub(super) async fn membership_closed(&mut self) {
        self.control(
            ControlMessage::MembershipClosed(MembershipClosed {
                sub_id: LABEL.to_owned(),
            }),
            "the membership's end",
            |event| matches!(event, ClientEvent::MembershipClosed { sub_id } if sub_id == LABEL),
        )
        .await;
    }

    /// Answer the ping the attach sent behind its replayed subscriptions.
    pub(super) async fn answer_fence(&mut self) {
        let nonce = self.fence_nonce().await;
        self.control(ControlMessage::Pong(Pong { nonce }), "the pong", |event| {
            matches!(event, ClientEvent::Pong { .. })
        })
        .await;
    }

    /// The nonce of the ping the attach sent behind its replayed subscriptions.
    async fn fence_nonce(&mut self) -> u64 {
        tokio::time::timeout(core::time::Duration::from_secs(5), async {
            loop {
                match self.server.recv().await.expect("the client's next frame") {
                    Some(IncomingFrame::Control(ControlMessage::Ping(ping))) => break ping.nonce,
                    Some(_) => {}
                    None => panic!("the client closed before its ping"),
                }
            }
        })
        .await
        .expect("a ping within the bound")
    }

    /// Deliver `frame`, which the replica refuses to apply.
    async fn refused(&mut self, frame: ControlMessage) {
        self.server.send_control(frame).await.expect("send control");
        for _ in 0..64 {
            match self.conn.pump_one().await {
                Ok(ClientEvent::Closed) => panic!("closed before the refusal"),
                Ok(_) => {}
                Err(_) => return,
            }
        }
        panic!("no refusal within 64 events");
    }

    /// Deliver `frame`, whose release the replica refuses, leaving the
    /// membership row and its holding in place.
    async fn refused_release(&mut self, frame: ControlMessage) {
        self.server.send_control(frame).await.expect("send control");
        let refused = loop {
            match self.conn.pump_one().await {
                Ok(ClientEvent::Closed) => panic!("closed before the release"),
                Ok(_) => {}
                Err(error) => break error,
            }
        };
        assert!(
            refused.to_string().contains("the release is refused"),
            "got {refused:?}"
        );
        assert_eq!(
            holdings(&mut self.conn),
            held(&[(LABEL, "crew_members", &[10])])
        );
        assert_eq!(member_ids(&mut self.conn), vec![10]);
    }

    /// Declare `sub_id` over `query` and deliver its snapshot of `ids`.
    pub(super) async fn holding(&mut self, sub_id: &str, query: &str, name: &str, ids: &[i64]) {
        self.conn.subscribe(sub_id, query).await.expect("subscribe");
        self.snapshot(sub_id, vec![inserts(name, ids)]).await;
    }

    /// Take the wire down, as a server going away does.
    pub(super) async fn offline(mut self) -> ConnettoConnection<LoopbackTransport> {
        drop(self.server);
        for _ in 0..64 {
            if !self.conn.is_connected() {
                break;
            }
            let _ = self.conn.pump_one().await;
        }
        assert!(!self.conn.is_connected(), "the peer is gone");
        self.conn
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_snapshot_holds_each_row_it_delivers_under_its_subscription() {
    let mut s = Session::connected().await;
    s.conn.subscribe("a", ORDERS).await.expect("subscribe");
    assert!(
        holdings(&mut s.conn).is_empty(),
        "a declared subscription holds nothing before its snapshot"
    );
    s.snapshot(
        "a",
        vec![inserts("orders", &[1, 2]), inserts("orders", &[3])],
    )
    .await;
    assert_eq!(
        holdings(&mut s.conn),
        held(&[("a", "orders", &[1, 2, 3])]),
        "every page of the snapshot is held"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_insert_is_held_and_an_update_keeps_the_holding() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.live("a", Patch::default().insert("orders", 2)).await;
    s.live("a", Patch::default().update("orders", 1, 7)).await;
    assert_eq!(holdings(&mut s.conn), held(&[("a", "orders", &[1, 2])]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_key_moves_its_holding() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.live(
        "a",
        Patch::default().delete("orders", 1).insert("orders", 5),
    )
    .await;
    assert_eq!(holdings(&mut s.conn), held(&[("a", "orders", &[5])]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_departure_releases_only_the_addressed_holding() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1, 2]).await;
    s.holding("b", ORDERS, "orders", &[1, 2]).await;
    s.live("a", Patch::default().depart("orders", 1)).await;
    assert_eq!(
        holdings(&mut s.conn),
        held(&[("a", "orders", &[2]), ("b", "orders", &[1, 2])]),
        "the row left a's window only, so b still holds it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_upstream_releases_every_holding_on_the_row() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1, 2]).await;
    s.holding("b", ORDERS, "orders", &[1, 2]).await;
    s.live("a", Patch::default().delete("orders", 1)).await;
    assert_eq!(
        holdings(&mut s.conn),
        held(&[("a", "orders", &[2]), ("b", "orders", &[2])]),
        "the row is gone upstream, so nobody holds it any longer"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_applied_twice_leaves_the_holdings_of_one() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    for _ in 0..2 {
        s.live(
            "a",
            Patch::default().insert("orders", 2).depart("orders", 1),
        )
        .await;
    }
    assert_eq!(holdings(&mut s.conn), held(&[("a", "orders", &[2])]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_whose_holdings_cannot_be_written_applies_nothing() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    refuse(&mut s.conn, "INSERT", "_connetto_holding");
    let cursor = s.next_cursor();
    s.server
        .send_bulk(BulkMessage::LivePatch(LivePatch::new(
            "a",
            cursor,
            Patch::default().insert("orders", 2).compressed(),
        )))
        .await
        .expect("send a live patch");
    s.conn
        .pump_one()
        .await
        .expect_err("the replica refuses the holding");
    assert_eq!(
        order_ids(&mut s.conn),
        vec![1],
        "the row goes in with its holding or not at all"
    );
    assert_eq!(holdings(&mut s.conn), held(&[("a", "orders", &[1])]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_tab_declaration_does_not_leave_an_unheld_stored_declaration() {
    let mut session = Session::connected().await;
    refuse(&mut session.conn, "INSERT", "_connetto_declaration_hold");
    let answer = session
        .conn
        .declare_for_tab(TabDeclare {
            request_id: "failed-declaration-hold".to_owned(),
            name: "held_orders".to_owned(),
            key: "0".to_owned(),
            spec: SubscriptionSpec::new(ORDERS),
            lifetime: Lifetime::Kept,
        })
        .await;
    assert_eq!(answer.request_id, "failed-declaration-hold");
    assert!(matches!(
        answer.outcome,
        TabDeclareOutcome::Refused(detail) if detail.contains("the replica refuses")
    ));
    assert_eq!(session.conn.declarations().expect("listing"), []);
    assert_eq!(
        session
            .conn
            .declared_subscriptions()
            .expect("subscriptions"),
        []
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_declaration_release_preserves_its_rows_and_retirement_until_retry() {
    use connetto_client::LiveHandle;
    use connetto_core::messages::{DurableCause, Retirement};

    let session = Session::connected().await;
    let (client, pump) = ConnettoClient::with_pump(session.conn);
    let pump = tokio::spawn(pump);
    let mut server = session.server;
    let (mut handle, subscription) =
        live_holding(&client, &mut server, HeldOrders(0), Lifetime::Kept, &[1], 1).await;
    client
        .with_conn(|connection| refuse(connection, "DELETE", "_connetto_declaration"))
        .await
        .expect("gate open");
    assert!(client.release(&HeldOrders(0)).await.is_err());
    assert_eq!(
        client.declarations().await.expect("listing"),
        vec![("held_orders".to_owned(), "0".to_owned())]
    );
    assert_eq!(handle.retirement(), None);
    assert_eq!(handle.rows(), vec![(1, 5)]);
    assert_eq!(
        client.with_conn(holdings).await.expect("holdings"),
        held(&[(&subscription, "orders", &[1])])
    );
    client
        .with_conn(|connection| {
            connection
                .conn()
                .batch_execute("DROP TRIGGER refuse_DELETE__connetto_declaration")
        })
        .await
        .expect("gate open")
        .expect("restore storage");
    client.release(&HeldOrders(0)).await.expect("retry release");
    tokio::time::timeout(core::time::Duration::from_secs(5), async {
        while handle.retirement() != Some(Retirement::Retired(DurableCause::Released)) {
            handle.changed().await.expect("retirement");
        }
    })
    .await
    .expect("released within bound");
    assert_eq!(client.declarations().await.expect("listing"), []);
    pump.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsubscribe_whose_holdings_cannot_be_released_keeps_the_subscription() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    refuse(&mut s.conn, "DELETE", "_connetto_holding");
    s.conn
        .unsubscribe("a")
        .await
        .expect_err("the replica refuses the release");
    assert_eq!(
        s.conn
            .declared_subscriptions()
            .expect("read the records")
            .len(),
        1,
        "the record ends with its holdings or not at all"
    );
    assert_eq!(holdings(&mut s.conn), held(&[("a", "orders", &[1])]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_frame_for_a_subscription_no_longer_on_record_holds_nothing() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.conn.unsubscribe("a").await.expect("unsubscribe");
    s.live("a", Patch::default().insert("orders", 2)).await;
    assert!(
        holdings(&mut s.conn).is_empty(),
        "a frame in flight past the unsubscribe names no holder"
    );
}

/// An insert into or a departure from `reals`, keyed by `id`.
fn real(patch: Patch, id: f64, departs: bool) -> Patch {
    let table = SimpleTable::new("reals", &[("id", ""), ("label", "")], &[0]);
    if departs {
        return Patch(
            patch
                .0
                .delete(PatchDelete::new(table, vec![Value::Real(id)]).indirect(true)),
        );
    }
    let insert = Insert::<_, String, Vec<u8>>::from(table)
        .set(0, Value::Real(id))
        .expect("set id")
        .set(1, Value::Text("x".to_owned()))
        .expect("set label");
    Patch(patch.0.insert(insert))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_infinite_real_key_is_held_and_released() {
    let mut s = Session::connected().await;
    s.conn
        .subscribe("r", "SELECT * FROM reals")
        .await
        .expect("subscribe");
    let page = [1.5, f64::INFINITY, f64::NEG_INFINITY]
        .into_iter()
        .fold(Patch::default(), |patch, id| real(patch, id, false));
    s.snapshot("r", vec![page]).await;
    assert_eq!(
        holdings(&mut s.conn).len(),
        3,
        "a key SQLite stores as an infinity is held like any other"
    );
    s.live("r", real(Patch::default(), f64::INFINITY, true))
        .await;
    assert_eq!(
        holdings(&mut s.conn).len(),
        2,
        "the departure finds the infinite key's holding"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_patch_keyed_unlike_the_replica_holds_nothing_and_fails_nothing() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.live("a", Patch::default().insert_keyed_on_quantity(2))
        .await;
    assert_eq!(
        holdings(&mut s.conn),
        held(&[("a", "orders", &[1])]),
        "SQLite skips a table whose key differs, so there is no row to hold"
    );
}

#[tokio::test]
async fn empty_membership_completion_lasts_until_the_last_parent_ends() {
    let mut session = Session::connected().await;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        for parent in ["first", "second"] {
            session
                .conn
                .subscribe(parent, TERM)
                .await
                .expect("declare parent");
            session.snapshot(parent, Vec::new()).await;
        }
        session.membership(&["first", "second"]).await;
        session.snapshot(LABEL, Vec::new()).await;
        session
            .conn
            .unsubscribe("first")
            .await
            .expect("release the first parent");
        assert_eq!(session.reconnect().await, ["crew_members"]);
        session.membership(&["second"]).await;
        session
            .conn
            .unsubscribe("second")
            .await
            .expect("release the last parent");
        session.membership_closed().await;
        assert_eq!(session.reconnect().await, Vec::<String>::new());
    })
    .await
    .expect("membership reconnect deadline");
}

#[tokio::test]
async fn a_table_reset_forgets_only_the_completion_of_its_own_membership() {
    let mut session = Session::connected().await;
    session.conn.subscribe("t", TERM).await.expect("subscribe");
    session.membership(&["t"]).await;
    session
        .snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    for (table, kept) in [("orders", vec![LABEL]), ("CREW_MEMBERS", vec![])] {
        session
            .resync(
                "t",
                FullResyncReason::TableTruncated {
                    table: table.to_owned(),
                },
            )
            .await;
        assert_eq!(completed(&mut session.conn), kept, "after {table}");
    }
    assert_eq!(session.reconnect().await, Vec::<String>::new());
}

#[tokio::test]
async fn a_snapshot_begin_the_replica_refuses_keeps_the_rows_and_the_completion() {
    for op in ["INSERT", "DELETE"] {
        let mut session = Session::connected().await;
        session.holding("a", ORDERS, "orders", &[1]).await;
        refuse(&mut session.conn, op, "_connetto_snapshot");
        session
            .refused(ControlMessage::SnapshotBegin(SnapshotBegin {
                sub_id: "a".to_owned(),
            }))
            .await;
        assert_eq!(completed(&mut session.conn), ["a"], "{op}");
        assert_eq!(
            holdings(&mut session.conn),
            held(&[("a", "orders", &[1])]),
            "{op}"
        );
    }
}

#[tokio::test]
async fn a_snapshot_end_the_replica_refuses_moves_neither_the_cursor_nor_the_completion() {
    for (op, table) in [
        ("UPDATE", "_connetto_snapshot"),
        ("INSERT", "_connetto_meta"),
    ] {
        let mut session = Session::connected().await;
        session.holding("a", ORDERS, "orders", &[1]).await;
        let before = session.conn.cursor().cloned();
        session
            .control(
                ControlMessage::SnapshotBegin(SnapshotBegin {
                    sub_id: "a".to_owned(),
                }),
                "a restarted snapshot",
                |event| matches!(event, ClientEvent::SnapshotBegin { .. }),
            )
            .await;
        refuse(&mut session.conn, op, table);
        let cursor = session.next_cursor();
        session
            .refused(ControlMessage::SnapshotEnd(SnapshotEnd {
                sub_id: "a".to_owned(),
                cursor,
            }))
            .await;
        assert_eq!(session.conn.cursor().cloned(), before, "{table}");
        assert_eq!(
            completed(&mut session.conn),
            Vec::<String>::new(),
            "{table}"
        );
    }
}

#[tokio::test]
async fn a_resync_whose_completions_cannot_be_forgotten_keeps_them_and_the_holdings() {
    let truncated = |table: &str| FullResyncReason::TableTruncated {
        table: table.to_owned(),
    };
    for (sub_id, reason) in [
        ("b", truncated("orders")),
        ("t", truncated("crew_members")),
        ("b", FullResyncReason::CursorBeyondHistory),
    ] {
        let mut session = Session::connected().await;
        session.holding("a", ORDERS, "orders", &[1]).await;
        for (unserved, query) in [("b", ORDERS), ("t", TERM)] {
            session
                .conn
                .subscribe(unserved, query)
                .await
                .expect("subscribe");
        }
        session.membership(&["t"]).await;
        session
            .snapshot(LABEL, vec![inserts("crew_members", &[10])])
            .await;
        refuse(&mut session.conn, "DELETE", "_connetto_snapshot");
        session
            .refused(ControlMessage::FullResyncRequired(FullResyncRequired {
                sub_id: sub_id.to_owned(),
                reason: reason.clone(),
            }))
            .await;
        assert_eq!(completed(&mut session.conn), ["a", LABEL], "{reason:?}");
        assert_eq!(
            holdings(&mut session.conn),
            held(&[("a", "orders", &[1]), (LABEL, "crew_members", &[10])]),
            "{reason:?}"
        );
    }
}

#[tokio::test]
async fn a_subscription_change_whose_completion_cannot_be_forgotten_changes_nothing() {
    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1]).await;
    session.holding("empty", ORDERS, "orders", &[]).await;
    let conn = &mut session.conn;
    let declared = conn.declared_subscriptions().expect("read the records");
    refuse(conn, "DELETE", "_connetto_snapshot");
    conn.subscribe("a", CREW)
        .await
        .expect_err("another query under the same id");
    conn.unsubscribe("a").await.expect_err("an unsubscribe");
    expire(conn, "empty");
    conn.hold_subscription("empty")
        .expect_err("a re-claim past the grace");
    conn.subscribe("empty", ORDERS)
        .await
        .expect_err("a redeclaration past the grace");
    conn.disconnect();
    conn.unsubscribe("a")
        .await
        .expect_err("an offline unsubscribe");
    assert_eq!(
        conn.declared_subscriptions().expect("read the records"),
        declared
    );
    assert_eq!(completed(conn), ["a", "empty"]);
    assert_eq!(holdings(conn), held(&[("a", "orders", &[1])]));
}

#[tokio::test]
async fn an_expired_watch_the_replica_cannot_release_refuses_a_subscribe_and_an_attach() {
    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1]).await;
    let conn = &mut session.conn;
    expire(conn, "a");
    refuse(conn, "DELETE", "_connetto_snapshot");
    conn.subscribe("b", ORDERS)
        .await
        .expect_err("a subscribe over an expired watch");
    conn.disconnect();
    let (_server, client) = loopback();
    conn.attach(client)
        .await
        .expect_err("an attach over an expired watch");
    assert_eq!(completed(conn), ["a"]);
    assert_eq!(holdings(conn), held(&[("a", "orders", &[1])]));
}

#[tokio::test]
async fn a_membership_completed_after_its_parent_left_is_not_reported() {
    let mut session = Session::connected().await;
    session
        .conn
        .subscribe("p", TERM)
        .await
        .expect("declare parent");
    session.membership(&["p"]).await;
    session.conn.unsubscribe("p").await.expect("release parent");
    session.membership_closed().await;
    session.snapshot(LABEL, Vec::new()).await;
    assert_eq!(session.reconnect().await, Vec::<String>::new());
}

#[tokio::test]
async fn a_forgotten_restarted_snapshot_does_not_block_the_release_pass() {
    let mut session = Session::connected().await;
    session
        .conn
        .subscribe_spec_with_grace(
            "s",
            SubscriptionSpec::new(ORDERS),
            core::time::Duration::ZERO,
        )
        .await
        .expect("declare");
    session
        .control(
            ControlMessage::SnapshotBegin(SnapshotBegin { sub_id: "s".into() }),
            "begin",
            |event| matches!(event, ClientEvent::SnapshotBegin { .. }),
        )
        .await;
    session
        .server
        .send_bulk(BulkMessage::SnapshotPatch(SnapshotPatch::new(
            "s",
            inserts("orders", &[1, 2]).compressed(),
        )))
        .await
        .expect("page");
    session
        .until("apply", |event| {
            matches!(event, ClientEvent::SnapshotApplied { .. })
        })
        .await;
    session.reconnect().await;
    session
        .control(
            ControlMessage::SnapshotBegin(SnapshotBegin { sub_id: "s".into() }),
            "restart",
            |event| matches!(event, ClientEvent::SnapshotBegin { .. }),
        )
        .await;
    session.conn.disconnect();
    session.conn.release_subscription("s").expect("release");
    session.reconnect().await;
    session.holding("t", ORDERS, "orders", &[3]).await;
    session
        .resync("t", FullResyncReason::SnapshotInterrupted)
        .await;
    session.snapshot("t", vec![inserts("orders", &[4])]).await;
    assert_eq!(order_ids(&mut session.conn), [4]);
}

#[tokio::test]
async fn interrupted_replacement_drops_only_unclaimed_partial_rows() {
    let mut session = Session::connected().await;
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        session.holding("other", ORDERS, "orders", &[2]).await;
        session
            .conn
            .subscribe("partial", ORDERS)
            .await
            .expect("declare");
        session.control(
            ControlMessage::SnapshotBegin(SnapshotBegin { sub_id: "partial".into() }),
            "begin",
            |event| matches!(event, ClientEvent::SnapshotBegin { sub_id } if sub_id == "partial"),
        ).await;
        let page = inserts("orders", &[1, 2, 3]).compressed();
        let patch = SnapshotPatch::new("partial", page);
        session
            .server
            .send_bulk(BulkMessage::SnapshotPatch(patch))
            .await
            .expect("first page");
        session.until("page", |event| {
            matches!(event, ClientEvent::SnapshotApplied { sub_id } if sub_id == "partial")
        }).await;
        diesel::update(orders::table.find(3))
            .set(orders::quantity.eq(9))
            .execute(session.conn.conn())
            .expect("unsent change");
        session.reconnect().await;
        session.snapshot("partial", Vec::new()).await;
        assert_eq!(order_ids(&mut session.conn), [2, 3]);
        let quantity = orders::table
            .find(3)
            .select(orders::quantity)
            .first::<i64>(session.conn.conn())
            .expect("unsent row");
        assert_eq!(quantity, 9);
    })
    .await
    .expect("partial reconnect deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn membership_rows_are_held_until_the_server_closes_their_subscription() {
    let mut s = Session::connected().await;
    s.conn.subscribe("t", TERM).await.expect("subscribe t");
    s.membership(&["t"]).await;
    s.snapshot(LABEL, vec![inserts("crew_members", &[10, 11])])
        .await;
    s.holding("m", CREW, "crew_members", &[11]).await;

    s.conn.unsubscribe("t").await.expect("unsubscribe t");
    assert_eq!(
        holdings(&mut s.conn),
        held(&[
            (LABEL, "crew_members", &[10, 11]),
            ("m", "crew_members", &[11])
        ]),
        "a policy may still read the table, which only the server knows"
    );
    s.membership_closed().await;
    assert_eq!(holdings(&mut s.conn), held(&[("m", "crew_members", &[11])]));
    assert_eq!(
        member_ids(&mut s.conn),
        vec![11],
        "the application's own subscription keeps its row"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_membership_closed_during_a_resync_goes_with_the_replacements_end() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1, 2]).await;
    s.membership(&["a"]).await;
    s.snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    s.resync("a", FullResyncReason::AuthorizationChange).await;
    s.membership_closed().await;
    assert_eq!(
        order_ids(&mut s.conn),
        vec![1, 2],
        "the rows stay on screen while the replacement streams"
    );
    s.snapshot("a", vec![inserts("orders", &[2])]).await;
    assert_eq!(order_ids(&mut s.conn), vec![2]);
    assert_eq!(member_ids(&mut s.conn), Vec::<i64>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_membership_closed_while_it_resyncs_ends_the_resync() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.membership(&["a"]).await;
    s.snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    s.resync(LABEL, FullResyncReason::AuthorizationChange).await;
    s.resync("a", FullResyncReason::AuthorizationChange).await;
    s.snapshot("a", Vec::new()).await;
    assert_eq!(order_ids(&mut s.conn), vec![1]);
    s.membership_closed().await;
    assert_eq!(
        (order_ids(&mut s.conn), member_ids(&mut s.conn)),
        (Vec::new(), Vec::new()),
        "no replacement is outstanding any more"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_membership_the_server_did_not_reopen_goes_once_the_replay_is_answered() {
    let mut s = Session::connected().await;
    s.conn.subscribe("t", TERM).await.expect("subscribe t");
    s.membership(&["t"]).await;
    s.snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    let mut conn = s.offline().await;
    conn.unsubscribe("t").await.expect("offline unsubscribe");
    assert_eq!(member_ids(&mut conn), vec![10], "offline the rows stay");

    let mut s = Session::attach(Session::attach(conn).await.offline().await).await;
    assert_eq!(
        member_ids(&mut s.conn),
        vec![10],
        "a connection lost before its answer releases nothing"
    );
    s.answer_fence().await;
    assert!(holdings(&mut s.conn).is_empty());
    assert_eq!(member_ids(&mut s.conn), Vec::<i64>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_interrupted_membership_the_server_did_not_reopen_does_not_block_the_release_pass() {
    let mut s = Session::connected().await;
    s.conn.subscribe("t", TERM).await.expect("subscribe t");
    s.membership(&["t"]).await;
    s.snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    s.control(
        ControlMessage::SnapshotBegin(SnapshotBegin {
            sub_id: LABEL.to_owned(),
        }),
        "a restarted snapshot",
        |event| matches!(event, ClientEvent::SnapshotBegin { .. }),
    )
    .await;
    let mut conn = s.offline().await;
    conn.unsubscribe("t").await.expect("offline unsubscribe");

    let mut s = Session::attach(conn).await;
    s.answer_fence().await;
    assert_eq!(member_ids(&mut s.conn), Vec::<i64>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_membership_the_server_reopened_stays_after_a_reconnect() {
    let mut s = Session::connected().await;
    s.conn.subscribe("t", TERM).await.expect("subscribe t");
    s.membership(&["t"]).await;
    s.snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    let mut s = Session::attach(s.offline().await).await;
    s.membership(&["t"]).await;
    s.answer_fence().await;
    assert_eq!(
        holdings(&mut s.conn),
        held(&[(LABEL, "crew_members", &[10])])
    );
    assert_eq!(member_ids(&mut s.conn), vec![10]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deferred_replay_releases_no_membership() {
    let mut s = Session::connected().await;
    s.conn.subscribe("t", TERM).await.expect("subscribe t");
    s.membership(&["t"]).await;
    s.snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    let mut s = Session::attach(s.offline().await).await;
    s.control(
        ControlMessage::RateLimited(RateLimited {
            related_to: Some("t".to_owned()),
            retry_after_ms: 10,
        }),
        "the deferral",
        |event| matches!(event, ClientEvent::RateLimited { .. }),
    )
    .await;
    s.answer_fence().await;
    assert_eq!(
        member_ids(&mut s.conn),
        vec![10],
        "the server never said whether t still needs the table"
    );
}

// One thread, so the server task drops its end before the client reads the ack.
#[tokio::test]
async fn a_wire_lost_before_the_replays_ping_releases_no_membership() {
    let mut s = Session::connected().await;
    s.conn.subscribe("t", TERM).await.expect("subscribe t");
    s.membership(&["t"]).await;
    s.snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    let mut conn = s.offline().await;
    conn.unsubscribe("t").await.expect("offline unsubscribe");

    let (mut server, client_end) = loopback();
    let acked = tokio::spawn(async move { ack_handshake(&mut server).await });
    let lost = conn.attach(client_end).await.expect_err("the wire is gone");
    acked.await.expect("the handshake task");
    assert!(matches!(lost, ClientError::Transport(_)), "got {lost:?}");
    assert_eq!(member_ids(&mut conn), vec![10]);

    conn.disconnect();
    let mut s = Session::attach(conn).await;
    s.answer_fence().await;
    assert_eq!(member_ids(&mut s.conn), Vec::<i64>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_membership_end_the_replica_refuses_is_reported_and_keeps_the_rows() {
    let mut s = Session::connected().await;
    s.conn.subscribe("t", TERM).await.expect("subscribe t");
    s.membership(&["t"]).await;
    s.snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    s.conn
        .conn()
        .batch_execute(REFUSE_RELEASE)
        .expect("refuse releases");
    s.refused_release(ControlMessage::MembershipClosed(MembershipClosed {
        sub_id: LABEL.to_owned(),
    }))
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unopened_membership_the_replica_cannot_release_is_reported_and_keeps_the_rows() {
    let mut s = Session::connected().await;
    s.conn.subscribe("t", TERM).await.expect("subscribe t");
    s.membership(&["t"]).await;
    s.snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    let mut s = Session::attach(s.offline().await).await;
    s.conn
        .conn()
        .batch_execute(REFUSE_RELEASE)
        .expect("refuse releases");
    let nonce = s.fence_nonce().await;
    s.refused_release(ControlMessage::Pong(Pong { nonce }))
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_terms_resync_leaves_its_membership_table_alone() {
    let mut s = Session::connected().await;
    s.conn.subscribe("t", TERM).await.expect("subscribe t");
    s.snapshot("t", vec![inserts("orders", &[1])]).await;
    s.membership(&["t"]).await;
    s.snapshot(LABEL, Vec::new()).await;
    for statement in [
        "INSERT INTO orders VALUES (7, 1)",
        "INSERT INTO crew_members VALUES (70, 7)",
    ] {
        s.conn
            .conn()
            .batch_execute(statement)
            .expect("a local write");
        let seq = s.conn.push().await.expect("push").expect("a write");
        s.control(
            ControlMessage::MutationApplied(MutationApplied { client_seq: seq }),
            "the acknowledgement",
            |event| matches!(event, ClientEvent::MutationApplied { .. }),
        )
        .await;
    }
    s.resync("t", FullResyncReason::AuthorizationChange).await;
    s.snapshot("t", vec![inserts("orders", &[1])]).await;
    assert_eq!(
        order_ids(&mut s.conn),
        vec![1],
        "the replacement is the server's whole answer for orders"
    );
    assert_eq!(
        member_ids(&mut s.conn),
        vec![70],
        "the replacement says nothing about the membership table"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resync_of_a_query_the_replica_cannot_prepare_passes_every_table() {
    let mut s = Session::connected().await;
    s.conn
        .subscribe("a", "SELECT * FROM server_only")
        .await
        .expect("the server judges what the replica cannot prepare");
    s.conn
        .conn()
        .batch_execute("INSERT INTO orders VALUES (7, 1)")
        .expect("a local write");
    let seq = s.conn.push().await.expect("push").expect("a write");
    s.control(
        ControlMessage::MutationApplied(MutationApplied { client_seq: seq }),
        "the acknowledgement",
        |event| matches!(event, ClientEvent::MutationApplied { .. }),
    )
    .await;
    s.resync("a", FullResyncReason::AuthorizationChange).await;
    s.snapshot("a", Vec::new()).await;
    assert_eq!(order_ids(&mut s.conn), Vec::<i64>::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_released_watch_keeps_its_holdings_through_its_grace() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.conn.release_subscription("a").expect("release");
    assert_eq!(holdings(&mut s.conn), held(&[("a", "orders", &[1])]));
    s.conn.hold_subscription("a").expect("re-claim");
    assert_eq!(holdings(&mut s.conn), held(&[("a", "orders", &[1])]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reclaim_after_the_grace_keeps_the_rows_of_the_served_watch() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1, 2]).await;
    s.holding("c", CREW, "crew_members", &[10]).await;
    s.conn.release_subscription("a").expect("release");
    s.conn
        .conn()
        .batch_execute(
            "UPDATE _connetto_subscription SET stopped_at = stopped_at - 100000 WHERE id = 'a'",
        )
        .expect("grace ran out");
    s.conn
        .hold_subscription("a")
        .expect("re-claim before retirement");
    s.conn.unsubscribe("c").await.expect("unsubscribe c");
    assert_eq!(order_ids(&mut s.conn), [1, 2]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_whose_grace_ran_out_holds_nothing() {
    let mut s = Session::connected().await;
    s.conn
        .subscribe_spec_with_grace(
            "a",
            SubscriptionSpec::new(ORDERS),
            core::time::Duration::ZERO,
        )
        .await
        .expect("subscribe");
    s.snapshot("a", vec![inserts("orders", &[1])]).await;
    s.holding("b", ORDERS, "orders", &[1]).await;
    s.conn.release_subscription("a").expect("release");
    assert_eq!(
        holdings(&mut s.conn),
        held(&[("b", "orders", &[1])]),
        "a zero grace runs out at the release"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_element_drop_or_a_kept_release_releases_only_its_holdings() {
    let Session {
        conn, mut server, ..
    } = Session::connected_with_tuning(
        SyncTuning::default().with_watch_grace(core::time::Duration::ZERO),
    )
    .await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    let pump = tokio::spawn(pump);
    let mut events = client.events();
    let (first, first_id) = live_holding(
        &client,
        &mut server,
        HeldOrders(-2),
        Lifetime::Element,
        &[1],
        1,
    )
    .await;
    let (second, second_id) = live_holding(
        &client,
        &mut server,
        HeldOrders(-1),
        Lifetime::Element,
        &[1],
        2,
    )
    .await;
    let (kept, kept_id) =
        live_holding(&client, &mut server, HeldOrders(0), Lifetime::Kept, &[1], 3).await;
    drop(first);
    released(&mut events, &first_id).await;
    assert_eq!(
        client.with_conn(holdings).await.expect("holdings"),
        held(&[(&second_id, "orders", &[1]), (&kept_id, "orders", &[1])])
    );
    drop(kept);
    released(&mut events, &kept_id).await;
    assert_eq!(
        client.with_conn(holdings).await.expect("holdings"),
        held(&[(&second_id, "orders", &[1]), (&kept_id, "orders", &[1])]),
        "the declaration holds its subscription past its last handle"
    );
    client.release(&HeldOrders(0)).await.expect("release kept");
    assert_eq!(
        client.with_conn(holdings).await.expect("holdings"),
        held(&[(&second_id, "orders", &[1])])
    );
    drop((second, client, server));
    pump.await.expect("pump ends");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn releasing_one_declaration_preserves_an_element_and_another_declaration() {
    let Session {
        conn, mut server, ..
    } = Session::connected_with_tuning(
        SyncTuning::default().with_watch_grace(core::time::Duration::ZERO),
    )
    .await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    let pump = tokio::spawn(pump);
    let mut events = client.events();
    let (element, first_id) = live_holding(
        &client,
        &mut server,
        HeldOrders(0),
        Lifetime::Element,
        &[1],
        1,
    )
    .await;
    let first_kept = client
        .live(HeldOrders(0), Lifetime::Kept)
        .await
        .expect("keep first");
    let (second_kept, second_id) =
        live_holding(&client, &mut server, HeldOrders(1), Lifetime::Kept, &[2], 2).await;
    drop(first_kept);
    client
        .release(&HeldOrders(0))
        .await
        .expect("release first declaration");
    assert_eq!(
        client.with_conn(holdings).await.expect("holdings"),
        held(&[(&first_id, "orders", &[1]), (&second_id, "orders", &[2])]),
        "the element still holds the first subscription"
    );
    drop(element);
    released(&mut events, &first_id).await;
    assert_eq!(
        client.with_conn(holdings).await.expect("holdings"),
        held(&[(&second_id, "orders", &[2])])
    );
    drop((second_kept, client, server));
    pump.await.expect("pump ends");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offline_unsubscribe_releases_its_holdings() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.holding("b", ORDERS, "orders", &[2]).await;
    let mut conn = s.offline().await;
    conn.unsubscribe("a").await.expect("offline unsubscribe");
    assert_eq!(holdings(&mut conn), held(&[("b", "orders", &[2])]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resync_releases_its_holdings_and_its_replacement_takes_them_back() {
    for reason in [
        FullResyncReason::CursorOutsideRetention,
        FullResyncReason::SnapshotInterrupted,
        FullResyncReason::AuthorizationChange,
    ] {
        let mut s = Session::connected().await;
        s.holding("a", ORDERS, "orders", &[1, 2]).await;
        s.holding("b", ORDERS, "orders", &[1, 2]).await;
        s.resync("a", reason.clone()).await;
        assert_eq!(
            holdings(&mut s.conn),
            held(&[("b", "orders", &[1, 2])]),
            "{reason:?} releases a's holdings and only a's"
        );
        s.snapshot("a", vec![inserts("orders", &[2])]).await;
        assert_eq!(
            holdings(&mut s.conn),
            held(&[("a", "orders", &[2]), ("b", "orders", &[1, 2])]),
            "{reason:?}'s replacement holds what it delivers"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_truncate_releases_every_holding_on_the_table() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.holding("b", ORDERS, "orders", &[1, 2]).await;
    s.holding("m", "SELECT * FROM crew_members", "crew_members", &[10])
        .await;
    s.resync(
        "a",
        FullResyncReason::TableTruncated {
            table: "ORDERS".to_owned(),
        },
    )
    .await;
    assert_eq!(
        holdings(&mut s.conn),
        held(&[("m", "crew_members", &[10])]),
        "the table is empty upstream, so no subscription holds a row of it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cursor_beyond_history_releases_every_holding_once_per_connection() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.holding("m", "SELECT * FROM crew_members", "crew_members", &[10])
        .await;
    s.resync("a", FullResyncReason::CursorBeyondHistory).await;
    assert!(holdings(&mut s.conn).is_empty());
    s.snapshot("a", vec![inserts("orders", &[1])]).await;
    s.resync("m", FullResyncReason::CursorBeyondHistory).await;
    assert_eq!(
        holdings(&mut s.conn),
        held(&[("a", "orders", &[1])]),
        "a later notice spares what an earlier replacement delivered"
    );
    s.snapshot("m", vec![inserts("crew_members", &[10])]).await;
    assert_eq!(
        holdings(&mut s.conn),
        held(&[("a", "orders", &[1]), ("m", "crew_members", &[10])])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_writes_and_their_answers_leave_the_holdings_alone() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1, 2, 3]).await;
    diesel::insert_into(orders::table)
        .values((orders::id.eq(9), orders::quantity.eq(1)))
        .execute(s.conn.conn())
        .expect("local insert");
    diesel::update(orders::table.find(1))
        .set(orders::quantity.eq(8))
        .execute(s.conn.conn())
        .expect("local update");
    diesel::delete(orders::table.find(2))
        .execute(s.conn.conn())
        .expect("local delete");
    let applied = s.conn.push().await.expect("push").expect("a write");
    s.control(
        ControlMessage::MutationApplied(MutationApplied {
            client_seq: applied,
        }),
        "the acknowledgement",
        |event| matches!(event, ClientEvent::MutationApplied { .. }),
    )
    .await;
    diesel::update(orders::table.find(3))
        .set(orders::quantity.eq(4))
        .execute(s.conn.conn())
        .expect("a write the server refuses");
    let refused = s.conn.push().await.expect("push").expect("a write");
    s.control(
        ControlMessage::MutationReject(MutationReject {
            client_seq: refused,
            reason: MutationRejectReason::Unauthorized,
        }),
        "the rejection",
        |event| matches!(event, ClientEvent::MutationRejected { .. }),
    )
    .await;
    assert_eq!(
        holdings(&mut s.conn),
        held(&[("a", "orders", &[1, 2, 3])]),
        "a local write, its push and its answer hold nothing and release nothing"
    );

    s.live(
        "a",
        Patch::default()
            .insert("orders", 9)
            .update("orders", 1, 8)
            .delete("orders", 2),
    )
    .await;
    assert_eq!(
        holdings(&mut s.conn),
        held(&[("a", "orders", &[1, 3, 9])]),
        "the echo holds the inserted row and releases the one deleted locally"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_departure_takes_a_row_only_once_no_holding_keeps_it() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1, 2]).await;
    s.holding("b", ORDERS, "orders", &[1]).await;
    s.live(
        "a",
        Patch::default().depart("orders", 1).depart("orders", 2),
    )
    .await;
    assert_eq!(
        order_ids(&mut s.conn),
        vec![1],
        "b still holds row 1, nothing holds row 2"
    );
    s.live("b", Patch::default().depart("orders", 1)).await;
    assert!(order_ids(&mut s.conn).is_empty(), "the last holding went");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_departure_spares_an_unsent_write() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    diesel::update(orders::table.find(1))
        .set(orders::quantity.eq(9))
        .execute(s.conn.conn())
        .expect("a local write");
    s.live("a", Patch::default().depart("orders", 1)).await;
    assert_eq!(
        order_ids(&mut s.conn),
        vec![1],
        "the row waits for its write's answer"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tidy_takes_a_row_no_frame_delivered_to_a_live_subscription() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.live("ended", Patch::default().insert("orders", 2)).await;
    s.conn.tidy().expect("tidy");
    assert_eq!(
        order_ids(&mut s.conn),
        vec![1],
        "row 2 matches a's filter, but no frame addressed to a delivered it"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tidy_takes_an_acknowledged_write_to_a_table_no_subscription_reads() {
    let mut s = Session::connected().await;
    diesel::insert_into(orders::table)
        .values((orders::id.eq(7), orders::quantity.eq(1)))
        .execute(s.conn.conn())
        .expect("a local write");
    s.conn.tidy().expect("tidy while unsent");
    assert_eq!(order_ids(&mut s.conn), vec![7], "the outbox keeps it");
    let seq = s.conn.push().await.expect("push").expect("a write");
    s.conn.tidy().expect("tidy while queued");
    assert_eq!(order_ids(&mut s.conn), vec![7], "the queue keeps it");
    s.control(
        ControlMessage::MutationApplied(MutationApplied { client_seq: seq }),
        "the acknowledgement",
        |event| matches!(event, ClientEvent::MutationApplied { .. }),
    )
    .await;
    s.conn.tidy().expect("tidy once answered");
    assert!(
        order_ids(&mut s.conn).is_empty(),
        "nothing holds an answered write no subscription reads (O8, B3)"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resync_keeps_its_rows_until_its_replacement_ends() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1, 2]).await;
    s.resync("a", FullResyncReason::CursorOutsideRetention)
        .await;
    assert_eq!(
        order_ids(&mut s.conn),
        vec![1, 2],
        "the rows stay on screen while the replacement streams"
    );
    s.snapshot("a", vec![inserts("orders", &[2])]).await;
    assert_eq!(
        order_ids(&mut s.conn),
        vec![2],
        "what the replacement did not bring back goes at its end"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resync_takes_an_answered_write_its_replacement_did_not_bring() {
    let compound = "SELECT * FROM orders WHERE id = 1 UNION SELECT * FROM orders WHERE id = 2";
    for query in [ORDERS, compound] {
        let mut s = Session::connected().await;
        s.holding("a", ORDERS, "orders", &[1]).await;
        s.holding("b", query, "orders", &[]).await;
        diesel::insert_into(orders::table)
            .values((orders::id.eq(7), orders::quantity.eq(1)))
            .execute(s.conn.conn())
            .expect("a local write");
        let seq = s.conn.push().await.expect("push").expect("a write");
        s.control(
            ControlMessage::MutationApplied(MutationApplied { client_seq: seq }),
            "the acknowledgement",
            |event| matches!(event, ClientEvent::MutationApplied { .. }),
        )
        .await;
        s.resync("b", FullResyncReason::AuthorizationChange).await;
        s.snapshot("b", Vec::new()).await;
        assert_eq!(
            order_ids(&mut s.conn),
            vec![1],
            "{query}: the replacement is the server's whole answer for orders, \
             so the answered write no holding names goes and a's row stays"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_truncate_of_a_table_the_replica_lacks_takes_nothing() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.holding("b", ORDERS, "orders", &[]).await;
    s.resync(
        "b",
        FullResyncReason::TableTruncated {
            table: "server_only".to_owned(),
        },
    )
    .await;
    assert_eq!(order_ids(&mut s.conn), vec![1]);
    assert_eq!(holdings(&mut s.conn), held(&[("a", "orders", &[1])]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_truncate_whose_holdings_cannot_be_released_keeps_them() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    s.holding("b", ORDERS, "orders", &[]).await;
    refuse(&mut s.conn, "DELETE", "_connetto_holding");
    s.server
        .send_control(ControlMessage::FullResyncRequired(FullResyncRequired {
            sub_id: "b".to_owned(),
            reason: FullResyncReason::TableTruncated {
                table: "orders".to_owned(),
            },
        }))
        .await
        .expect("send the notice");
    s.conn
        .pump_one()
        .await
        .expect_err("the replica refuses a's release");
    assert_eq!(holdings(&mut s.conn), held(&[("a", "orders", &[1])]));
    assert_eq!(order_ids(&mut s.conn), vec![1]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resync_whose_holdings_cannot_be_released_keeps_them() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    refuse(&mut s.conn, "DELETE", "_connetto_holding");
    s.server
        .send_control(ControlMessage::FullResyncRequired(FullResyncRequired {
            sub_id: "a".to_owned(),
            reason: FullResyncReason::AuthorizationChange,
        }))
        .await
        .expect("send the notice");
    s.conn
        .pump_one()
        .await
        .expect_err("the replica refuses the release");
    assert_eq!(holdings(&mut s.conn), held(&[("a", "orders", &[1])]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_truncate_whose_rows_cannot_go_fails_and_keeps_them() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    refuse(&mut s.conn, "DELETE", "orders");
    s.server
        .send_control(ControlMessage::FullResyncRequired(FullResyncRequired {
            sub_id: "a".to_owned(),
            reason: FullResyncReason::TableTruncated {
                table: "orders".to_owned(),
            },
        }))
        .await
        .expect("send the notice");
    s.conn
        .pump_one()
        .await
        .expect_err("the replica refuses the delete");
    assert_eq!(order_ids(&mut s.conn), vec![1]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_whose_pass_cannot_delete_fails_its_end() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1, 2]).await;
    s.resync("a", FullResyncReason::CursorOutsideRetention)
        .await;
    s.control(
        ControlMessage::SnapshotBegin(SnapshotBegin {
            sub_id: "a".to_owned(),
        }),
        "the replacement's begin",
        |event| matches!(event, ClientEvent::SnapshotBegin { .. }),
    )
    .await;
    refuse(&mut s.conn, "DELETE", "orders");
    let cursor = s.next_cursor();
    s.server
        .send_control(ControlMessage::SnapshotEnd(SnapshotEnd {
            sub_id: "a".to_owned(),
            cursor,
        }))
        .await
        .expect("send the end");
    s.conn
        .pump_one()
        .await
        .expect_err("the replica refuses the pass");
    assert_eq!(order_ids(&mut s.conn), vec![1, 2]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_attach_whose_pass_cannot_delete_fails() {
    let mut s = Session::connected().await;
    s.holding("a", ORDERS, "orders", &[1]).await;
    let mut conn = s.offline().await;
    conn.unsubscribe("a").await.expect("offline unsubscribe");
    refuse(&mut conn, "DELETE", "orders");
    let (mut server, client_end) = loopback();
    let acked = tokio::spawn(async move {
        ack_handshake(&mut server).await;
        server
    });
    conn.attach(client_end)
        .await
        .expect_err("the replica refuses the pass the ended record owes");
    drop(acked.await.expect("the handshake task"));
    assert_eq!(order_ids(&mut conn), vec![1]);
}

/// A durable replica reopened at a newer major (R31), which needs a key store.
#[cfg(feature = "native-auth")]
mod rebuild {
    use connetto_client::{
        ClientBuilder, ConnettoConnection, DataDir, MemoryRefreshStore, SyncSchema,
    };
    use connetto_core::MAJOR_DIRECTIVE;
    use connetto_core::schema::SchemaBundle;
    use connetto_server::LoopbackTransport;

    use super::{DDL, ORDERS, Session, held, holdings};

    fn schema_at(major: u32) -> SyncSchema {
        SyncSchema::new(
            SchemaBundle::new(
                format!("{MAJOR_DIRECTIVE} {major}\n-- holdings"),
                "",
                connetto_core::ReplicaCopy::new(
                    DDL,
                    Vec::<(String, String)>::new(),
                    Vec::<String>::new(),
                ),
                None::<&str>,
            )
            .expect("the source declares its major"),
        )
    }

    async fn open_at(dir: &tempfile::TempDir, major: u32) -> ConnettoConnection<LoopbackTransport> {
        let credential = crate::support::held("holdings");
        let store = crate::support::key_store(&credential).await;
        ClientBuilder::new(
            schema_at(major),
            crate::support::NeverDial::<LoopbackTransport>::default(),
        )
        .signed_in(credential)
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .open_driven()
        .await
        .expect("open with no server")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_major_rebuild_drops_the_holdings_with_the_rows() {
        let dir = tempfile::tempdir().expect("temp dir");
        let mut s = Session::attach(open_at(&dir, 1).await).await;
        s.holding("a", ORDERS, "orders", &[1]).await;
        assert_eq!(holdings(&mut s.conn), held(&[("a", "orders", &[1])]));
        drop(s.offline().await);

        let mut rebuilt = open_at(&dir, 2).await;
        assert!(
            holdings(&mut rebuilt).is_empty(),
            "the rebuild drops the synced rows, the records and their holdings together"
        );
    }
}
