//! Multi-context leader election: two candidate contexts race for one leader
//! lock, the winner owns the dedicated DB worker, and dropping the leader
//! promotes the survivor, which spawns a replacement worker and serves the tab
//! a row written while the topology had no worker at all.
//!

#![cfg(target_arch = "wasm32")]

mod common;

use connetto_wasm_smoke::build::{self, Once};
use connetto_wasm_smoke::workers::demo_schema;
use core::time::Duration;
use wasm_bindgen::JsCast;

use connetto_client::reconnect::ReconnectPolicy;
use connetto_client::{ClientBuilder, ClientEvent, ConnettoConnection, FirstThen, LiveQuery};
use connetto_core::Transport;
use connetto_wasm_smoke::workers::{
    DB_ALIVE_LOCK, DEMO_WS_URL, announce_tab, await_db_worker_ready, sleep, tab_wire_factory,
};
use connetto_wasm_smoke::{BrowserSocket, MessageTransport, leader, locks};
use diesel::prelude::*;

use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::BroadcastChannel;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct OrdersById;

impl connetto_client::LiveSpec for OrdersById {
    const NAME: &'static str = "orders_by_id";
    type Row = Order;
    type Handle = connetto_client::LiveQuery<Order>;

    fn query<T>(
        &self,
    ) -> impl connetto_client::dsl::Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: connetto_core::Transport + connetto_core::traits::MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        orders::table.order(orders::id)
    }
}

/// Progress marker for diagnosing a harness timeout: the stages appear in
/// the captured console output.
fn stage(message: &str) {
    web_sys::console::log_1(&message.into());
}

/// Relay the workers' breadcrumbs into the page console.
fn relay_worker_breadcrumbs() {
    let channel = web_sys::BroadcastChannel::new("connetto-debug").expect("broadcast channel");
    let on_message = wasm_bindgen::closure::Closure::<dyn FnMut(web_sys::MessageEvent)>::new(
        |event: web_sys::MessageEvent| {
            web_sys::console::log_1(&event.data());
        },
    );
    channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    on_message.forget();
    // The channel itself must outlive the test to keep delivering.
    core::mem::forget(channel);
}

diesel::table! {
    orders (id) {
        id -> rosetta_uuid::sql_types::Uuid,
        owner_id -> rosetta_uuid::sql_types::Uuid,
        quantity -> diesel::sql_types::BigInt,
        created_at -> diesel::sql_types::Timestamp,
    }
}

#[derive(Queryable, Selectable, Debug, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[diesel(table_name = orders)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Order {
    id: rosetta_uuid::Uuid,
    owner_id: rosetta_uuid::Uuid,
    quantity: i64,
    created_at: String,
}

/// Base for row ids unique across smoke runs, in the election test's band.
fn unique_base() -> i64 {
    #[allow(
        clippy::cast_possible_truncation,
        reason = "Date::now in milliseconds fits i64 until the year 285428751"
    )]
    let millis = js_sys::Date::now() as i64;
    70_000_000_000 + millis
}

/// The served URL of this test's wasm-bindgen glue module.
fn glue_url() -> String {
    let found = js_sys::eval(
        r#"performance.getEntriesByType("resource").map((e) => e.name).find((n) => n.endsWith("_bg.wasm"))"#,
    )
    .expect("query resource entries")
    .as_string()
    .expect("a loaded wasm resource entry");
    let base = found.strip_suffix("_bg.wasm").expect("wasm suffix");
    format!("{base}.js")
}

async fn connect_server(
    token: String,
    identity: &rosetta_uuid::Uuid,
) -> ConnettoConnection<BrowserSocket> {
    let transport = BrowserSocket::connect(DEMO_WS_URL)
        .await
        .expect("connect to connetto-server");
    ClientBuilder::new(demo_schema(), Once::new(transport))
        .signed_in(build::held(token, identity))
        .connect_driven()
        .await
        .expect("client connect")
}

/// Pump `conn` until an event matches `pred`. The harness timeout bounds
/// the wait.
async fn pump_until<T>(
    conn: &mut ConnettoConnection<T>,
    pred: impl Fn(&ClientEvent) -> bool,
) -> ClientEvent
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    loop {
        let event = conn.pump_one().await.expect("pump");
        assert_ne!(event, ClientEvent::Closed, "connection closed early");
        if pred(&event) {
            return event;
        }
    }
}

/// Insert one row through `writer`, minting its id from the `orders` DEFAULT,
/// and fence on a pong. Returns the minted 16-byte id.
async fn write_row(
    writer: &mut ConnettoConnection<BrowserSocket>,
    nonce: u64,
    identity: &rosetta_uuid::Uuid,
) -> rosetta_uuid::Uuid {
    let before: std::collections::HashSet<rosetta_uuid::Uuid> = orders::table
        .select(orders::id)
        .load::<rosetta_uuid::Uuid>(writer.conn())
        .expect("ids before insert")
        .into_iter()
        .collect();
    diesel::insert_into(orders::table)
        .values((orders::owner_id.eq(identity), orders::quantity.eq(5_i64)))
        .execute(writer.conn())
        .expect("writer insert");
    let id = orders::table
        .select(orders::id)
        .load::<rosetta_uuid::Uuid>(writer.conn())
        .expect("ids after insert")
        .into_iter()
        .find(|id| !before.contains(id))
        .expect("the newly minted id");
    writer.push().await.expect("push").expect("mutation sent");
    writer.ping(nonce).await.expect("ping");
    pump_until(
        writer,
        |event| matches!(event, ClientEvent::Pong { nonce: n } if *n == nonce),
    )
    .await;
    id
}

/// Poll `pred` on the executor until it holds, sleeping between checks. The
/// election flips leadership asynchronously, so tests observe it by polling.
async fn poll_until(mut pred: impl FnMut() -> bool) {
    while !pred() {
        sleep(Duration::from_millis(25)).await;
    }
}

#[wasm_bindgen_test]
async fn election_promotes_a_survivor_and_serves_the_tab() {
    let base = unique_base();
    relay_worker_breadcrumbs();
    // Writer and tab share one session so the tab's view is configured for
    // the same owner_id that the writer inserts as.
    let (token, user_id) = common::mint_session().await;

    // A row that exists before anything boots.
    let mut writer = connect_server(token.clone(), &user_id).await;
    let before_id = write_row(&mut writer, 1, &user_id).await;
    stage("writer seeded the first row");

    let glue = glue_url();
    let leader_lock = format!("connetto-leader-{base}");

    // The worker logs in for itself, and only a tab can answer that request.
    common::play_the_tab();

    // Candidate A joins first: the lock is free, so it wins and spawns the
    // first DB worker.
    let membership_a = leader::join(&leader_lock, &glue);
    await_db_worker_ready(&[]).await.expect("db worker ready");
    poll_until(|| membership_a.is_leader()).await;
    stage("candidate a leads, worker one ready");

    // Candidate B joins second and queues behind A: it must not lead while
    // A holds the lock.
    let membership_b = leader::join(&leader_lock, &glue);
    assert!(
        !membership_b.is_leader(),
        "the second candidate cannot lead while the first holds the lock"
    );
    stage("candidate b follows");

    // The tab reconnects through the factory: fresh wire channel per attempt,
    // dead-worker detection through the alive lock.
    let client_id = rosetta_uuid::Uuid::new_v4().to_string();
    let tab_lock = locks::hold_lock(&locks::tab_lock_name(&client_id)).await;
    let wire = format!("connetto-wire-{client_id}-boot");
    let kind = announce_tab(&wire).await.expect("announce the tab");
    let transport = MessageTransport::<BroadcastChannel>::with_peer_liveness(&wire, DB_ALIVE_LOCK)
        .expect("boot wire");
    let policy = ReconnectPolicy::new()
        .with_initial_backoff(Duration::from_millis(50))
        .with_max_backoff(Duration::from_millis(500));
    let (running, pump) = ClientBuilder::new(
        demo_schema().acting_as(kind).relay_mirror(),
        FirstThen::new(transport, tab_wire_factory(client_id.clone(), kind)),
    )
    .with_client_id(client_id.clone())
    .with_reconnect(policy)
    .with_sleeper(sleep)
    .connect_with_pump()
    .await
    .expect("tab connect");
    let tab = running.client().clone();
    wasm_bindgen_futures::spawn_local(pump);
    let mut events = tab.events();
    let mut live: LiveQuery<Order> = tab
        .live(OrdersById, connetto_client::Lifetime::Element)
        .await
        .expect("tab live query");
    while !live.rows().iter().any(|row| row.id == before_id) {
        live.changed().await.expect("tab snapshot refresh");
    }

    // The leader dies: dropping A terminates worker one and releases the
    // leader lock, exactly what the browser does when a leader page's context
    // dies.
    drop(membership_a);
    stage("candidate a resigned");

    // Written while the topology has no worker: only the replacement's cursor
    // resume and oplog catchup can ever deliver this row.
    let missed_id = write_row(&mut writer, 2, &user_id).await;
    writer.close().await.expect("close writer");
    stage("missed row written");

    // B is promoted with no external intervention and spawns worker two.
    poll_until(|| membership_b.is_leader()).await;
    stage("candidate b promoted, worker two spawned");

    // The tab converges on the missed row: the alive lock freed on A's death,
    // the tab reconnected, and worker two served it from the resumed replica.
    while !live.rows().iter().any(|row| row.id == missed_id) {
        live.changed().await.expect("tab failover refresh");
    }
    assert!(
        live.rows().iter().any(|row| row.id == before_id),
        "pre-handover rows survive the leadership swap"
    );
    stage("tab converged through worker two");

    // The handover was observable as a real reconnect.
    let mut reconnected = 0;
    while let Ok(event) = events.try_recv() {
        if matches!(event, ClientEvent::Reconnected) {
            reconnected += 1;
        }
    }
    assert!(
        reconnected >= 1,
        "the tab resumed at least once across the handover"
    );

    drop(membership_b);
    tab_lock.release();
}
