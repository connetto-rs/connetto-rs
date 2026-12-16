//! Two independent clients against the real server: the full client (memory
//! VFS replica, pump under `spawn_local`, typed `live()`) running in a
//! dedicated worker, and a change made by a second client arriving through
//! the real server refreshing the first client's live handle.
//!
//! This pins the baseline the tab proxy work builds on: single-context apps
//! without OPFS persistence need no worker separation. The worker topology
//! adds persistence and multi-tab sharing, not reactivity.
//!

#![cfg(target_arch = "wasm32")]

mod common;

use connetto_client::{ClientBuilder, ClientEvent, ConnettoClient, ConnettoConnection, LiveQuery};
use connetto_wasm_smoke::BrowserSocket;
use connetto_wasm_smoke::build::{self, Once};
use connetto_wasm_smoke::workers::DEMO_WS_URL;
use connetto_wasm_smoke::workers::demo_schema;
use diesel::prelude::*;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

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

async fn connect(token: String, identity: rosetta_uuid::Uuid) -> ConnettoConnection<BrowserSocket> {
    let transport = BrowserSocket::connect(DEMO_WS_URL)
        .await
        .expect("connect to connetto-server");
    ClientBuilder::new(demo_schema(), Once::new(transport))
        .signed_in(build::held(token, &identity))
        .connect_driven()
        .await
        .expect("client connect")
}

#[wasm_bindgen_test]
async fn page_live_query_reloads_on_another_clients_write() {
    let (token, identity) = common::mint_session().await;
    // The observing client runs in a dedicated worker, same as the data tier.
    let (observer, pump) = ConnettoClient::with_pump(connect(token.clone(), identity).await);
    wasm_bindgen_futures::spawn_local(pump);
    let mut live: LiveQuery<Order> = observer
        .live(OrdersById, connetto_client::Lifetime::Element)
        .await
        .expect("typed live query on the page");

    // A second, independent client writes: the change must reach the page
    // through the server (apply to Postgres, replication echo, live patch),
    // never through anything local to the observer.
    // A separate login, so the writer holds its own session rather than
    // superseding the observer's. Same fixed user, so it owns what it writes
    // and the observer, that user too, is allowed to see it.
    let (writer_token, _) = common::mint_session().await;
    let mut writer = connect(writer_token, identity).await;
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
    let id: rosetta_uuid::Uuid = orders::table
        .select(orders::id)
        .load::<rosetta_uuid::Uuid>(writer.conn())
        .expect("ids after insert")
        .into_iter()
        .find(|id| !before.contains(id))
        .expect("minted id");
    writer.push().await.expect("push").expect("mutation sent");
    // The writer has no subscription, and an applied mutation gets no
    // dedicated reply (the CDC echo is the ack, and it goes to subscribers).
    // Fence with a ping: control frames are ordered, so the pong proves the
    // server consumed the mutation frames.
    writer.ping(1).await.expect("ping");
    loop {
        let event = writer.pump_one().await.expect("writer pump");
        if matches!(event, ClientEvent::Pong { nonce: 1 }) {
            break;
        }
        assert_ne!(event, ClientEvent::Closed, "writer closed early");
    }
    writer.close().await.expect("close writer");

    // Active reload: the observer's handle refreshes with no local interaction
    // at all. The snapshot and the echo each bump the handle once, in either
    // interleaving, so wait until the written row is visible. The harness
    // timeout bounds the loop.
    loop {
        if live.rows().iter().any(|row| row.id == id) {
            break;
        }
        live.changed().await.expect("page live refresh");
    }
}
