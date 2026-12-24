//! Photo surface browser tests for the leptos web demo.
//!
//! COUPLING: `SchemaVersion` hashes the schema and the policies this demo
//! includes, and they are the same documents in `examples/deployment` that the
//! browser-stack server applies, so there is nothing to keep in sync. The
//! first test still detects drift: it fails at the WebSocket handshake the
//! instant the client's version stops matching the server's.
//!
//! Each DB worker instantiates the test's compiled Wasm module with its own boot identity.
//! Distinct database names separate records within the origin-wide `sahpool`.

#![cfg(all(target_arch = "wasm32", feature = "web"))]

mod common;

use common::{connect_tab, spawn_worker, stage, walk_login_as};
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct PhotosById;

impl connetto_client::LiveSpec for PhotosById {
    const NAME: &'static str = "photos_by_id";
    type Row = Photo;
    type Handle = LiveQuery<Photo>;

    fn query<T>(
        &self,
    ) -> impl connetto_client::Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: connetto_core::traits::Transport + connetto_core::traits::MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        photos::table.order(photos::id).select(Photo::as_select())
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct OrdersById;

impl connetto_client::LiveSpec for OrdersById {
    const NAME: &'static str = "orders_by_id";
    type Row = Order;
    type Handle = LiveQuery<Order>;

    fn query<T>(
        &self,
    ) -> impl connetto_client::Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: connetto_core::traits::Transport + connetto_core::traits::MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        orders::table.order(orders::id).select(Order::as_select())
    }
}

use connetto_client::{Auth, ClientEvent, ConnettoClient, LiveQuery};
use connetto_demo_support::web::served_glue_url as glue_url;
use connetto_file_core::{FileId, MimeClass};
use connetto_leptos_demo::{AUTH_BASE, auth_landing};
use connetto_web::auth::{
    AccountStore, Acquired, BrowserAuthenticator, LOGIN_CHANNEL, LoginMessage, deliver_login_code,
};
use connetto_web::storage::ReplicaStorage;
use connetto_web::{TabResolved, locks, workers};
use diesel::prelude::*;
use futures_channel::oneshot;
use js_sys::{Array, Uint8Array};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::{JsFuture, spawn_local};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::{BroadcastChannel, DedicatedWorkerGlobalScope, MessageEvent};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const AUTH_PROVIDER: &str = "dev_idp";
const AUTH_USERNAME: &str = "startup";

const SUITE_LOCK_ALIGN: &str = "connetto-leptos-photo-suite-align";
const SUITE_LOCK_PHOTO: &str = "connetto-leptos-photo-suite-photo";

diesel::table! {
    orders (id) {
        id -> rosetta_uuid::sql_types::Uuid,
        owner_id -> rosetta_uuid::sql_types::Uuid,
        quantity -> diesel::sql_types::BigInt,
        created_at -> diesel::sql_types::Timestamp,
    }
}

diesel::table! {
    photos (id) {
        id -> rosetta_uuid::sql_types::Uuid,
        order_id -> rosetta_uuid::sql_types::Uuid,
        owner_id -> rosetta_uuid::sql_types::Uuid,
        content_id -> diesel::sql_types::Binary,
        content_state -> diesel::sql_types::Nullable<diesel::sql_types::Text>,
    }
}

#[derive(Queryable, Selectable, Debug, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[diesel(table_name = orders)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Order {
    id: rosetta_uuid::Uuid,
    owner_id: rosetta_uuid::Uuid,
    quantity: i64,
}

#[derive(Queryable, Selectable, Debug, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[diesel(table_name = photos)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Photo {
    id: rosetta_uuid::Uuid,
    order_id: rosetta_uuid::Uuid,
    owner_id: rosetta_uuid::Uuid,
    content_id: Vec<u8>,
    content_state: Option<String>,
}

fn play_the_tab() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    if INSTALLED.swap(true, Ordering::Relaxed) {
        return;
    }
    let ch = BroadcastChannel::new(LOGIN_CHANNEL).expect("login channel");
    let cb = wasm_bindgen::closure::Closure::<dyn FnMut(MessageEvent)>::new(|e: MessageEvent| {
        let Some(text) = e.data().as_string() else {
            return;
        };
        let Ok(LoginMessage::Request { url }) = serde_json::from_str::<LoginMessage>(&text) else {
            return;
        };
        spawn_local(async move {
            let (code, state) = walk_login_as(&url, AUTH_USERNAME).await;
            deliver_login_code(&code, &state).expect("deliver login code");
        });
    });
    ch.set_onmessage(Some(cb.as_ref().unchecked_ref()));
    cb.forget();
    std::mem::forget(ch);
}

async fn mint_session() -> (String, rosetta_uuid::Uuid) {
    let storage = ReplicaStorage::in_memory().expect("take the in-memory VFS");
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let db = format!("leptos-photo-mint-{n}.sqlite");
    let store = AccountStore::open(&storage.db_url(&db)).expect("account index");
    let auth =
        BrowserAuthenticator::new(&Auth::new(AUTH_BASE, AUTH_PROVIDER), auth_landing(), None);
    let pending = match auth.acquire(&store).await.expect("acquire") {
        Acquired::NeedLogin(p) => p,
        Acquired::Access(_) => panic!("fresh index cannot refresh silently"),
    };
    let (code, state) = walk_login_as(&pending.login_url, AUTH_USERNAME).await;
    let session = auth
        .complete(&pending, &code, &state, &store)
        .await
        .expect("complete login");
    drop(store);
    storage.delete_db(&db).ok();
    (session.access_token, session.user_id)
}

fn photo_bytes() -> Vec<u8> {
    const SEED: [u8; 16] = [
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    let mut v = Vec::with_capacity(4096);
    while v.len() < 4096 {
        v.extend_from_slice(&SEED);
    }
    v.truncate(4096);
    v
}

fn blob_of(bytes: &[u8]) -> web_sys::Blob {
    let arr = Uint8Array::from(bytes);
    web_sys::Blob::new_with_u8_array_sequence(&Array::of1(&arr)).expect("blob from bytes")
}

async fn fetch_bytes(url: &str) -> Vec<u8> {
    let scope = js_sys::global()
        .dyn_into::<DedicatedWorkerGlobalScope>()
        .expect("worker");
    let resp: web_sys::Response = JsFuture::from(scope.fetch_with_str(url))
        .await
        .expect("fetch")
        .dyn_into()
        .expect("Response");
    assert!(
        resp.ok(),
        "content fetch at {} returned {}",
        resp.url(),
        resp.status()
    );
    let buf = JsFuture::from(resp.array_buffer().expect("array_buffer promise"))
        .await
        .expect("array buffer");
    Uint8Array::new(&buf).to_vec()
}

/// The alignment proof, version agreement before the photo test.
#[wasm_bindgen_test]
async fn a_tab_order_reaches_the_replica_through_the_demo_boot_path() {
    play_the_tab();
    let _serial = locks::hold_lock(SUITE_LOCK_ALIGN).await;
    let (worker, boot) = spawn_worker(&glue_url(), "db_worker_boot_align");
    if let Err(error) = workers::await_db_worker_ready(&[boot]).await {
        worker.terminate();
        panic!("align readiness rejected {error:?}");
    }
    stage("leptos align worker booted");

    let (_, identity) = mint_session().await;
    let client_id = rosetta_uuid::Uuid::new_v4().to_string();
    let _tab_lock = locks::hold_lock(&locks::tab_lock_name(&client_id)).await;
    let (_content, mut conn) = connect_tab(&client_id).await;
    conn.subscribe("align-orders", "SELECT * FROM orders")
        .await
        .expect("subscribe");
    loop {
        let event = conn.pump_one().await.expect("pump");
        assert_ne!(event, ClientEvent::Closed, "connection closed early");
        if matches!(event, ClientEvent::SnapshotEnd { .. }) {
            break;
        }
    }
    stage("orders subscription ready");

    let (client, pump) = ConnettoClient::with_pump(conn);
    let (done_tx, done_rx) = oneshot::channel::<()>();
    spawn_local(async move {
        pump.await;
        let _ = done_tx.send(());
    });

    let mut live: LiveQuery<Order> = client
        .live(OrdersById, connetto_client::Lifetime::Element)
        .await
        .expect("live query");

    let qty = 77_i64;
    let id_str = identity;
    client
        .with_conn(move |conn| {
            diesel::insert_into(orders::table)
                .values((orders::owner_id.eq(id_str), orders::quantity.eq(qty)))
                .execute(conn.conn())
        })
        .await
        .expect("gate not locked")
        .expect("order insert");
    client.replay_pending().await.expect("replay pending");
    stage("order written");

    loop {
        if live.rows().iter().any(|o| o.quantity == qty) {
            break;
        }
        live.changed().await.expect("live refresh");
    }
    stage("order arrived — version agreement confirmed");

    drop(live);
    drop(client);
    done_rx.await.expect("pump exited");
    worker.terminate();
}

/// The photo round trip.
#[wasm_bindgen_test]
async fn a_photo_round_trips_through_stage_commit_resolve_and_http_fetch() {
    play_the_tab();
    let _serial = locks::hold_lock(SUITE_LOCK_PHOTO).await;
    let (worker, boot) = spawn_worker(&glue_url(), "db_worker_photo_boot");
    if let Err(error) = workers::await_db_worker_ready(&[boot]).await {
        worker.terminate();
        panic!("photo readiness rejected {error:?}");
    }
    stage("leptos photo worker booted");

    let (_, identity) = mint_session().await;
    let client_id = rosetta_uuid::Uuid::new_v4().to_string();
    let _tab_lock = locks::hold_lock(&locks::tab_lock_name(&client_id)).await;
    let (content, mut conn) = connect_tab(&client_id).await;
    conn.subscribe("photo-test-photos", "SELECT * FROM photos")
        .await
        .expect("subscribe");
    loop {
        let event = conn.pump_one().await.expect("pump");
        assert_ne!(event, ClientEvent::Closed, "connection closed early");
        if matches!(event, ClientEvent::SnapshotEnd { .. }) {
            break;
        }
    }
    stage("photos subscription ready");

    let (client, pump) = ConnettoClient::with_pump(conn);
    let (done_tx, done_rx) = oneshot::channel::<()>();
    spawn_local(async move {
        pump.await;
        let _ = done_tx.send(());
    });

    let mut live: LiveQuery<Photo> = client
        .live(PhotosById, connetto_client::Lifetime::Element)
        .await
        .expect("live query");

    let bytes = photo_bytes();
    let blob = blob_of(&bytes);
    let (file_id, photo_id) = content
        .stage(&blob, MimeClass::Jpeg, &client, |conn, file_id| {
            conn.transaction(|conn| {
                let before_orders: std::collections::HashSet<rosetta_uuid::Uuid> = orders::table
                    .select(orders::id)
                    .load::<rosetta_uuid::Uuid>(conn)?
                    .into_iter()
                    .collect();
                diesel::insert_into(orders::table)
                    .values((orders::owner_id.eq(identity), orders::quantity.eq(1_i64)))
                    .execute(conn)?;
                let order_id = orders::table
                    .select(orders::id)
                    .load::<rosetta_uuid::Uuid>(conn)?
                    .into_iter()
                    .find(|id| !before_orders.contains(id))
                    .expect("minted order id");
                let before_photos: std::collections::HashSet<rosetta_uuid::Uuid> = photos::table
                    .select(photos::id)
                    .load::<rosetta_uuid::Uuid>(conn)?
                    .into_iter()
                    .collect();
                diesel::insert_into(photos::table)
                    .values((
                        photos::order_id.eq(order_id),
                        photos::owner_id.eq(identity),
                        photos::content_id.eq(file_id.as_bytes().to_vec()),
                        photos::content_state.eq::<Option<String>>(None),
                    ))
                    .execute(conn)?;
                Ok::<rosetta_uuid::Uuid, diesel::result::Error>(
                    photos::table
                        .select(photos::id)
                        .load::<rosetta_uuid::Uuid>(conn)?
                        .into_iter()
                        .find(|id| !before_photos.contains(id))
                        .expect("minted photo id"),
                )
            })
        })
        .await
        .expect("stage photo and insert rows");
    client.replay_pending().await.expect("send mutation");
    assert_eq!(file_id, FileId::from_chunks([bytes.as_slice()]));
    stage("photo staged");

    let available = loop {
        if let Some(p) = live
            .rows()
            .iter()
            .find(|p| p.id == photo_id && p.content_state.as_deref() == Some("available"))
            .cloned()
        {
            break p;
        }
        live.changed().await.expect("live refresh");
    };
    assert_eq!(available.owner_id, identity);
    assert_eq!(available.content_id, file_id.as_bytes().to_vec());
    stage("photo available");

    let url = match content.resolve(file_id).await {
        TabResolved::Remote { url } => url,
        TabResolved::Local { .. } => panic!("uploaded photo must resolve to server"),
        TabResolved::Unavailable => panic!("available photo must resolve"),
    };
    assert_eq!(fetch_bytes(&url).await, bytes);
    stage("photo bytes verified");

    drop(live);
    drop(content);
    drop(client);
    done_rx.await.expect("pump exited");
    worker.terminate();
}
