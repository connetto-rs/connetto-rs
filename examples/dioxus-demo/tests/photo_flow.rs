//! Photo surface browser tests for the dioxus demo, web platform.
//!
//! COUPLING: `SchemaVersion` hashes the schema and the policies this demo
//! includes, and they are the same documents in `examples/deployment` that the
//! browser-stack server applies, so there is nothing to keep in sync. The
//! first test still detects drift: it fails at the WebSocket handshake the
//! instant the client's version stops matching the server's.
//!
//! ISOLATION: each test uses a distinct `db_worker_boot_*` function whose OPFS
//! filenames are unique, so Chrome's delayed `FileSystemSyncAccessHandle`
//! release after `Worker.terminate()` never blocks the next worker's file open.
//! `DB_ALIVE_LOCK` is shared across all connetto workers on the same origin;
//! each test holds its own `SUITE_LOCK_*` that serialises that test's lifecycle
//! and a 200 ms sleep before releasing the lock gives Chrome time to finish the
//! OPFS cleanup before the next worker starts.

#![cfg(target_arch = "wasm32")]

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

use connetto_client::{
    Auth, ClientBuilder, ClientEvent, ConnettoClient, ConnettoConnection, FirstThen, LiveQuery,
};
use connetto_demo_support::{AUTH_BASE, auth_landing, demo_schema};
use connetto_file_core::{FileId, MimeClass};
use connetto_web::auth::{
    AccountStore, Acquired, BrowserAuthenticator, LOGIN_CHANNEL, LoginMessage, deliver_login_code,
};
use connetto_web::storage::ReplicaStorage;
use connetto_web::{MessageTransport, TabContent, TabResolved, locks, workers};
use diesel::prelude::*;
use futures_channel::oneshot;
use js_sys::{Array, Uint8Array};
use std::rc::Rc;
use wasm_bindgen::JsCast;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::{JsFuture, spawn_local};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::{
    BroadcastChannel, DedicatedWorkerGlobalScope, MessageEvent, Request, RequestInit, Worker,
};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const AUTH_PROVIDER: &str = "dev-idp";
/// The suite's own login, so the photos it pins and fetches are its own and
/// not those an earlier suite on the same stack left under a shared name.
const AUTH_USERNAME: &str = "dioxus-photo";

const SUITE_LOCK_ALIGN: &str = "connetto-dioxus-photo-suite-align";
const SUITE_LOCK_PHOTO: &str = "connetto-dioxus-photo-suite-photo";

diesel::table! {
    orders (id) {
        id -> rosetta_uuid::sql_types::Uuid,
        owner_id -> rosetta_uuid::sql_types::Uuid,
        quantity -> diesel::sql_types::BigInt,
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

fn stage(msg: &str) {
    web_sys::console::log_1(&msg.into());
}

fn relay_worker_breadcrumbs() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    if INSTALLED.swap(true, Ordering::Relaxed) {
        return;
    }
    if let Ok(ch) = BroadcastChannel::new("connetto-debug") {
        let cb =
            wasm_bindgen::closure::Closure::<dyn FnMut(MessageEvent)>::new(|e: MessageEvent| {
                web_sys::console::log_1(&e.data());
            });
        ch.set_onmessage(Some(cb.as_ref().unchecked_ref()));
        cb.forget();
        std::mem::forget(ch);
    }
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
            let (code, state) = walk_login(&url).await;
            deliver_login_code(&code, &state).expect("deliver login code");
        });
    });
    ch.set_onmessage(Some(cb.as_ref().unchecked_ref()));
    cb.forget();
    std::mem::forget(ch);
}

async fn global_fetch_str(url: &str) -> web_sys::Response {
    let promise = js_sys::global()
        .dyn_into::<DedicatedWorkerGlobalScope>()
        .map(|w| w.fetch_with_str(url))
        .unwrap_or_else(|_| web_sys::window().expect("window").fetch_with_str(url));
    JsFuture::from(promise)
        .await
        .expect("fetch")
        .dyn_into()
        .expect("Response")
}

/// A fetch that reports a rejection instead of panicking on it, for URLs
/// that no longer serve.
async fn global_fetch_maybe(url: &str) -> Result<web_sys::Response, wasm_bindgen::JsValue> {
    let promise = js_sys::global()
        .dyn_into::<DedicatedWorkerGlobalScope>()
        .map(|w| w.fetch_with_str(url))
        .unwrap_or_else(|_| web_sys::window().expect("window").fetch_with_str(url));
    JsFuture::from(promise).await?.dyn_into()
}

async fn global_fetch_req(req: &Request) -> web_sys::Response {
    let promise = js_sys::global()
        .dyn_into::<DedicatedWorkerGlobalScope>()
        .map(|w| w.fetch_with_request(req))
        .unwrap_or_else(|_| web_sys::window().expect("window").fetch_with_request(req));
    JsFuture::from(promise)
        .await
        .expect("fetch req")
        .dyn_into()
        .expect("Response")
}

async fn walk_login(login_url: &str) -> (String, String) {
    let resp = global_fetch_str(login_url).await;
    let form_url = resp.url();
    let init = RequestInit::new();
    init.set_method("POST");
    init.set_body(&JsValue::from_str(&format!("username={AUTH_USERNAME}")));
    let req = Request::new_with_str_and_init(&form_url, &init).expect("login request");
    req.headers()
        .set("content-type", "application/x-www-form-urlencoded")
        .expect("header");
    let resp = global_fetch_req(&req).await;
    assert!(
        resp.ok(),
        "login chain ended at {} with status {}",
        resp.url(),
        resp.status()
    );
    let final_url = resp.url();
    let parsed = web_sys::Url::new(&final_url).expect("parse url");
    let params = parsed.search_params();
    (
        params
            .get("code")
            .unwrap_or_else(|| panic!("no code in {final_url}")),
        params
            .get("state")
            .unwrap_or_else(|| panic!("no state in {final_url}")),
    )
}

async fn mint_session() -> (String, rosetta_uuid::Uuid) {
    let storage = ReplicaStorage::in_memory().expect("take the in-memory VFS");
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let db = format!("dioxus-photo-mint-{n}.sqlite");
    let store = AccountStore::open(&storage.db_url(&db)).expect("account index");
    let auth =
        BrowserAuthenticator::new(&Auth::new(AUTH_BASE, AUTH_PROVIDER), auth_landing(), None);
    let pending = match auth.acquire(&store).await.expect("acquire") {
        Acquired::NeedLogin(p) => p,
        Acquired::Access(_) => panic!("fresh index cannot refresh silently"),
    };
    let (code, state) = walk_login(&pending.login_url).await;
    let session = auth
        .complete(&pending, &code, &state, &store)
        .await
        .expect("complete login");
    drop(store);
    storage.delete_db(&db).ok();
    (session.access_token, session.user_id)
}

fn glue_url() -> String {
    let found = js_sys::eval(
        r#"performance.getEntriesByType("resource").map(e=>e.name).find(n=>n.endsWith("_bg.wasm"))"#,
    )
    .expect("resource entries")
    .as_string()
    .expect("wasm resource entry");
    let base = found.strip_suffix("_bg.wasm").expect("wasm suffix");
    format!("{base}.js")
}

fn spawn_worker(glue_url: &str, boot_fn: &str) -> Worker {
    let wasm_url = glue_url
        .strip_suffix(".js")
        .map_or_else(|| format!("{glue_url}_bg.wasm"), |b| format!("{b}_bg.wasm"));
    let src = format!(
        "const ch=new BroadcastChannel('connetto-debug');\n\
         try{{\n  const mod=await import({g:?});\n  await mod.default({{module_or_path:{w:?}}});\n  await mod.{f}();\n}}catch(e){{\n  ch.postMessage('dioxus worker FAILED: '+e);\n  throw e;\n}}",
        g = glue_url,
        w = wasm_url,
        f = boot_fn,
    );
    let parts = Array::of1(&JsValue::from_str(&src));
    let opts = web_sys::BlobPropertyBag::new();
    opts.set_type("text/javascript");
    let blob = web_sys::Blob::new_with_str_sequence_and_options(&parts, &opts).expect("blob");
    let url = web_sys::Url::create_object_url_with_blob(&blob).expect("object url");
    let worker_opts = web_sys::WorkerOptions::new();
    worker_opts.set_type(web_sys::WorkerType::Module);
    let w = Worker::new_with_options(&url, &worker_opts).expect("spawn worker");
    web_sys::Url::revoke_object_url(&url).ok();
    w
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

/// A tab of the booted worker. The worker states who it is signed in as, so
/// the tab's mirror answers its policy views as the worker's replica does.
async fn connect_tab(
    client_id: &str,
) -> (
    TabContent<BroadcastChannel>,
    ConnettoConnection<MessageTransport<BroadcastChannel>>,
) {
    let wire = format!("connetto-wire-{client_id}");
    let kind = workers::announce_tab(&wire).await.expect("announce tab");
    let mut transport = MessageTransport::<BroadcastChannel>::new(&wire).expect("transport");
    let content = TabContent::new(&mut transport);
    let conn = ClientBuilder::new(
        demo_schema().acting_as(kind).relay_mirror(),
        FirstThen::new(
            transport,
            workers::tab_wire_factory(client_id.to_owned(), kind),
        ),
    )
    .with_client_id(client_id)
    .connect_driven()
    .await
    .expect("tab connect");
    (content, conn)
}

// --- Test 1: alignment proof ---

#[wasm_bindgen_test]
async fn a_tab_order_reaches_the_replica_through_the_demo_boot_path() {
    relay_worker_breadcrumbs();
    play_the_tab();
    let _serial = locks::hold_lock(SUITE_LOCK_ALIGN).await;
    let worker = spawn_worker(&glue_url(), "db_worker_boot_align");
    workers::await_db_worker_ready(&[])
        .await
        .expect("db worker ready");
    stage("dioxus align worker booted");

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
    // Chrome headless does not release the OPFS access handle synchronously on
    // terminate; per-test file names are the isolation guarantee, this is margin.
    workers::sleep(core::time::Duration::from_millis(200)).await;
}

// --- Test 2: photo round trip ---

#[wasm_bindgen_test]
async fn a_photo_round_trips_through_stage_commit_resolve_and_http_fetch() {
    relay_worker_breadcrumbs();
    play_the_tab();
    let _serial = locks::hold_lock(SUITE_LOCK_PHOTO).await;
    let worker = spawn_worker(&glue_url(), "db_worker_photo_boot");
    workers::await_db_worker_ready(&[])
        .await
        .expect("db worker ready");
    stage("dioxus photo worker booted");

    let (_, identity) = mint_session().await;
    let client_id = rosetta_uuid::Uuid::new_v4().to_string();
    let _tab_lock = locks::hold_lock(&locks::tab_lock_name(&client_id)).await;
    let (content, mut conn) = connect_tab(&client_id).await;
    let lane = Rc::new(content);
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
    let (file_id, photo_id) = lane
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

    let url = match lane.resolve(file_id).await {
        TabResolved::Remote { url } => url,
        TabResolved::Local { .. } => panic!("uploaded photo must resolve to server"),
        TabResolved::Unavailable => panic!("available photo must resolve"),
    };
    assert_eq!(fetch_bytes(&url).await, bytes);
    stage("photo bytes verified");

    // Pinned and fetched bytes make the row resolve local, and the demo's
    // display source keeps the object URL valid while it owns it.
    let demo = connetto_dioxus_demo::platform::DemoContent::new(Rc::clone(&lane));
    assert_eq!(demo.pin().await, "pinned photos");
    assert_eq!(demo.fetch_pinned().await, "fetched 1 pinned file(s)");
    let held = connetto_demo_support::Photo {
        id: available.id,
        order_id: available.order_id,
        owner_id: available.owner_id.clone(),
        content_id: available.content_id.clone(),
        content_state: Some("available".to_owned()),
        thumb_id: Some(available.content_id.clone()),
        thumb_state: Some("available".to_owned()),
        team_namespace_id: None,
        team_id: None,
    };
    let srcs = demo.sources(&[held]).await;
    let src = srcs
        .get(&available.id)
        .expect("the held photo gets a display source");
    assert!(
        src.display.starts_with("blob:"),
        "held bytes display through an object URL, got {}",
        src.display
    );
    assert!(src.owner.is_some(), "the display source keeps its owner");
    assert_eq!(
        fetch_bytes(&src.display).await,
        bytes,
        "the object URL serves while owned"
    );
    let spare = src.clone();
    drop(srcs);
    assert_eq!(
        fetch_bytes(&spare.display).await,
        bytes,
        "a kept owner still serves"
    );
    let last = spare.display.clone();
    drop(spare);
    // A revoked object URL rejects the fetch outright instead of answering
    // with an error status.
    let revoked = global_fetch_maybe(&last).await;
    assert!(
        revoked.is_err(),
        "the revoked URL no longer serves, got {revoked:?}"
    );
    stage("held photo object URL lifecycle verified");

    drop(live);
    drop(lane);
    drop(client);
    done_rx.await.expect("pump exited");
    worker.terminate();
    // Chrome headless does not release the OPFS access handle synchronously on
    // terminate; per-test file names are the isolation guarantee, this is margin.
    workers::sleep(core::time::Duration::from_millis(200)).await;
}
