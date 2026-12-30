//! Offline photo staging through the real DB worker and later reconnect.

#![cfg(target_arch = "wasm32")]

mod common;
mod harness;

use connetto_client::{ClientBuilder, ClientEvent, ConnettoClient, ConnettoConnection, LiveQuery};
use connetto_file_core::{FileId, MimeClass};
use connetto_wasm_smoke::build::Once;
use connetto_wasm_smoke::workers::demo_schema;
use connetto_wasm_smoke::workers::{PHOTO_CONNECT_CHANNEL, announce_tab, await_db_worker_ready};
use connetto_wasm_smoke::{MessageTransport, locks};
use connetto_web::{TabContent, TabResolved};
use diesel::prelude::*;
use futures_channel::oneshot;
use js_sys::{Array, Uint8Array};
use wasm_bindgen::JsCast;

use wasm_bindgen_futures::{JsFuture, spawn_local};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::{BroadcastChannel, DedicatedWorkerGlobalScope, Response};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct PhotosById;

impl connetto_client::LiveSpec for PhotosById {
    const NAME: &'static str = "photos_by_id";
    type Row = Photo;
    type Handle = connetto_client::LiveQuery<Photo>;

    fn query<T>(
        &self,
    ) -> impl connetto_client::dsl::Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: connetto_core::Transport + connetto_core::traits::MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        photos::table
            .order((photos::namespace_id, photos::id))
            .select(Photo::as_select())
    }
}

diesel::table! {
    photos (namespace_id, id) {
        namespace_id -> rosetta_uuid::sql_types::Uuid,
        id -> rosetta_uuid::sql_types::Uuid,
        order_id -> rosetta_uuid::sql_types::Uuid,
        owner_id -> rosetta_uuid::sql_types::Uuid,
        content_id -> diesel::sql_types::Binary,
        content_state -> diesel::sql_types::Nullable<diesel::sql_types::Text>,
    }
}

#[derive(Queryable, Selectable, Debug, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[diesel(table_name = photos)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Photo {
    namespace_id: rosetta_uuid::Uuid,
    id: rosetta_uuid::Uuid,
    order_id: rosetta_uuid::Uuid,
    owner_id: rosetta_uuid::Uuid,
    content_id: Vec<u8>,
    content_state: Option<String>,
}

fn photo_bytes() -> Vec<u8> {
    const SEED: [u8; 16] = [
        0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ];
    let mut bytes = Vec::with_capacity(4096);
    while bytes.len() < 4096 {
        bytes.extend_from_slice(&SEED);
    }
    bytes.truncate(4096);
    bytes
}

fn blob_of(bytes: &[u8]) -> web_sys::Blob {
    let array = Uint8Array::from(bytes);
    web_sys::Blob::new_with_u8_array_sequence(&Array::of1(&array)).expect("blob from bytes")
}

async fn fetch_bytes(url: &str) -> Vec<u8> {
    let scope = js_sys::global()
        .dyn_into::<DedicatedWorkerGlobalScope>()
        .expect("dedicated worker");
    let response: Response = JsFuture::from(scope.fetch_with_str(url))
        .await
        .expect("fetch content")
        .dyn_into()
        .expect("response");
    assert!(
        response.ok(),
        "content fetch ended at {} with status {}",
        response.url(),
        response.status()
    );
    let buffer = JsFuture::from(response.array_buffer().expect("array buffer promise"))
        .await
        .expect("array buffer");
    Uint8Array::new(&buffer).to_vec()
}

fn spawn_offline_photo_worker(
    glue_url: &str,
) -> (web_sys::Worker, connetto_web::workers::BootIdentity) {
    connetto_web::workers::spawn_db_worker(
        glue_url,
        &connetto_web::workers::WorkerBootstrap::GeneratedCalling(
            "db_worker_photo_offline_boot()".to_owned(),
        ),
    )
    .expect("spawn the offline photo worker")
}

fn open_photo_connect_gate() {
    let channel = BroadcastChannel::new(PHOTO_CONNECT_CHANNEL).expect("connect gate channel");
    channel
        .post_message(&wasm_bindgen::JsValue::from_str("connect"))
        .expect("open connect gate");
    channel.close();
}
async fn connect_tab(
    client_id: &str,
) -> (
    TabContent<BroadcastChannel>,
    ConnettoConnection<MessageTransport<BroadcastChannel>>,
) {
    let wire = format!("connetto-wire-{client_id}");
    harness::stage("announcing tab");
    let kind = announce_tab(&wire).await.expect("announce the tab");
    harness::stage("tab announced");
    let mut transport = MessageTransport::<BroadcastChannel>::new(&wire).expect("wire channel");
    let content = TabContent::new(&mut transport);
    let mut conn = ClientBuilder::new(
        demo_schema().acting_as(kind).relay_mirror(),
        Once::new(transport),
    )
    .with_client_id(client_id.to_owned())
    .connect_driven()
    .await
    .expect("tab connect through the wire channel");
    harness::stage("tab connected");
    for (subscription, query) in [
        ("photo-users", "SELECT * FROM users"),
        ("photo-resources", "SELECT * FROM resources"),
        ("photo-user-grants", "SELECT * FROM user_grants"),
    ] {
        conn.subscribe(subscription, query)
            .await
            .expect("photo inputs");
        harness::pump_until(
            &mut conn,
            |event| matches!(event, ClientEvent::SnapshotEnd { sub_id } if sub_id == subscription),
        )
        .await;
    }
    (content, conn)
}
fn load_photos<T>(conn: &mut ConnettoConnection<T>) -> Vec<Photo>
where
    T: connetto_core::Transport,
{
    photos::table
        .order((photos::namespace_id, photos::id))
        .select(Photo::as_select())
        .load(conn.conn())
        .expect("local read")
}

#[wasm_bindgen_test]
async fn an_offline_photo_replays_on_connect_and_flips_available() {
    harness::relay_worker_breadcrumbs();
    common::play_the_tab();
    let (warm_worker, warm_boot) = connetto_web::workers::spawn_db_worker(
        &harness::glue_url(),
        &connetto_web::workers::WorkerBootstrap::GeneratedCalling(
            "db_worker_photo_boot()".to_owned(),
        ),
    )
    .expect("spawn the photo cache worker");
    await_db_worker_ready(&[warm_boot])
        .await
        .expect("photo cache worker ready");
    let (_, account) = common::mint_session().await;
    let warm_identity = format!("photo-cache-{}", rosetta_uuid::Uuid::new_v4());
    let warm_lock = locks::hold_lock(&locks::tab_lock_name(&warm_identity)).await;
    let (_, warm_connection) = connect_tab(&warm_identity).await;
    let (warm_client, warm_pump) = ConnettoClient::with_pump(warm_connection);
    let (warm_done, warm_finished) = oneshot::channel();
    spawn_local(async move {
        warm_pump.await;
        let _ = warm_done.send(());
    });
    let mut projects = warm_client
        .live(
            connetto_demo_support::PhotoProjects,
            connetto_client::Lifetime::App,
        )
        .await
        .expect("photo project subscription");
    let mut accounts = warm_client
        .live(
            connetto_demo_support::PhotoAccounts,
            connetto_client::Lifetime::App,
        )
        .await
        .expect("photo account subscription");
    let cached = async {
        while !projects.rows().iter().any(|project| project.1 == account) {
            projects.changed().await.expect("photo project snapshot");
        }
        while !accounts.rows().iter().any(|person| person.0 == account) {
            accounts.changed().await.expect("photo account snapshot");
        }
    };
    let deadline = connetto_wasm_smoke::workers::sleep(core::time::Duration::from_secs(30));
    match futures_util::future::select(Box::pin(cached), Box::pin(deadline)).await {
        futures_util::future::Either::Left(_) => {}
        futures_util::future::Either::Right(_) => {
            panic!("photo inputs were not cached before disconnect")
        }
    }
    drop(projects);
    drop(accounts);
    drop(warm_client);
    warm_finished.await.expect("photo cache pump exited");
    drop(warm_lock);
    warm_worker.terminate();
    let (worker, boot) = spawn_offline_photo_worker(&harness::glue_url());
    await_db_worker_ready(&[boot])
        .await
        .expect("db worker ready");
    harness::stage("db worker booted");

    let (token, identity) = common::mint_session().await;
    let client_id = rosetta_uuid::Uuid::new_v4().to_string();
    let _tab_lock = locks::hold_lock(&locks::tab_lock_name(&client_id)).await;
    let (content, mut conn) = connect_tab(&client_id).await;
    conn.subscribe("photo-offline-photos", "SELECT * FROM photos")
        .await
        .expect("photo subscribe");
    harness::pump_until(&mut conn, |event| {
        matches!(event, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    harness::stage("photo subscription ready");

    let (client, pump) = ConnettoClient::with_pump(conn);
    let (pump_done_tx, pump_done) = oneshot::channel::<()>();
    spawn_local(async move {
        pump.await;
        let _ = pump_done_tx.send(());
    });

    let mut live: LiveQuery<Photo> = client
        .live(PhotosById, connetto_client::Lifetime::Element)
        .await
        .expect("photo live query");

    let bytes = photo_bytes();
    let blob = blob_of(&bytes);
    let (file_id, photo_id) = connetto_demo_support::web::stage_photo(
        &content,
        &client,
        &blob,
        MimeClass::Jpeg,
        &identity,
        None,
    )
    .await
    .expect("stage photo and write rows");
    client.replay_pending().await.expect("queue photo mutation");
    assert_eq!(file_id, FileId::from_chunks([bytes.as_slice()]));
    harness::stage("photo staged offline");

    let offline = loop {
        if let Some(photo) = live
            .rows()
            .iter()
            .find(|photo| {
                (photo.namespace_id, photo.id) == photo_id && photo.content_state.is_none()
            })
            .cloned()
        {
            break photo;
        }
        live.changed().await.expect("photo refresh");
    };
    assert_eq!(offline.owner_id, identity);
    assert_eq!(offline.content_id, file_id.as_bytes().to_vec());
    assert!(matches!(
        content.resolve(file_id).await,
        TabResolved::Local { .. }
    ));
    harness::stage("photo present offline");

    let mut server = harness::connect_server(token, &identity).await;
    server
        .subscribe("photo-offline-server-photos", "SELECT * FROM photos")
        .await
        .expect("server photo subscribe");
    harness::pump_until(&mut server, |event| {
        matches!(event, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    assert!(
        !load_photos(&mut server)
            .iter()
            .any(|photo| (photo.namespace_id, photo.id) == photo_id),
        "the server must not see the offline photo before connect"
    );
    harness::stage("server still empty");

    open_photo_connect_gate();
    harness::stage("connect gate opened");

    let available = loop {
        if let Some(photo) = live
            .rows()
            .iter()
            .find(|photo| {
                (photo.namespace_id, photo.id) == photo_id
                    && photo.content_state.as_deref() == Some("available")
            })
            .cloned()
        {
            break photo;
        }
        live.changed().await.expect("photo refresh");
    };
    assert_eq!(available.owner_id, identity);
    assert_eq!(available.content_id, file_id.as_bytes().to_vec());
    harness::stage("photo available");

    let url = match content.resolve(file_id).await {
        TabResolved::Remote { url } => url,
        TabResolved::Local { .. } => {
            panic!("a connected available photo must resolve to the server")
        }
        TabResolved::Unavailable => {
            panic!("a connected available photo must resolve")
        }
    };
    assert_eq!(fetch_bytes(&url).await, bytes);
    harness::stage("photo fetched");

    drop(server);
    drop(live);
    drop(content);
    drop(client);
    pump_done.await.expect("pump exited");
    worker.terminate();
}
