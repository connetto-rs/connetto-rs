//! A tab whose rights come from a share key, through the real DB worker.
//!
//! The row the stack seeded is owned by the key's own rendering, so nothing
//! about the signed-in user reaches it. Seeing it exercises the membership arm
//! of `photos_p` at both ends at once: the server admits the row by splitting
//! the setting it binds, and the replica admits it by searching the string its
//! translated policy reads from the registered function.

#![cfg(target_arch = "wasm32")]

mod common;
mod harness;

use connetto_wasm_smoke::build;
use connetto_wasm_smoke::workers::demo_schema;

use connetto_client::{ClientBuilder, ClientEvent, ConnettoClient, ConnettoConnection, LiveQuery};
use connetto_wasm_smoke::workers::await_db_worker_ready;
use connetto_wasm_smoke::{MessageTransport, locks};
use diesel::prelude::*;
use futures_channel::oneshot;
use wasm_bindgen_futures::spawn_local;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::BroadcastChannel;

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
        photos::table.order(photos::id).select(Photo::as_select())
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
#[diesel(table_name = photos)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Photo {
    id: rosetta_uuid::Uuid,
    order_id: rosetta_uuid::Uuid,
    owner_id: rosetta_uuid::Uuid,
    content_id: Vec<u8>,
    content_state: Option<String>,
}

/// Boot the photo tier in a worker holding the stack's share key.
fn spawn_share_worker(glue_url: &str) -> (web_sys::Worker, connetto_web::workers::BootIdentity) {
    connetto_web::workers::spawn_db_worker(
        glue_url,
        &connetto_web::workers::WorkerBootstrap::GeneratedCalling(
            "db_worker_share_boot()".to_owned(),
        ),
    )
    .expect("spawn the share worker")
}

/// A tab of the worker booted with the key. The worker states who it is and
/// the keys it holds to the tab, so the tab's mirror answers its views as the
/// worker's replica does.
async fn connect_tab(client_id: &str) -> ConnettoConnection<MessageTransport<BroadcastChannel>> {
    connetto_wasm_smoke::workers::connect_relay_tab(client_id)
        .await
        .expect("tab connect through the wire channel")
}

/// A caller holding only a share key sees the row that key owns, and the same
/// caller without the key does not.
///
/// The row is owned by the key's own rendering, so the signed-in identity
/// reaches it by no route at all. Presence rather than exclusivity is what is
/// asserted, because the demo identity owns photos other suites wrote against
/// the same deployment, and those are its own rows by the identity arm.
#[wasm_bindgen_test]
async fn a_key_holder_sees_the_row_its_key_owns() {
    harness::relay_worker_breadcrumbs();
    common::play_the_tab();

    let (_grant, subject, shared) = connetto_wasm_smoke::fetch_share()
        .await
        .expect("the browser stack serves the share key it minted");

    let (worker, boot) = spawn_share_worker(&harness::glue_url());
    await_db_worker_ready(&[boot])
        .await
        .expect("db worker ready");

    let (_, identity) = common::mint_session().await;
    let client_id = rosetta_uuid::Uuid::new_v4().to_string();
    let _tab_lock = locks::hold_lock(&locks::tab_lock_name(&client_id)).await;
    let mut conn = connect_tab(&client_id).await;
    conn.subscribe("photo-share-photos", "SELECT * FROM photos")
        .await
        .expect("photo subscribe");
    harness::pump_until(&mut conn, |event| {
        matches!(event, ClientEvent::SnapshotEnd { .. })
    })
    .await;

    let (client, pump) = ConnettoClient::with_pump(conn);
    let (pump_done_tx, pump_done) = oneshot::channel::<()>();
    spawn_local(async move {
        pump.await;
        let _ = pump_done_tx.send(());
    });

    let live: LiveQuery<Photo> = client
        .live(PhotosById, connetto_client::Lifetime::Element)
        .await
        .expect("photo live query");
    let held = live
        .rows()
        .iter()
        .find(|row| row.id.to_string() == shared)
        .cloned()
        .expect("the key's holder sees the row its key owns");
    assert_eq!(
        held.owner_id.to_string(),
        subject,
        "the row is owned by the key itself, not by the signed-in user"
    );
    assert_ne!(
        held.owner_id, identity,
        "nothing about the identity reaches this row"
    );

    drop(live);
    drop(client);
    let _ = pump_done.await;

    // A signed-in client holding no key does not see the row. This is what
    // makes the assertion above about the key rather than about the row
    // existing at all.
    let (bare_token, bare_identity) = common::mint_session().await;
    let mut bare = ClientBuilder::new(demo_schema(), build::server())
        .signed_in(build::held(bare_token, &bare_identity))
        .connect_driven()
        .await
        .expect("a keyless client connects");
    bare.subscribe("photo-share-bare", "SELECT * FROM photos")
        .await
        .expect("photo subscribe");
    harness::pump_until(&mut bare, |event| {
        matches!(event, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    let (bare_client, bare_pump) = ConnettoClient::with_pump(bare);
    let (bare_done_tx, bare_done) = oneshot::channel::<()>();
    spawn_local(async move {
        bare_pump.await;
        let _ = bare_done_tx.send(());
    });
    let bare_live: LiveQuery<Photo> = bare_client
        .live(PhotosById, connetto_client::Lifetime::Element)
        .await
        .expect("photo live query");
    assert!(
        !bare_live
            .rows()
            .iter()
            .any(|row| row.id.to_string() == shared),
        "a caller holding no key does not see the row the key owns"
    );

    drop(bare_live);
    drop(bare_client);
    let _ = bare_done.await;
    worker.terminate();
}
