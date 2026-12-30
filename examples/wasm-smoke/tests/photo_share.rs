//! A tab reads a photo through a core share-link grant at both server and replica.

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

#[wasm_bindgen_test]
async fn a_bearer_without_a_session_sees_the_same_shared_photo() {
    let (grant, subject, shared) = connetto_wasm_smoke::fetch_share()
        .await
        .expect("the browser stack serves its shared photo");
    let subject = connetto_core::CapabilitySubject::new(subject);
    for key in [None, Some((connetto_client::Grant::new(grant), subject))] {
        let holds_key = key.is_some();
        let builder = ClientBuilder::new(demo_schema(), build::server()).with_share_keys(key);
        let mut connection = builder
            .connect_driven()
            .await
            .expect("an anonymous caller connects");
        for (subscription, query) in [
            ("anonymous-share-resources", "SELECT * FROM resources"),
            ("anonymous-share-links", "SELECT * FROM share_links"),
            ("anonymous-share-grants", "SELECT * FROM grants"),
            ("anonymous-share-photos", "SELECT * FROM photos"),
        ] {
            connection
                .subscribe(subscription, query)
                .await
                .expect("anonymous photo dependency subscribes");
            harness::pump_until(&mut connection, |event| {
                matches!(event, ClientEvent::SnapshotEnd { sub_id } if sub_id == subscription)
            })
            .await;
        }
        let (client, pump) = ConnettoClient::with_pump(connection);
        let (finished, pumped) = oneshot::channel::<()>();
        spawn_local(async move {
            pump.await;
            let _ = finished.send(());
        });
        let live: LiveQuery<Photo> = client
            .live(PhotosById, connetto_client::Lifetime::Element)
            .await
            .expect("anonymous photo live query");
        assert_eq!(
            live.rows()
                .iter()
                .any(|photo| (photo.namespace_id, photo.id) == shared),
            holds_key,
            "only the anonymous bearer sees the shared photo"
        );
        drop(live);
        drop(client);
        let _ = pumped.await;
    }
}

/// A caller holding only a share key sees the row that key owns, and the same
/// caller without the key does not.
///
/// A held link admits the seeded photo while the signed-in identity alone cannot.
#[wasm_bindgen_test]
async fn a_link_holder_sees_the_photo_granted_to_its_link() {
    harness::relay_worker_breadcrumbs();
    common::play_the_tab();

    let (_grant, _subject, shared) = connetto_wasm_smoke::fetch_share()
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
    for (subscription, query) in [
        ("photo-share-resources", "SELECT * FROM resources"),
        ("photo-share-links", "SELECT * FROM share_links"),
        ("photo-share-grants", "SELECT * FROM grants"),
        ("photo-share-photos", "SELECT * FROM photos"),
    ] {
        conn.subscribe(subscription, query)
            .await
            .expect("photo subscribe");
        harness::pump_until(
            &mut conn,
            |event| matches!(event, ClientEvent::SnapshotEnd { sub_id } if sub_id == subscription),
        )
        .await;
    }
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
        .find(|row| (row.namespace_id, row.id) == shared)
        .cloned()
        .expect("the link holder sees its granted photo");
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
            .any(|row| (row.namespace_id, row.id) == shared),
        "a caller holding no link does not see the shared photo"
    );

    drop(bare_live);
    drop(bare_client);
    let _ = bare_done.await;
    worker.terminate();
}
