//! A bearer holding only a share link reads the photo granted to it, through
//! the real `demo-server` serving the demo deployment, with the token the demo
//! stack mints for it.

use core::time::Duration;
use std::path::PathBuf;

use connetto_client::{
    ClientBuilder, ClientEvent, ConnettoConnection, Grant, NativeTransport, SyncSchema,
};
use connetto_core::auth::CapabilitySubject;
use connetto_test_harness::stack::{DEMO_DEPLOYMENT, provision, seed_photo_share, spawn_server};
use connetto_test_harness::{MOCK_OAUTH_PROVIDER, MockOauth};
use diesel::prelude::*;

diesel::table! {
    photos (namespace_id, id) {
        namespace_id -> rosetta_uuid::sql_types::Uuid,
        id -> rosetta_uuid::sql_types::Uuid,
    }
}

diesel::table! {
    resources (namespace_id, id) {
        namespace_id -> rosetta_uuid::sql_types::Uuid,
        id -> rosetta_uuid::sql_types::Uuid,
    }
}

diesel::table! {
    grants (resource_namespace_id, resource_id, grantee_namespace_id, grantee_id) {
        resource_namespace_id -> rosetta_uuid::sql_types::Uuid,
        resource_id -> rosetta_uuid::sql_types::Uuid,
        grantee_namespace_id -> rosetta_uuid::sql_types::Uuid,
        grantee_id -> rosetta_uuid::sql_types::Uuid,
    }
}

const SNAPSHOT_DEADLINE: Duration = Duration::from_secs(60);

/// The bundle of the artifact the server serves, so the handshake versions
/// match.
fn demo_schema() -> SyncSchema {
    SyncSchema::new(
        DEMO_DEPLOYMENT
            .read_artifact()
            .expect("the demo artifact")
            .bundle()
            .clone(),
    )
}

/// Subscribe `query` as `subscription` and pump until its snapshot ends.
async fn subscribe_through_snapshot(
    connection: &mut ConnettoConnection<NativeTransport>,
    subscription: &str,
    query: &str,
) {
    connection
        .subscribe(subscription, query)
        .await
        .expect("the subscription is sent");
    tokio::time::timeout(SNAPSHOT_DEADLINE, async {
        loop {
            match connection.pump_one().await.expect("pump a frame") {
                ClientEvent::SnapshotEnd { sub_id } if sub_id == subscription => return,
                ClientEvent::Closed | ClientEvent::ServerClosed { .. } => {
                    panic!("the server closed before {subscription} reached its snapshot end")
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{subscription} reached no snapshot end in {SNAPSHOT_DEADLINE:?}"));
}

/// An anonymous caller presenting the link's token receives the photo, its
/// resource and the link's grant, and the same caller presenting nothing
/// receives none of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_anonymous_bearer_reads_the_photo_its_link_is_granted() {
    let provisioned = provision(&DEMO_DEPLOYMENT, "photo-share", None)
        .await
        .expect("provision the demo deployment");
    let share = seed_photo_share(&provisioned.fixture, &provisioned.keys)
        .await
        .expect("seed the shared photo");
    let identity_provider = MockOauth::start().await;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind a port");
    let bind = listener.local_addr().expect("address").to_string();
    drop(listener);
    let base = format!("http://{bind}");
    let mut environment = provisioned.server_env(&DEMO_DEPLOYMENT, &bind, &base);
    environment
        .extend(identity_provider.env_pairs(MOCK_OAUTH_PROVIDER, &format!("{base}/auth/callback")));
    let _server = spawn_server(
        &PathBuf::from(env!("CARGO_BIN_EXE_demo-server")),
        &environment,
        &bind,
    )
    .await
    .expect("the server starts");
    let server = format!("ws://{bind}/sync");

    let (photo_namespace, photo) = share.photo;
    for key in [
        None,
        Some((
            Grant::new(share.token.clone()),
            CapabilitySubject::new(share.subject),
        )),
    ] {
        let holds_key = key.is_some();
        let dial = {
            let server = server.clone();
            move || {
                let url = server.clone();
                async move { connetto_core::dial(&url).await }
            }
        };
        let mut connection = ClientBuilder::new(demo_schema(), dial)
            .with_share_keys(key)
            .connect_driven()
            .await
            .expect("an anonymous caller connects");
        for (subscription, query) in [
            ("anonymous-share-resources", "SELECT * FROM resources"),
            ("anonymous-share-links", "SELECT * FROM share_links"),
            ("anonymous-share-grants", "SELECT * FROM grants"),
            ("anonymous-share-photos", "SELECT * FROM photos"),
        ] {
            subscribe_through_snapshot(&mut connection, subscription, query).await;
        }
        let photos_held: i64 = photos::table
            .filter(photos::namespace_id.eq(photo_namespace))
            .filter(photos::id.eq(photo))
            .count()
            .get_result(connection.conn())
            .expect("count the photo");
        let resources_held: i64 = resources::table
            .filter(resources::namespace_id.eq(photo_namespace))
            .filter(resources::id.eq(photo))
            .count()
            .get_result(connection.conn())
            .expect("count the photo's resource");
        let grants_held: i64 = grants::table
            .filter(grants::resource_namespace_id.eq(photo_namespace))
            .filter(grants::resource_id.eq(photo))
            .filter(grants::grantee_namespace_id.eq(share.subject.namespace_id))
            .filter(grants::grantee_id.eq(share.subject.id))
            .count()
            .get_result(connection.conn())
            .expect("count the link's grant");
        let expected = i64::from(holds_key);
        assert_eq!(
            (photos_held, resources_held, grants_held),
            (expected, expected, expected),
            "photo, resource and grant held by a caller presenting the link: {holds_key}"
        );
        connection.close().await.expect("close the connection");
    }
}
