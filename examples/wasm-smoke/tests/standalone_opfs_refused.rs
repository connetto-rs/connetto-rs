//! A standalone boot in a browser that refuses OPFS keeps its replica in
//! memory and says so.

#![cfg(target_arch = "wasm32")]

mod common;

use common::refuse_opfs;
use connetto_wasm_smoke::workers::{DEMO_WS_URL, STANDALONE_DB_NAME, STANDALONE_USER, demo_schema};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[wasm_bindgen_test]
async fn a_standalone_boot_without_opfs_reports_a_replica_in_memory() {
    refuse_opfs();
    let schema = demo_schema();
    let seed = zstd::encode_all(&[][..], 3).expect("compress an empty seed");
    let snapshot = connetto_client::Snapshot::new(STANDALONE_USER, schema.version(), seed)
        .expect("the identity serializes");
    let booted = connetto_web::builder::WebClientBuilder::new(DEMO_WS_URL, schema)
        .standalone(snapshot, STANDALONE_DB_NAME)
        .boot::<String>()
        .await
        .expect("the standalone boot completes without OPFS");
    assert!(
        !booted.booted.replica_persistent,
        "the replica is in memory, so a reload starts again from the snapshot"
    );
}
