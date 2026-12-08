//! A standalone boot in a browser that refuses OPFS keeps its replica in
//! memory and says so.

#![cfg(target_arch = "wasm32")]

use connetto_wasm_smoke::workers::{DEMO_WS_URL, STANDALONE_DB_NAME, STANDALONE_USER, demo_schema};
use wasm_bindgen::JsValue;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// Make this worker's `navigator.storage.getDirectory` reject as a Firefox
/// private window does.
fn refuse_opfs() {
    let navigator = js_sys::Reflect::get(&js_sys::global(), &JsValue::from_str("navigator"))
        .expect("the worker has a navigator");
    let storage = js_sys::Reflect::get(&navigator, &JsValue::from_str("storage"))
        .expect("the navigator has a storage manager");
    let refuse = js_sys::Function::new_no_args(
        "return Promise.reject(new DOMException('The operation is insecure.', 'SecurityError'))",
    );
    js_sys::Reflect::set(&storage, &JsValue::from_str("getDirectory"), &refuse)
        .expect("shadow getDirectory on the storage manager");
}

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
        !booted.replica_persistent,
        "the replica is in memory, so a reload starts again from the snapshot"
    );
}
