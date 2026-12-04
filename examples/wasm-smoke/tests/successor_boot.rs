//! A boot that starts while its predecessor still holds the storage pool keeps
//! its replica on OPFS.
//!
//! A page that takes over from a dying DB worker boots a successor while the
//! predecessor still holds its alive lock and its OPFS sync access handles,
//! which the browser releases some time after `terminate`. This suite starts a
//! boot in its own worker while a spawned predecessor is alive, terminates the
//! predecessor once that boot waits for the alive lock, and requires a durable
//! replica, since a replica in memory loses every unsent write on the next
//! reload.
//!
//! The browser-stack runner supplies Postgres, OpenFGA, the provider, keys, and the sync server.

#![cfg(target_arch = "wasm32")]

mod common;

use common::{play_the_tab, worker_builder};
use connetto_wasm_smoke::workers::{DB_ALIVE_LOCK, await_db_worker_ready, spawn_db_worker};
use futures_channel::oneshot;
use js_sys::{Array, Function, Promise, Reflect};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::{JsFuture, spawn_local};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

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

/// Whether a request for the lock `name` waits in this origin's lock queue.
async fn lock_is_awaited(name: &str) -> bool {
    let property = |target: &JsValue, key: &str| {
        Reflect::get(target, &JsValue::from_str(key)).expect("a readable property")
    };
    let locks = property(&property(&js_sys::global(), "navigator"), "locks");
    let query: Function = property(&locks, "query").unchecked_into();
    let snapshot = JsFuture::from(
        query
            .call0(&locks)
            .expect("the lock manager answers a query")
            .unchecked_into::<Promise>(),
    )
    .await
    .expect("a lock manager snapshot");
    let pending: Array = property(&snapshot, "pending").unchecked_into();
    pending
        .iter()
        .any(|request| property(&request, "name").as_string().as_deref() == Some(name))
}

#[wasm_bindgen_test]
async fn a_boot_that_starts_while_its_predecessor_holds_the_pool_keeps_its_replica_durable() {
    play_the_tab();
    let (predecessor, boot) = spawn_db_worker(&glue_url()).expect("spawn the predecessor");
    await_db_worker_ready(&[boot])
        .await
        .expect("the predecessor holds the pool once it is ready");
    let (booted_tx, mut booted_rx) = oneshot::channel();
    spawn_local(async move {
        let _ = booted_tx.send(worker_builder().boot::<String>().await);
    });
    // Web Locks announce no queued request, so the queue is read until the
    // boot's wait shows in it, unless the boot finishes without waiting.
    let booted = loop {
        if let Some(booted) = booted_rx.try_recv().expect("the boot reports back") {
            break booted;
        }
        if lock_is_awaited(DB_ALIVE_LOCK).await {
            predecessor.terminate();
            break booted_rx.await.expect("the boot reports back");
        }
    }
    .expect("the successor boots");
    assert!(
        booted.identity.is_some(),
        "the successor signed somebody in"
    );
    assert!(
        booted.replica_persistent,
        "the successor waits for the pool instead of opening its replica in memory"
    );
}
