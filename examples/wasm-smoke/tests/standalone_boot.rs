//! A DB worker booted from a snapshot with no server serves its tabs the
//! seed and each tab's writes, and a reload resumes the replica it left.
//!
//! The browser-stack runner serves the harness. No server takes part.

#![cfg(target_arch = "wasm32")]

mod common;
mod harness;

use core::future::Future;
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;

use connetto_client::LiveValue;
use connetto_wasm_smoke::workers::{DEMO_WS_URL, STANDALONE_USER, demo_schema, sleep};
use connetto_web::builder::{AttachedTab, TabTopology, WebClientBuilder};
use connetto_web::workers::WorkerBootstrap;
use diesel::prelude::*;
use sqlite_diff_rs::{DiffOps, Insert, PatchSet, SimpleTable, Value};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

diesel::table! {
    orders (id) {
        id -> Binary,
        owner_id -> Text,
        quantity -> BigInt,
    }
}

/// A `created_at` in the replica's storage form, which its `CHECK` requires.
const CREATED_AT: &str = "2026-01-01 00:00:00.000000+00:00";

/// One order of [`STANDALONE_USER`], compressed as a snapshot seed.
fn seed() -> Vec<u8> {
    let table = SimpleTable::new(
        "orders",
        &[
            ("id", ""),
            ("owner_id", ""),
            ("quantity", ""),
            ("created_at", ""),
        ],
        &[0],
    );
    let insert = Insert::<_, String, Vec<u8>>::from(table)
        .set(0, Value::Blob(new_id()))
        .expect("set the id")
        .set(1, Value::Text(STANDALONE_USER.to_owned()))
        .expect("set the owner")
        .set(2, Value::Integer(5))
        .expect("set the quantity")
        .set(3, Value::Text(CREATED_AT.to_owned()))
        .expect("set the created at");
    let patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new()
        .insert(insert)
        .build();
    zstd::encode_all(patchset.as_slice(), 3).expect("compress the seed")
}

fn new_id() -> Vec<u8> {
    <[u8; 16]>::from(rosetta_uuid::Uuid::new_v4()).to_vec()
}

/// Attach a tab under `leader_lock`, the winner spawning a worker that boots
/// standalone from `seed`.
async fn attach(leader_lock: &str, seed: &[u8]) -> AttachedTab {
    let bytes = seed.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    WebClientBuilder::new(DEMO_WS_URL, demo_schema())
        .attach(TabTopology {
            leader_lock,
            glue_url: &harness::glue_url(),
            bootstrap: WorkerBootstrap::GeneratedCalling(format!(
                "db_worker_standalone_boot(new Uint8Array([{bytes}]))"
            )),
        })
        .await
        .expect("the tab attaches to the standalone worker")
}

async fn insert_order(tab: &AttachedTab) {
    tab.client
        .write(|connection| {
            diesel::insert_into(orders::table)
                .values((
                    orders::id.eq(new_id()),
                    orders::owner_id.eq(STANDALONE_USER),
                    orders::quantity.eq(3_i64),
                ))
                .execute(connection)
        })
        .await
        .expect("the tab writes an order");
}

async fn watch_count(tab: &AttachedTab) -> LiveValue<i64> {
    tab.client
        .watch_value(orders::table.count())
        .await
        .expect("watch the order count")
}

/// Wait until `count` answers `expected`, failing after 20 seconds.
async fn settle(count: &mut LiveValue<i64>, expected: i64, what: &str) {
    let mut deadline = pin!(sleep(Duration::from_secs(20)));
    loop {
        let seen = count.value();
        if seen == Some(expected) {
            return;
        }
        let mut changed = pin!(count.changed());
        core::future::poll_fn(|context| {
            if let Poll::Ready(changed) = changed.as_mut().poll(context) {
                return Poll::Ready(changed);
            }
            assert!(
                deadline.as_mut().poll(context).is_pending(),
                "{what}: the count stayed {seen:?}, not {expected}"
            );
            Poll::Pending
        })
        .await
        .expect("the tab is alive");
    }
}

#[wasm_bindgen_test]
async fn a_standalone_worker_serves_its_tabs_and_resumes_after_a_reload() {
    common::clear_the_pool().await;
    let seed = seed();
    let leader_lock = format!("connetto-standalone-leader-{}", harness::unique_base());

    let first = attach(&leader_lock, &seed).await;
    let mut first_count = watch_count(&first).await;
    settle(&mut first_count, 1, "the seed").await;
    insert_order(&first).await;
    settle(&mut first_count, 2, "the tab's own write").await;

    let second = attach(&leader_lock, &seed).await;
    let mut second_count = watch_count(&second).await;
    settle(&mut second_count, 2, "a later tab").await;
    insert_order(&second).await;
    settle(&mut first_count, 3, "a sibling's write").await;

    drop((first_count, second_count, second, first));
    let reloaded = attach(&format!("{leader_lock}-reload"), &seed).await;
    let mut count = watch_count(&reloaded).await;
    settle(&mut count, 3, "the replica after a reload").await;
}

/// Run `step`, failing after 20 seconds.
async fn within<Output>(step: impl Future<Output = Output>, what: &str) -> Output {
    let mut step = pin!(step);
    let mut deadline = pin!(sleep(Duration::from_secs(20)));
    core::future::poll_fn(|context| {
        if let Poll::Ready(output) = step.as_mut().poll(context) {
            return Poll::Ready(output);
        }
        assert!(
            deadline.as_mut().poll(context).is_pending(),
            "{what}: no answer"
        );
        Poll::Pending
    })
    .await
}

#[wasm_bindgen_test]
async fn a_wake_leaves_a_standalone_worker_serving() {
    common::clear_the_pool().await;
    let seed = seed();
    let leader_lock = format!("connetto-standalone-wake-{}", harness::unique_base());

    let first = attach(&leader_lock, &seed).await;
    let mut first_count = watch_count(&first).await;
    settle(&mut first_count, 1, "the seed").await;
    connetto_web::visibility::report_wake();
    within(insert_order(&first), "a write after a wake").await;
    settle(&mut first_count, 2, "a write after a wake").await;

    let second = within(attach(&leader_lock, &seed), "a tab after a wake").await;
    let mut second_count = within(watch_count(&second), "a watch after a wake").await;
    settle(&mut second_count, 2, "a tab after a wake").await;
}
