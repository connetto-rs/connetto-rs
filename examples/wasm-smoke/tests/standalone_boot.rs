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
use connetto_wasm_smoke::workers::{DEMO_WS_URL, demo_schema, sleep, standalone_user};
use connetto_web::builder::{AttachedTab, TabTopology, WebClientBuilder};
use connetto_web::workers::WorkerBootstrap;
use diesel::prelude::*;
use futures_channel::mpsc::{UnboundedReceiver, unbounded};
use futures_util::StreamExt as _;
use futures_util::future::{Either, select};
use sqlite_diff_rs::{DiffOps, Insert, PatchSet, SimpleTable, Value};
use wasm_bindgen::JsCast as _;
use wasm_bindgen::JsValue;
use wasm_bindgen::closure::Closure;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct OrdersCount;

impl connetto_client::LiveSpec for OrdersCount {
    const NAME: &'static str = "orders_count";
    type Row = i64;
    type Handle = connetto_client::LiveValue<i64>;

    fn query<T>(
        &self,
    ) -> impl connetto_client::dsl::Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: connetto_core::Transport + connetto_core::traits::MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        orders::table.count()
    }
}

diesel::table! {
    orders (id) {
        id -> Binary,
        owner_id -> rosetta_uuid::sql_types::Uuid,
        quantity -> BigInt,
    }
}

/// A `created_at` in the replica's storage form, which its `CHECK` requires.
const CREATED_AT: &str = "2026-01-01 00:00:00.000000+00:00";

/// One order of [`standalone_user`], compressed as a snapshot seed.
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
        .set(1, Value::Blob(<[u8; 16]>::from(standalone_user()).to_vec()))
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

/// Attach a tab as [`attach`] does, the worker also running the colleague
/// script on `channel`.
async fn attach_with_colleague(leader_lock: &str, seed: &[u8], channel: &str) -> AttachedTab {
    let bytes = seed.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    WebClientBuilder::new(DEMO_WS_URL, demo_schema())
        .attach(TabTopology {
            leader_lock,
            glue_url: &harness::glue_url(),
            bootstrap: WorkerBootstrap::GeneratedCalling(format!(
                "db_worker_standalone_colleague_boot(new Uint8Array([{bytes}]), \"{channel}\")"
            )),
        })
        .await
        .expect("the tab attaches to the standalone worker")
}

/// The test's end of the colleague script's channel.
struct Script {
    port: web_sys::BroadcastChannel,
    lines: UnboundedReceiver<String>,
    changes: std::collections::VecDeque<String>,
    _listener: Closure<dyn FnMut(web_sys::MessageEvent)>,
}

impl Script {
    /// Listen on `channel` before the worker exists, since a channel
    /// buffers nothing for a late listener.
    fn listen(channel: &str) -> Self {
        let port = web_sys::BroadcastChannel::new(channel).expect("open the script channel");
        let (sender, lines) = unbounded();
        let listener = Closure::<dyn FnMut(web_sys::MessageEvent)>::new(
            move |event: web_sys::MessageEvent| {
                if let Some(line) = event.data().as_string() {
                    let _ = sender.unbounded_send(line);
                }
            },
        );
        port.set_onmessage(Some(listener.as_ref().unchecked_ref()));
        Self {
            port,
            lines,
            changes: std::collections::VecDeque::new(),
            _listener: listener,
        }
    }

    /// The next line the script posts, failing after 20 seconds.
    async fn next(&mut self, what: &str) -> String {
        let elapsed = pin!(sleep(Duration::from_secs(20)));
        match select(self.lines.next(), elapsed).await {
            Either::Left((Some(line), _)) => line,
            Either::Left((None, _)) => panic!("{what}: the script channel closed"),
            Either::Right(_) => panic!("{what}: the script posted nothing in 20 seconds"),
        }
    }

    /// Ask the colleague to write an order of `quantity` under `request`,
    /// answering the script's reply.
    async fn write(&mut self, request: &str, quantity: i64) -> String {
        self.port
            .post_message(&JsValue::from_str(&format!("write:{request}:{quantity}")))
            .expect("post the colleague's write");
        loop {
            let line = self.next("the colleague's answer").await;
            if let Some(answer) = line.strip_prefix(&format!("wrote:{request}:")) {
                return answer.to_owned();
            }
            assert!(
                line.starts_with("change:") || line.starts_with("missed:"),
                "the script posted {line} before answering {request}"
            );
            self.changes.push_back(line);
        }
    }

    /// The next change line, skipping the write answers between.
    async fn change(&mut self, what: &str) -> String {
        if let Some(line) = self.changes.pop_front() {
            return line;
        }
        loop {
            let line = self.next(what).await;
            if line.starts_with("change:") || line.starts_with("missed:") {
                return line;
            }
        }
    }
}

async fn insert_order(tab: &AttachedTab) {
    tab.client
        .write(|connection| {
            diesel::insert_into(orders::table)
                .values((
                    orders::id.eq(new_id()),
                    orders::owner_id.eq(standalone_user()),
                    orders::quantity.eq(3_i64),
                ))
                .execute(connection)
        })
        .await
        .expect("the tab writes an order");
}

async fn watch_count(tab: &AttachedTab) -> LiveValue<i64> {
    tab.client
        .live(OrdersCount, connetto_client::Lifetime::Element)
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

#[wasm_bindgen_test]
async fn a_colleague_write_reaches_every_tab_and_the_change_stream_names_its_author() {
    common::clear_the_pool().await;
    let seed = seed();
    let base = harness::unique_base();
    let leader_lock = format!("connetto-standalone-colleague-leader-{base}");
    let channel = format!("connetto-standalone-colleague-{base}");
    let mut script = Script::listen(&channel);

    let first = attach_with_colleague(&leader_lock, &seed, &channel).await;
    assert_eq!(script.next("the script starting").await, "ready");
    let second = attach_with_colleague(&leader_lock, &seed, &channel).await;
    let mut first_count = watch_count(&first).await;
    let mut second_count = watch_count(&second).await;
    settle(&mut first_count, 1, "the seed").await;
    settle(&mut second_count, 1, "the seed in a sibling").await;

    assert_eq!(script.write("accepted", 7).await, "ok");
    assert_eq!(
        script.change("the colleague's write").await,
        "change:colleague:orders"
    );
    settle(&mut first_count, 2, "the colleague's write").await;
    settle(&mut second_count, 2, "the colleague's write in a sibling").await;

    let refused = script.write("refused", -1).await;
    assert!(
        refused.starts_with("err:"),
        "a negative quantity is refused, got {refused}"
    );
    insert_order(&first).await;
    assert_eq!(
        script.change("the visitor's write").await,
        "change:visitor:orders",
        "the refused write named no change"
    );
    settle(&mut second_count, 3, "the visitor's write in a sibling").await;
}

#[wasm_bindgen_test]
async fn a_reset_from_one_tab_restores_the_seed_in_every_tab() {
    common::clear_the_pool().await;
    let seed = seed();
    let base = harness::unique_base();
    let leader_lock = format!("connetto-standalone-reset-leader-{base}");
    let channel = format!("connetto-standalone-reset-{base}");
    let mut script = Script::listen(&channel);

    let first = attach_with_colleague(&leader_lock, &seed, &channel).await;
    assert_eq!(script.next("the script starting").await, "ready");
    let second = attach_with_colleague(&leader_lock, &seed, &channel).await;
    let mut first_count = watch_count(&first).await;
    let mut second_count = watch_count(&second).await;
    insert_order(&first).await;
    assert_eq!(script.write("before-reset", 2).await, "ok");
    settle(
        &mut first_count,
        3,
        "the visitor's and the colleague's writes",
    )
    .await;
    settle(&mut second_count, 3, "both writes in a sibling").await;

    first
        .client
        .reset_to_snapshot()
        .await
        .expect("the worker resets to the snapshot");
    let reset = loop {
        let line = script.change("the reset").await;
        if line.starts_with("change:reset:") {
            break line;
        }
    };
    assert!(
        reset.split([':', ',']).any(|table| table == "orders"),
        "the reset names the orders table, got {reset}"
    );
    settle(&mut first_count, 1, "the seed after the reset").await;
    settle(
        &mut second_count,
        1,
        "the seed after the reset in a sibling",
    )
    .await;
}
