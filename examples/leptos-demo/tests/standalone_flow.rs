//! The standalone demo's worker boots its snapshot with no server, its
//! scripted teammate answers each order the visitor adds with a team note,
//! and a reset from a tab puts the snapshot back.
//!
//! Each run starts on a fresh browser profile, so the replica boots from the
//! snapshot.

#![cfg(all(target_arch = "wasm32", feature = "web"))]

use core::future::Future;
use core::pin::pin;
use core::task::Poll;
use core::time::Duration;

use connetto_client::LiveValue;
use connetto_demo_support::standalone::{LEADER_LOCK, visitor_id};
use connetto_demo_support::team_notes;
use connetto_demo_support::web::served_glue_url;
use connetto_web::builder::{AttachedTab, TabTopology, WebClientBuilder};
use connetto_web::workers::{self, WorkerBootstrap};
use diesel::prelude::*;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct TeamNotesCount;

impl connetto_client::LiveSpec for TeamNotesCount {
    const NAME: &'static str = "team_notes_count";
    type Row = i64;
    type Handle = LiveValue<i64>;

    fn query<T>(
        &self,
    ) -> impl connetto_client::Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: connetto_core::traits::Transport + connetto_core::traits::MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        team_notes::table.count()
    }
}

/// Wait until `count` answers `expected`, failing after 20 seconds.
async fn settle(count: &mut LiveValue<i64>, expected: i64, what: &str) {
    let mut deadline = pin!(workers::sleep(Duration::from_secs(20)));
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

/// Attach a tab through the demo crate, whose `db_worker_standalone_boot`
/// export the spawned worker calls.
async fn attach() -> AttachedTab {
    WebClientBuilder::new(
        connetto_leptos_demo::DEMO_WS_URL,
        connetto_leptos_demo::demo_schema(),
    )
    .attach(TabTopology {
        leader_lock: &format!("{LEADER_LOCK}-suite"),
        glue_url: &served_glue_url(),
        bootstrap: WorkerBootstrap::GeneratedCalling("db_worker_standalone_boot()".to_owned()),
    })
    .await
    .expect("the tab attaches to the standalone worker")
}

#[wasm_bindgen_test]
async fn the_teammate_answers_each_new_order_and_a_reset_puts_the_snapshot_back() {
    let tab = attach().await;
    let mut orders = tab
        .client
        .live(
            connetto_demo_support::OrdersCount,
            connetto_client::Lifetime::Element,
        )
        .await
        .expect("watch the orders");
    let mut notes = tab
        .client
        .live(TeamNotesCount, connetto_client::Lifetime::Element)
        .await
        .expect("watch the team notes");
    settle(&mut orders, 2, "the seeded orders").await;
    settle(&mut notes, 1, "the teammate's welcome").await;

    connetto_demo_support::add_order(&tab.client, &visitor_id(), 4)
        .await
        .expect("the visitor adds an order");
    settle(&mut orders, 3, "the visitor's order").await;
    settle(&mut notes, 2, "the teammate's answer").await;

    tab.client
        .reset_to_snapshot()
        .await
        .expect("the worker resets to the snapshot");
    settle(&mut orders, 2, "the orders after the reset").await;
    settle(&mut notes, 1, "the notes after the reset").await;
}
