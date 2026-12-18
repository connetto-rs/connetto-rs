//! The standalone demo page, a replica booted from a snapshot with no
//! server, a scripted teammate answering in the worker (R121). Built and
//! served with `trunk serve standalone.html` from `examples/leptos-demo`.

use connetto_demo_support as support;
use connetto_demo_support::standalone::{LEADER_LOCK, TEAMMATE, VISITOR, author_name, visitor_id};
use connetto_leptos::use_live;
use connetto_web::builder::{AttachedTab, TabTopology, WebClientBuilder};
use connetto_web::workers::WorkerBootstrap;
use leptos::mount::mount_to_body;
use leptos::prelude::*;
use rosetta_uuid::Uuid;
use wasm_bindgen_futures::spawn_local;

fn main() {
    connetto_web::logging::init_console();
    if web_sys::window().is_none() {
        spawn_local(async {
            if let Err(error) = support::standalone::boot_worker().await {
                tracing::error!(?error, "the standalone worker failed");
            }
        });
        return;
    }
    spawn_local(async {
        let attached = WebClientBuilder::new(support::DEMO_WS_URL, support::demo_schema())
            .attach(TabTopology {
                leader_lock: LEADER_LOCK,
                glue_url: &support::web::served_glue_url(),
                bootstrap: WorkerBootstrap::Generated,
            })
            .await;
        match attached {
            Ok(tab) => mount_to_body(move || view! { <StandalonePage tab=tab /> }),
            Err(error) => {
                let line = format!("The demo could not start: {error}");
                mount_to_body(move || view! { <p>{line}</p> });
            }
        }
    });
}

/// The orders, the team's notes and the reset, all read through `use_live`.
#[component]
fn StandalonePage(tab: AttachedTab) -> impl IntoView {
    let orders = use_live(
        &tab.client,
        support::OrdersNewestFirst,
        connetto_client::Lifetime::Element,
    );
    let notes = use_live(
        &tab.client,
        support::TeamNotesFor {
            team: support::standalone::team_identity(),
        },
        connetto_client::Lifetime::Element,
    );
    // Note keys are random, so the page lists notes in the order it saw them.
    let arrival = StoredValue::new(Vec::<Uuid>::new());
    let ordered_notes = Memo::new(move |_| {
        notes.value().with(|rows| {
            arrival.update_value(|seen| {
                seen.retain(|id| rows.iter().any(|row| row.id == *id));
                for row in rows {
                    if !seen.contains(&row.id) {
                        seen.push(row.id);
                    }
                }
            });
            arrival.with_value(|seen| {
                seen.iter()
                    .filter_map(|id| rows.iter().find(|row| row.id == *id).cloned())
                    .collect::<Vec<_>>()
            })
        })
    });
    let quantity = RwSignal::new(String::from("3"));
    let status = RwSignal::new(String::new());
    let tab = StoredValue::new_local(tab);
    let add_order = move |_| {
        let Ok(amount) = quantity.get_untracked().trim().parse::<i64>() else {
            status.set("The quantity is a whole number.".to_owned());
            return;
        };
        let client = tab.with_value(|tab| tab.client.clone());
        spawn_local(async move {
            match support::add_order(&client, &visitor_id(), amount).await {
                Ok(_) => status.set(format!(
                    "Added an order of {amount}. The teammate answers in about a second."
                )),
                Err(error) => status.set(format!("The order was refused: {error}")),
            }
        });
    };
    let reset = move |_| {
        let client = tab.with_value(|tab| tab.client.clone());
        spawn_local(async move {
            match client.reset_to_snapshot().await {
                Ok(()) => status.set("Back to the snapshot in every open tab.".to_owned()),
                Err(error) => status.set(format!("The reset failed: {error}")),
            }
        });
    };

    view! {
        <main style="font-family: sans-serif; max-width: 40rem; margin: 2rem auto; line-height: 1.5">
            <h1>"connetto with no server"</h1>
            <p>
                "This page runs without any server. You are signed in as "
                <strong>{VISITOR}</strong>
                ", your data lives in this browser and survives a reload. "
                "A scripted teammate, "
                <strong>{TEAMMATE}</strong>
                ", runs beside it and posts a team note about every order you add."
            </p>
            <section>
                <h2>"Your orders"</h2>
                <div style="display: flex; gap: 0.5rem">
                    <input
                        type="number"
                        min="0"
                        name="quantity"
                        prop:value=move || quantity.get()
                        on:input=move |event| quantity.set(event_target_value(&event))
                    />
                    <button on:click=add_order>"Add order"</button>
                </div>
                <ul>
                    {move || {
                        orders
                            .value()
                            .with(|rows| {
                                rows.iter()
                                    .map(|row| view! { <li>{format!("order of {}", row.quantity)}</li> })
                                    .collect_view()
                            })
                    }}
                </ul>
            </section>
            <section>
                <h2>"Team notes"</h2>
                <ul>
                    {move || {
                        ordered_notes
                            .get()
                            .into_iter()
                            .map(|note| view! { <li><strong>{author_name(&note.author_id)}</strong>": "{note.body}</li> })
                            .collect_view()
                    }}
                </ul>
            </section>
            <section>
                <h2>"Start over"</h2>
                <p>"Reset puts every tab back to the rows this demo started with."</p>
                <button on:click=reset>"Reset to the snapshot"</button>
            </section>
            <p>{move || status.get()}</p>
            <p>{move || orders.error().get().map(|error| format!("The orders stopped: {error}"))}</p>
            <p>{move || notes.error().get().map(|error| format!("The notes stopped: {error}"))}</p>
        </main>
    }
}
