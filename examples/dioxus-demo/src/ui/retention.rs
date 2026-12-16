//! The retention pane: the replica mirror's footprint and the trim pass.

use connetto_demo_support as support;
use connetto_dioxus::use_live;
use dioxus::prelude::*;
use dioxus_free_icons::Icon;
use dioxus_free_icons::icons::fa_solid_icons::FaBroom;

use super::{ClientSlot, Footprint, PaneInfo, StorageLine};

/// The retention pane.
#[component]
pub fn RetentionPane() -> Element {
    let ClientSlot(client_slot) = use_context::<ClientSlot>();
    let client = client_slot.read().clone().expect("mounted with a client");
    let Footprint(footprint) = use_context::<Footprint>();
    let StorageLine(storage_line) = use_context::<StorageLine>();
    let (pages, free) = *footprint.read();
    let tidy_client = client.clone();
    // The rows the live subscriptions still cover, which the trim pass spares.
    let orders_live = use_live(
        &client,
        support::OrdersNewestFirst,
        connetto_client::Lifetime::Element,
    );
    let notes_live = use_live(
        &client,
        support::NotesRows,
        connetto_client::Lifetime::Element,
    );
    let photos_live = use_live(
        &client,
        support::PhotosRows,
        connetto_client::Lifetime::Element,
    );
    let covered = orders_live.value().read().len()
        + notes_live.value().read().len()
        + photos_live.value().read().len();

    rsx! {
        div { class: "pane toned tone-retention",
            h2 {
                Icon { icon: FaBroom, width: 14, height: 14 }
                {support::RETENTION_PANE_TITLE} " "
                span { class: "badge trim", {support::RETENTION_BADGE} }
            }
            p { {support::retention_readout(pages, free, covered)} }
            p { {support::RETENTION_EXPLAINER} }
            div { class: "row",
                button {
                    onclick: move |_| {
                        let client = tidy_client.clone();
                        let footprint = footprint;
                        let mut storage_line = storage_line;
                        spawn(async move {
                            let mut footprint = footprint;
                            if let Err(err) = client.tidy().await {
                                tracing::error!(error = %err, "free up space failed");
                            }
                            footprint.set(support::replica_footprint(&client).await);
                            storage_line.set(support::storage_line(&client).await);
                        });
                    },
                    Icon { icon: FaBroom, width: 14, height: 14 }
                    "Free up space"
                }
            }
            PaneInfo { text: support::RETENTION_INFO }
        }
    }
}
