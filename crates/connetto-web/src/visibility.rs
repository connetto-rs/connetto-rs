//! Tab visibility aggregation and page wakes for the worker's relay hub.
//!
//! The browser application is away when no tab of the origin is visible, and
//! back when any tab becomes visible, a closing tab counting as hidden. Each
//! tab posts its `visibilitychange` and page hide on a plain
//! `BroadcastChannel` with the tab's identity, the client id it declares to
//! the hub and that also names its liveness lock. The worker aggregates the
//! reports into one `away` moment and one `back` moment for the worker's
//! gate controller per transition, reading them from the system clock at the
//! instant the transition happens. Each return also asks the hub to catch
//! up, and so does a page that learned the server holds changes, through a
//! wake on the same channel.
//!
//! Visibility and wakes are not secrets, so a channel shared with other
//! same-origin scripts is fine. The worker's private port carries nothing of
//! this kind, because it is the only channel a non-extractable key may cross.

use std::collections::HashSet;

use wasm_bindgen::JsCast;
use wasm_bindgen::closure::Closure;
use wasm_bindgen::prelude::JsValue;
use wasm_bindgen_futures::spawn_local;
use web_sys::{BroadcastChannel, Event, MessageEvent, VisibilityState};

use connetto_client::{Moment, SystemClock};

use crate::relay::RelayHub;

/// The channel carrying tab visibility reports.
pub const VISIBILITY_CHANNEL: &str = "connetto-visibility";

/// The message a page posts when the server holds changes.
const WAKE: &str = "wake";

/// The prefix of a page's push binding report, followed by the binding as JSON.
pub(crate) const PUSH_PREFIX: &str = "push:";

/// One report the worker's visibility tracker receives.
enum Report {
    /// A tab reported its own visibility, which also registers the tab.
    State {
        /// The reporting tab's client id.
        tab: String,
        /// Whether the tab is visible.
        visible: bool,
    },
    /// The tab's liveness lock was released, so the tab is gone and counts
    /// as hidden.
    Dead {
        /// The vanished tab's client id.
        tab: String,
    },
    /// A page learned the server holds changes the worker has not fetched.
    Wake,
    /// A page learned the device's push binding.
    Push(connetto_core::messages::PushBinding),
}

/// Decode one report from the channel.
fn decode(message: &str) -> Option<Report> {
    if message == WAKE {
        return Some(Report::Wake);
    }
    if let Some(binding) = message.strip_prefix(PUSH_PREFIX) {
        return serde_json::from_str(binding).ok().map(Report::Push);
    }
    let rest = message.strip_prefix("vis:")?;
    let (tab, state) = rest.rsplit_once(':')?;
    let visible = match state {
        "v" => true,
        "h" => false,
        _ => return None,
    };
    Some(Report::State {
        tab: tab.to_owned(),
        visible,
    })
}

/// Tell the worker to fetch server changes through [`RelayHub::catch_up`].
pub fn report_wake() {
    let Ok(channel) = BroadcastChannel::new(VISIBILITY_CHANNEL) else {
        tracing::error!("visibility: the visibility channel could not be opened");
        return;
    };
    let _ = channel.post_message(&JsValue::from_str(WAKE));
}

/// Report this tab's visibility to the worker under `client_id`, tab side.
///
/// The current state posts at once, so a tab that installs late still counts,
/// and each `visibilitychange` and page hide posts the new state. A closing
/// tab counts as hidden through the same report, and when it cannot report at
/// all, through the worker's watch of the tab's liveness lock.
pub fn report_visibility(client_id: impl Into<String>) {
    let id: String = client_id.into();
    let Some(window) = web_sys::window() else {
        tracing::warn!("visibility: no window to report from");
        return;
    };
    let Ok(channel) = BroadcastChannel::new(VISIBILITY_CHANNEL) else {
        tracing::error!("visibility: the visibility channel could not be opened");
        return;
    };
    let Some(document) = window.document() else {
        tracing::warn!("visibility: no document to report from");
        return;
    };
    // The current state posts before a listener can fire, so the worker sees
    // the tab from its first moment.
    let visible = document.visibility_state() != VisibilityState::Hidden;
    let message = format!("vis:{id}:{}", if visible { "v" } else { "h" });
    let _ = channel.post_message(&JsValue::from_str(&message));
    #[cfg(feature = "pushups")]
    crate::push::report_current(visible);
    // Each listener closure owns its channel and its copy of the id, so both
    // stay open for the page's life.
    let on_change = {
        let channel = channel.clone();
        let id = id.clone();
        let document = document.clone();
        Closure::<dyn FnMut(Event)>::new(move |_event: Event| {
            let visible = document.visibility_state() != VisibilityState::Hidden;
            let message = format!("vis:{id}:{}", if visible { "v" } else { "h" });
            let _ = channel.post_message(&JsValue::from_str(&message));
            #[cfg(feature = "pushups")]
            if visible {
                crate::push::report_current(true);
            }
        })
    };
    let on_hide = {
        let channel = channel.clone();
        let id = id.clone();
        Closure::<dyn FnMut(Event)>::new(move |_event: Event| {
            let _ = channel.post_message(&JsValue::from_str(&format!("vis:{id}:h")));
        })
    };
    let _ = document
        .add_event_listener_with_callback("visibilitychange", on_change.as_ref().unchecked_ref());
    let _ = window.add_event_listener_with_callback("pagehide", on_hide.as_ref().unchecked_ref());
    on_change.forget();
    on_hide.forget();
}

/// Aggregate the tabs' visibility into away-and-back moments for the
/// worker's hub, worker side, and hand the pages' wakes to it.
///
/// The application is away when no tab of the origin is visible and back when
/// any tab becomes visible, a closing tab counting as hidden. Each
/// transition feeds the hub's gate one `away` moment and one `back` moment,
/// read at the instant it happens, and each return also asks the hub to
/// catch up. A tab's death is learned from its liveness lock freeing, so a
/// tab that cannot report its own close still counts as hidden. A gate the
/// boot did not arm ignores its moments.
pub fn track_visibility(hub: RelayHub) {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Report>();
    let Ok(channel) = BroadcastChannel::new(VISIBILITY_CHANNEL) else {
        tracing::error!("visibility: the visibility channel could not be opened");
        return;
    };
    let on_message = {
        let tx = tx.clone();
        Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
            let Some(message) = event.data().as_string() else {
                return;
            };
            if let Some(report) = decode(&message) {
                let _ = tx.send(report);
            }
        })
    };
    channel.set_onmessage(Some(on_message.as_ref().unchecked_ref()));
    on_message.forget();
    let watch_tx = tx.clone();
    spawn_local(async move {
        hub.set_presence(false);
        let mut visible: HashSet<String> = HashSet::new();
        let mut known: HashSet<String> = HashSet::new();
        while let Some(report) = rx.recv().await {
            match report {
                Report::State {
                    tab,
                    visible: is_visible,
                } => {
                    // A tab's first report registers its liveness watch. A
                    // tab that opted out of liveness holds no lock and is
                    // never watched.
                    if known.insert(tab.clone()) {
                        watch_liveness(tab.clone(), watch_tx.clone());
                    }
                    set_visibility(&hub, &mut visible, &tab, is_visible);
                }
                // A closing tab counts as hidden.
                Report::Dead { tab } => {
                    set_visibility(&hub, &mut visible, &tab, false);
                }
                Report::Wake => hub.catch_up(),
                Report::Push(binding) => hub.bind_push(binding),
            }
        }
    });
    // The tracker lives for the worker's whole life, so the channel is not
    // dropped.
    std::mem::forget(channel);
}

/// Watch a tab's liveness lock and report the tab as dead when the browser
/// releases it.
fn watch_liveness(tab: String, tx: tokio::sync::mpsc::UnboundedSender<Report>) {
    spawn_local(async move {
        let name = crate::locks::tab_lock_name(&tab);
        if crate::locks::lock_is_held(&name).await {
            crate::locks::wait_until_free(&name).await;
            let _ = tx.send(Report::Dead { tab });
        }
    });
}

/// Apply one visibility change, feeding the hub's gate the away-and-back
/// transition moments and asking the hub to catch up on each return.
fn set_visibility(hub: &RelayHub, visible: &mut HashSet<String>, tab: &str, is_visible: bool) {
    let was_away = visible.is_empty();
    if is_visible {
        visible.insert(tab.to_owned());
    } else {
        visible.remove(tab);
    }
    let is_away = visible.is_empty();
    if was_away != is_away {
        hub.set_presence(!is_away);
    }
    if was_away && !is_away {
        hub.gate().back(Moment::now(&SystemClock));
        hub.catch_up();
    } else if !was_away && is_away {
        hub.gate().away(Moment::now(&SystemClock));
    }
}
