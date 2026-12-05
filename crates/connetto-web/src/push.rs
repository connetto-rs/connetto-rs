//! Page push registration reports for the relay hub.

use connetto_core::messages::PushBinding;
use wasm_bindgen::JsValue;
use web_sys::BroadcastChannel;

/// Report the page's push binding to the worker.
///
/// # Errors
///
/// Returns an error when the channel cannot open or accept the report.
pub fn report_binding(binding: &PushBinding) -> Result<(), JsValue> {
    let channel = BroadcastChannel::new(crate::visibility::VISIBILITY_CHANNEL)?;
    let payload =
        serde_json::to_string(binding).map_err(|error| JsValue::from_str(&error.to_string()))?;
    channel.post_message(&JsValue::from_str(&format!(
        "{}{payload}",
        crate::visibility::PUSH_PREFIX
    )))
}

#[cfg(feature = "pushups")]
mod events {
    use connetto_core::messages::PushBinding;
    use std::cell::RefCell;
    use wasm_bindgen_futures::spawn_local;

    #[derive(Default)]
    struct State {
        token: Option<pushups::Token>,
        owed: bool,
        refused: bool,
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::default();
    }

    /// Forward an event from the application's `pushups` handler.
    pub fn handle(event: &pushups::Event) {
        match event {
            pushups::Event::Token(token) => {
                STATE.with_borrow_mut(|state| state.token = Some(token.clone()));
                spawn_local(refresh(false));
            }
            pushups::Event::RegistrationFailed(error) => {
                STATE.with_borrow_mut(|state| state.owed = true);
                tracing::warn!(%error, "push registration failed");
            }
            pushups::Event::Message(_) | pushups::Event::MessagesDropped => {
                crate::visibility::report_wake();
            }
        }
    }

    pub(crate) fn report_current(foreground: bool) {
        spawn_local(refresh(foreground));
    }

    async fn refresh(returned: bool) {
        let Ok(permission) = pushups::permission_status().await else {
            return;
        };
        let granted = permission == pushups::Permission::Granted;
        let (binding, register) = STATE.with_borrow_mut(|state| {
            let register =
                returned && (core::mem::take(&mut state.owed) || (granted && state.refused));
            state.refused = permission == pushups::Permission::Denied;
            (
                state.token.as_ref().map(|token| PushBinding {
                    token: token.clone(),
                    alerts: granted,
                }),
                register,
            )
        });
        if let Some(binding) = binding
            && let Err(error) = super::report_binding(&binding)
        {
            tracing::warn!(?error, "push binding report failed");
        }
        if register && let Err(error) = pushups::register() {
            STATE.with_borrow_mut(|state| state.owed = true);
            tracing::warn!(%error, "push registration request failed");
        }
    }
}

#[cfg(feature = "pushups")]
pub use events::handle;
#[cfg(feature = "pushups")]
pub(crate) use events::report_current;
