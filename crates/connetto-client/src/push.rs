//! Process-wide push registration shared by every client.

use connetto_core::messages::{PushBinding, push::Token};
use std::sync::LazyLock;
use tokio::sync::watch;

#[derive(Clone, Debug, Default)]
pub(crate) struct Registration {
    token: Option<Token>,
    alerts: bool,
}

static REGISTRATION: LazyLock<watch::Sender<Registration>> =
    LazyLock::new(|| watch::channel(Registration::default()).0);

/// Store the device's latest push token and notify open clients.
pub fn set_token(token: Token) {
    REGISTRATION.send_if_modified(|registration| {
        if registration.token.as_ref() == Some(&token) {
            return false;
        }
        registration.token = Some(token);
        true
    });
}

/// Store whether the user permits visible notifications.
pub fn set_alerts(alerts: bool) {
    REGISTRATION.send_if_modified(|registration| {
        if registration.alerts == alerts {
            return false;
        }
        registration.alerts = alerts;
        true
    });
}

pub(crate) fn subscribe() -> watch::Receiver<Registration> {
    REGISTRATION.subscribe()
}

impl Registration {
    pub(crate) fn binding(&self) -> Option<PushBinding> {
        self.token.as_ref().map(|token| PushBinding {
            token: token.clone(),
            alerts: self.alerts,
        })
    }
}

#[cfg(all(feature = "pushups", not(target_family = "wasm")))]
mod events {
    use std::sync::Mutex;

    #[derive(Default)]
    struct Retry {
        owed: bool,
        refused: bool,
    }

    impl Retry {
        fn permission(&mut self, permission: pushups::Permission) -> bool {
            let granted = permission == pushups::Permission::Granted;
            let register = core::mem::take(&mut self.owed) || (granted && self.refused);
            self.refused = permission == pushups::Permission::Denied;
            register
        }
    }

    static RETRY: Mutex<Retry> = Mutex::new(Retry {
        owed: false,
        refused: false,
    });

    /// Retain registration events immediately and return wake work for the application's runtime.
    ///
    /// ```
    /// fn install_push_handler(runtime: tokio::runtime::Handle) {
    ///     pushups::set_handler(move |event| {
    ///         drop(runtime.spawn(connetto_client::push::handle(&event)));
    ///     });
    /// }
    /// ```
    pub fn handle(event: &pushups::Event) -> impl Future<Output = ()> + Send + use<> {
        let targets = match event {
            pushups::Event::Token(token) => {
                super::set_token(token.clone());
                Vec::new()
            }
            pushups::Event::RegistrationFailed(error) => {
                retry().owed = true;
                tracing::warn!(%error, "push registration failed");
                Vec::new()
            }
            pushups::Event::Message(_) | pushups::Event::MessagesDropped => {
                crate::builder::background::PROCESS.push_targets()
            }
        };
        async move {
            for target in targets {
                target.catch_up().await;
            }
        }
    }

    /// The process's registration retry state.
    fn retry() -> std::sync::MutexGuard<'static, Retry> {
        RETRY
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Record a permission reading taken while binding.
    fn observed(permission: pushups::Permission) {
        super::set_alerts(permission == pushups::Permission::Granted);
        if permission == pushups::Permission::Denied {
            retry().refused = true;
        }
    }

    /// Record the permission read as the app returns, answering whether a registration request is owed.
    fn returned(permission: Option<pushups::Permission>) -> bool {
        if let Some(permission) = permission {
            super::set_alerts(permission == pushups::Permission::Granted);
        }
        let mut retry = retry();
        match permission {
            Some(permission) => retry.permission(permission),
            None => core::mem::take(&mut retry.owed),
        }
    }

    /// Ask the platform for a token, owing another request when it refuses.
    fn request_registration() {
        if let Err(error) = pushups::register() {
            retry().owed = true;
            tracing::warn!(%error, "push registration request failed");
        }
    }

    pub(crate) async fn refresh_permission() {
        if let Ok(permission) = pushups::permission_status().await {
            observed(permission);
        }
    }

    pub(crate) async fn back() {
        if returned(pushups::permission_status().await.ok()) {
            request_registration();
        }
    }

    #[cfg(test)]
    mod tests {
        use super::Retry;
        use pushups::Permission;

        /// Serialises the tests that change the process-wide registration state.
        static GLOBALS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        #[test]
        fn registration_retry_is_owed_once_and_after_refusal() {
            let mut retry = Retry {
                owed: true,
                refused: false,
            };
            assert!(retry.permission(Permission::Denied));
            assert!(!retry.permission(Permission::Denied));
            assert!(retry.permission(Permission::Granted));
            assert!(!retry.permission(Permission::Granted));
        }

        #[tokio::test]
        async fn permission_readings_set_alerts_and_owe_registration_after_refusal_or_failure() {
            let _globals = GLOBALS.lock().await;
            *super::retry() = Retry::default();
            super::observed(Permission::Denied);
            assert!(!super::super::subscribe().borrow().alerts);
            assert!(
                super::returned(Some(Permission::Granted)),
                "a grant after a refusal registers"
            );
            assert!(super::super::subscribe().borrow().alerts);
            assert!(!super::returned(Some(Permission::Granted)));
            assert!(!super::returned(None));
            // No test process configures pushups, so every platform refuses the request.
            super::request_registration();
            assert!(
                super::returned(None),
                "a refused request is owed even when the permission cannot be read"
            );
            assert!(!super::returned(None));
        }

        #[tokio::test]
        async fn pushups_events_bind_tokens_and_wake_every_open_client() {
            use crate::builder::background::{LaunchClaim, PROCESS};
            use core::sync::atomic::{AtomicUsize, Ordering};
            use std::sync::Arc;
            struct Target(AtomicUsize);
            impl crate::live::CatchUpTarget for Target {
                fn catch_up(&self) -> core::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
                    Box::pin(async {
                        self.0.fetch_add(1, Ordering::Relaxed);
                    })
                }
            }
            let _globals = GLOBALS.lock().await;
            let first = Arc::new(Target(AtomicUsize::new(0)));
            let second = Arc::new(Target(AtomicUsize::new(0)));
            let LaunchClaim::Open(first_slot) =
                PROCESS.claim_launch::<()>(None).await.expect("first slot")
            else {
                panic!("foreground slot");
            };
            first_slot.opened(None, first.clone());
            let LaunchClaim::Open(second_slot) =
                PROCESS.claim_launch::<()>(None).await.expect("second slot")
            else {
                panic!("foreground slot");
            };
            second_slot.opened(None, second.clone());
            let token = pushups::Token::Fcm {
                token: "event-token".into(),
                keys: None,
            };
            let older = super::handle(&pushups::Event::Token(pushups::Token::Fcm {
                token: "older-event".into(),
                keys: None,
            }));
            let newer = super::handle(&pushups::Event::Token(token.clone()));
            newer.await;
            older.await;
            assert_eq!(super::super::subscribe().borrow().token, Some(token));
            super::handle(&pushups::Event::Message(pushups::Message {
                payload: Vec::new(),
                started_app: false,
            }))
            .await;
            super::handle(&pushups::Event::MessagesDropped).await;
            assert_eq!(first.0.load(Ordering::Relaxed), 2);
            assert_eq!(second.0.load(Ordering::Relaxed), 2);
            super::handle(&pushups::Event::RegistrationFailed(
                pushups::Error::Platform("refused".into()),
            ))
            .await;
            assert!(super::retry().owed);
        }
    }
}

#[cfg(all(feature = "pushups", not(target_family = "wasm")))]
pub use events::handle;
#[cfg(all(feature = "pushups", not(target_family = "wasm")))]
pub(crate) use events::{back, refresh_permission};
