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
                RETRY
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .owed = true;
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

    pub(crate) async fn refresh_permission() {
        if let Ok(permission) = pushups::permission_status().await {
            super::set_alerts(permission == pushups::Permission::Granted);
            if permission == pushups::Permission::Denied {
                RETRY
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .refused = true;
            }
        }
    }

    pub(crate) async fn back() {
        let permission = pushups::permission_status().await.ok();
        if let Some(permission) = permission {
            super::set_alerts(permission == pushups::Permission::Granted);
        }
        let register = {
            let mut retry = RETRY
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match permission {
                Some(permission) => retry.permission(permission),
                None => core::mem::take(&mut retry.owed),
            }
        };
        if register && let Err(error) = pushups::register() {
            RETRY
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .owed = true;
            tracing::warn!(%error, "push registration request failed");
        }
    }

    #[cfg(test)]
    mod tests {
        use super::Retry;
        use pushups::Permission;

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
            assert!(
                super::RETRY
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .owed
            );
        }
    }
}

#[cfg(all(feature = "pushups", not(target_family = "wasm")))]
pub use events::handle;
#[cfg(all(feature = "pushups", not(target_family = "wasm")))]
pub(crate) use events::{back, refresh_permission};
