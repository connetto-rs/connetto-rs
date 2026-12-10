//! Refresh rotation survives cancellation of its caller.

use std::sync::Arc;
use std::time::Duration;

use connetto_client::auth::NativeAuthenticator;
use connetto_client::{ClientError, MemoryRefreshStore};
use connetto_core::traits::{RefreshFuture, RefreshTokenStore};
use tokio::sync::Notify;

/// A credential store that pauses the rotated write before persistence.
#[derive(Default)]
struct PausedStore {
    records: MemoryRefreshStore,
    storing: Notify,
    release: Notify,
    stored: Notify,
}

impl RefreshTokenStore for PausedStore {
    type Error = ClientError;

    /// Read the persisted credential.
    fn load<'a>(&'a self, account: &'a str) -> RefreshFuture<'a, Option<String>, ClientError> {
        self.records.load(account)
    }

    /// Pause the rotated write until the test releases it.
    fn store<'a>(&'a self, account: &'a str, token: &'a str) -> RefreshFuture<'a, (), ClientError> {
        Box::pin(async move {
            self.storing.notify_one();
            self.release.notified().await;
            self.records.store(account, token).await?;
            self.stored.notify_one();
            Ok(())
        })
    }

    /// Remove the persisted credential.
    fn clear<'a>(&'a self, account: &'a str) -> RefreshFuture<'a, (), ClientError> {
        self.records.clear(account)
    }

    /// List the stored accounts.
    fn accounts(&self) -> RefreshFuture<'_, Vec<String>, ClientError> {
        self.records.accounts()
    }

    /// Report the backing store's credential protection.
    fn protection(&self) -> connetto_client::Custody {
        self.records.protection()
    }
}

/// The public paths that can rotate a refresh token.
enum RefreshEntry {
    Access,
    Acquire,
    TokenSource,
}

/// Cancel a public refresh path after its response arrives and before persistence.
async fn cancel_before_persistence(entry: RefreshEntry) {
    tokio::time::timeout(Duration::from_secs(3), async {
        let store = Arc::new(PausedStore::default());
        store.records.store("account", "original").await.unwrap();
        let response_release = Arc::new(Notify::new());
        let response_gate = Arc::clone(&response_release);
        let router = axum::Router::new().route(
            "/auth/refresh",
            axum::routing::post(
                move |axum::Json(body): axum::Json<serde_json::Value>| async move {
                    assert_eq!(body["refresh_token"], "original");
                    response_gate.notified().await;
                    axum::Json(serde_json::json!({
                        "access_token": "access",
                        "refresh_token": "rotated",
                        "user_id": connetto_test_harness::ids::user("account"),
                        "session_expires_at": 1000
                    }))
                },
            ),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let authenticator = Arc::new(NativeAuthenticator::new(
            format!("http://{address}"),
            "provider",
            store.clone(),
            Some("account".to_owned()),
        ));
        let mut refresh = Box::pin(async {
            match entry {
                RefreshEntry::Access => authenticator
                    .refresh_access()
                    .await
                    .map(|session| session.access_token),
                RefreshEntry::Acquire => authenticator
                    .acquire()
                    .await
                    .map(|session| session.access_token),
                RefreshEntry::TokenSource => authenticator.token_source().token().await,
            }
        });
        response_release.notify_one();
        tokio::select! {
            biased;
            () = store.storing.notified() => {},
            result = &mut refresh => panic!("refresh completed before persistence {result:?}"),
        }
        drop(refresh);
        assert_eq!(
            store.records.load("account").await.unwrap().as_deref(),
            Some("original")
        );
        store.release.notify_one();
        store.stored.notified().await;
        assert_eq!(
            store.records.load("account").await.unwrap().as_deref(),
            Some("rotated")
        );
        server.abort();
    })
    .await
    .expect("refresh cancellation proof exceeded its bound");
}

/// A cancelled direct refresh still persists its rotated token.
#[tokio::test]
async fn cancelled_refresh_persists_the_rotated_token() {
    cancel_before_persistence(RefreshEntry::Access).await;
}

/// A cancelled acquisition still persists its silent refresh.
#[tokio::test]
async fn cancelled_acquisition_persists_the_rotated_token() {
    cancel_before_persistence(RefreshEntry::Acquire).await;
}

/// A cancelled pump token request still persists its rotated token.
#[tokio::test]
async fn cancelled_token_source_persists_the_rotated_token() {
    cancel_before_persistence(RefreshEntry::TokenSource).await;
}

/// Independent wrappers over one backing store share its refresh serialization.
struct NamedStore {
    records: Arc<MemoryRefreshStore>,
    identity: String,
}

impl RefreshTokenStore for NamedStore {
    type Error = ClientError;

    /// Identify the shared backing store.
    fn storage_identity(&self) -> Option<&str> {
        Some(&self.identity)
    }

    /// Read the persisted credential.
    fn load<'a>(&'a self, account: &'a str) -> RefreshFuture<'a, Option<String>, ClientError> {
        self.records.load(account)
    }

    /// Persist the rotated credential.
    fn store<'a>(&'a self, account: &'a str, token: &'a str) -> RefreshFuture<'a, (), ClientError> {
        self.records.store(account, token)
    }

    /// Remove the persisted credential.
    fn clear<'a>(&'a self, account: &'a str) -> RefreshFuture<'a, (), ClientError> {
        self.records.clear(account)
    }

    /// List the stored accounts.
    fn accounts(&self) -> RefreshFuture<'_, Vec<String>, ClientError> {
        self.records.accounts()
    }

    /// Report the backing store's credential protection.
    fn protection(&self) -> connetto_client::Custody {
        self.records.protection()
    }
}

/// A new authenticator waits for a cancelled caller's exchange before loading its token.
#[tokio::test]
async fn a_second_refresh_waits_for_the_detached_exchange() {
    tokio::time::timeout(Duration::from_secs(3), async {
        let records = Arc::new(MemoryRefreshStore::default());
        records.store("account", "original").await.unwrap();
        let response_release = Arc::new(Notify::new());
        let response_gate = Arc::clone(&response_release);
        let (requests, mut received) = tokio::sync::mpsc::channel(2);
        let router = axum::Router::new().route(
            "/auth/refresh",
            axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| async move {
                let token = body["refresh_token"].as_str().unwrap();
                requests.send(token.to_owned()).await.unwrap();
                if token == "original" {
                    response_gate.notified().await;
                }
                axum::Json(serde_json::json!({
                    "access_token": "access",
                    "refresh_token": if token == "original" { "rotated" } else { "rotated-again" },
                    "user_id": connetto_test_harness::ids::user("account"),
                    "session_expires_at": 1000
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        let authenticator = || {
            NativeAuthenticator::new(
                format!("http://{address}"),
                "provider",
                Arc::new(NamedStore {
                    records: Arc::clone(&records),
                    identity: address.to_string(),
                }),
                Some("account".to_owned()),
            )
        };
        let first = authenticator();
        let second = authenticator();
        let mut refresh = Box::pin(first.refresh_access());
        tokio::select! {
            biased;
            token = received.recv() => assert_eq!(token.as_deref(), Some("original")),
            result = &mut refresh => panic!("refresh completed before response {result:?}"),
        }
        drop(refresh);
        let mut next = Box::pin(second.refresh_access());
        assert!(futures_util::poll!(&mut next).is_pending());
        response_release.notify_one();
        tokio::select! {
            biased;
            token = received.recv() => assert_eq!(token.as_deref(), Some("rotated")),
            result = &mut next => panic!("refresh completed before request {result:?}"),
        }
        next.await.unwrap();
        assert_eq!(
            records.load("account").await.unwrap().as_deref(),
            Some("rotated-again")
        );
        server.abort();
    })
    .await
    .expect("serialized refresh proof exceeded its bound");
}
