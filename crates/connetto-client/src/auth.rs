//! Native OAuth acquisition: loopback redirect, system browser, OS secure
//! storage, and silent refresh.
//!
//! connetto-server is the OAuth client (Backend-For-Frontend); this native
//! client treats connetto-server as its own authorization server and runs
//! Authorization Code plus PKCE against it over a `127.0.0.1` loopback listener
//! and the system browser. connetto's refresh token is stored in OS secure
//! storage and the short-lived access token lives in memory, regenerated from
//! the refresh token as needed. See `docs/architecture/11-authentication.md`.
//!
//! [`NativeAuthenticator::token_source`] yields an [`AccessTokenSource`] for
//! [`ConnettoConnection::with_token_source`](crate::ConnettoConnection::with_token_source),
//! so a reconnect silently refreshes with no user interaction.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use connetto_core::Custody;
use connetto_core::ReplicaKey;
use connetto_core::percent::{percent_decode, percent_encode};
use connetto_core::traits::{RefreshFuture, RefreshTokenStore, ReplicaKeyStore};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use zeroize::Zeroizing;

use crate::keyring::Keyring;
use crate::replica::PENDING_LOGIN_RECORD;
use crate::{AccessTokenSource, ClientError, IDENTITY_RECORD, encode_identity};
/// OS secure storage for the refresh token: Keychain on Apple platforms,
/// Credential Manager behind Windows Hello on Windows, and on Linux the store
/// `LinuxStore` names.
///
/// One service holds one entry per account, exactly as [`KeyringKeyStore`]
/// holds one per replica record.
pub struct KeyringStore {
    keyring: Keyring,
}

impl KeyringStore {
    /// Store refresh tokens under `service` in the detected OS store.
    #[must_use]
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            keyring: Keyring::new(service),
        }
    }

    /// Store refresh tokens under `service` in the Linux store the application names.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_linux_store(service: impl Into<String>, store: crate::LinuxStore) -> Self {
        Self {
            keyring: Keyring::with_linux_store(service, store),
        }
    }

    /// Which Linux store holds the tokens, opening it on first use.
    ///
    /// # Errors
    ///
    /// [`ClientError::SecretStore`] if no store can be opened.
    #[cfg(target_os = "linux")]
    pub async fn backend(&self) -> Result<crate::Backend, ClientError> {
        self.keyring.backend().await
    }

    /// The indexed accounts, empty when nothing was ever stored.
    ///
    /// An index that does not parse is treated as absent rather than fatal: it is
    /// a hint about what to offer, and refusing to open the store over it would
    /// turn a listing problem into a lockout. The credentials themselves are
    /// untouched, and the next sign-in rewrites it.
    async fn index(&self) -> Result<Vec<String>, ClientError> {
        let Some(raw) = self.keyring.read(crate::replica::ACCOUNTS_RECORD).await? else {
            return Ok(Vec::new());
        };
        Ok(serde_json::from_str(&raw).unwrap_or_default())
    }

    async fn write_index(&self, accounts: &[String]) -> Result<(), ClientError> {
        let encoded = serde_json::to_string(accounts)
            .map_err(|err| ClientError::Auth(format!("encoding the account index: {err}")))?;
        self.keyring
            .write(crate::replica::ACCOUNTS_RECORD, &encoded)
            .await
    }
}

/// `known` with `account` added, or `None` when the index already says what it
/// needs to and no write is worth its round trip.
///
/// Keep credential-storage records out of the account picker.
fn indexed_with(known: &[String], account: &str) -> Option<Vec<String>> {
    if crate::is_reserved_record(account) || known.iter().any(|name| name == account) {
        return None;
    }
    let mut updated = known.to_vec();
    updated.push(account.to_owned());
    Some(updated)
}

/// `known` with `account` removed, or `None` when it was not there.
fn indexed_without(known: &[String], account: &str) -> Option<Vec<String>> {
    if crate::is_reserved_record(account) || !known.iter().any(|name| name == account) {
        return None;
    }
    Some(
        known
            .iter()
            .filter(|name| *name != account)
            .cloned()
            .collect(),
    )
}

impl RefreshTokenStore for KeyringStore {
    type Error = ClientError;

    /// Identify the keyring service shared by independently constructed stores.
    fn storage_identity(&self) -> Option<&str> {
        Some(self.keyring.service())
    }

    /// A token a gated launch left while the gate is now off is deleted
    /// without a prompt, so the account signs in again.
    fn load<'a>(&'a self, account: &'a str) -> RefreshFuture<'a, Option<String>, ClientError> {
        Box::pin(self.keyring.read_token(account))
    }

    /// Writes the entry, then records the account in the index so
    /// [`accounts`](Self::accounts) can answer at all.
    ///
    /// The index is maintained here rather than by the authenticator so that no
    /// caller can write a credential without it being listable. A reserved
    /// record is not an account and is not indexed.
    fn store<'a>(&'a self, account: &'a str, token: &'a str) -> RefreshFuture<'a, (), ClientError> {
        Box::pin(async move {
            self.keyring.write(account, token).await?;
            match indexed_with(&self.index().await?, account) {
                Some(updated) => self.write_index(&updated).await,
                None => Ok(()),
            }
        })
    }

    /// Removes the entry and drops the account from the index.
    ///
    /// The entry goes first, so an interruption leaves a listed account with no
    /// credential, which costs an interactive login. The other order would leave
    /// a credential nothing can list, which is a secret the user cannot see or
    /// reach.
    ///
    /// Clearing the last account clears the index record rather than writing an
    /// empty list, since an absent index reads as empty.
    fn clear<'a>(&'a self, account: &'a str) -> RefreshFuture<'a, (), ClientError> {
        Box::pin(async move {
            self.keyring.clear(account).await?;
            match indexed_without(&self.index().await?, account) {
                Some(updated) if updated.is_empty() => {
                    self.keyring.clear(crate::replica::ACCOUNTS_RECORD).await
                }
                Some(updated) => self.write_index(&updated).await,
                None => Ok(()),
            }
        })
    }

    fn accounts(&self) -> RefreshFuture<'_, Vec<String>, ClientError> {
        Box::pin(self.index())
    }

    /// `Verified` where the platform keyring holds the secrets behind its user
    /// verification (Apple, Android, Windows), otherwise stored with none, for the stated reason.
    fn protection(&self) -> Custody {
        self.keyring.protection()
    }
}

/// The account key this device last signed in under, if it ever did.
///
/// This is what a start reads to know which stored credential to try, and it is
/// also what makes a start with no network possible at all: the replica file is
/// named from the account, and the account otherwise only arrives inside a token
/// response, which needs the network to fetch.
///
/// Decode it into the deployment's own id type with
/// [`decode_identity`](crate::decode_identity) when the caller wants to show who
/// it is rather than address a record.
///
/// # Errors
///
/// [`ClientError`] if the store cannot be read.
pub async fn remembered_account<S>(store: &S) -> Result<Option<String>, ClientError>
where
    S: RefreshTokenStore<Error = ClientError> + ?Sized,
{
    store.load(IDENTITY_RECORD).await
}

/// OS secure storage for the per-replica encryption keys, using the same
/// store as [`KeyringStore`].
///
/// The keyring account is the record name, so one service holds one entry per
/// identity.
pub struct KeyringKeyStore {
    keyring: Keyring,
}

impl KeyringKeyStore {
    /// Store replica keys under `service` in the detected OS store.
    #[must_use]
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            keyring: Keyring::new(service),
        }
    }

    /// Store replica keys under `service` in the Linux store the application names.
    #[cfg(target_os = "linux")]
    #[must_use]
    pub fn with_linux_store(service: impl Into<String>, store: crate::LinuxStore) -> Self {
        Self {
            keyring: Keyring::with_linux_store(service, store),
        }
    }

    /// Which Linux store holds the keys, opening it on first use.
    ///
    /// # Errors
    ///
    /// [`ClientError::SecretStore`] if no store can be opened.
    #[cfg(target_os = "linux")]
    pub async fn backend(&self) -> Result<crate::Backend, ClientError> {
        self.keyring.backend().await
    }
}

impl ReplicaKeyStore for KeyringKeyStore {
    type Error = ClientError;

    async fn load(&self, name: &str) -> Result<Option<ReplicaKey>, ClientError> {
        let stored = self.keyring.read(name).await?;
        // A key that still reads, moved out of a store whose key went since, was not lost.
        if self.keyring.take_lost() && stored.is_none() {
            return Err(ClientError::ReplicaKeyLost);
        }
        stored
            // The keyring hands back an owned hex string, which is key
            // material until it is wiped, hence the `Zeroizing` wrapper.
            .map(|hex| {
                Zeroizing::new(hex)
                    .parse::<ReplicaKey>()
                    .map_err(|err| ClientError::Auth(format!("keyring key parse: {err}")))
            })
            .transpose()
    }

    async fn store(&self, name: &str, key: &ReplicaKey) -> Result<(), ClientError> {
        let mut hex = Zeroizing::new(String::with_capacity(ReplicaKey::LEN * 2));
        for byte in key.as_bytes() {
            let _ = write!(&mut *hex, "{byte:02x}");
        }
        self.keyring.write(name, &hex).await
    }

    async fn clear(&self, name: &str) -> Result<(), ClientError> {
        self.keyring.clear(name).await
    }

    /// `Verified` where the platform keyring holds the secrets behind its user
    /// verification (Apple, Android, Windows), otherwise stored with none, for the stated reason.
    fn protection(&self) -> Custody {
        self.keyring.protection()
    }
}

/// Opens a URL in the user's browser. Fire-and-forget: it returns immediately.
pub type BrowserOpener = Arc<dyn Fn(&str) -> Result<(), ClientError> + Send + Sync>;

/// The real opener, launching a detached system browser.
///
/// On Android and iOS `webbrowser` hands the URL to the platform's browser,
/// since the `open` crate's arms there run `xdg-open` and `uiopen`, which
/// phones lack. The login page stays outside the app either way, as RFC 8252
/// requires.
#[must_use]
pub fn system_browser_opener() -> BrowserOpener {
    #[cfg(any(target_os = "android", target_os = "ios"))]
    return Arc::new(|url: &str| {
        webbrowser::open(url).map_err(|err| ClientError::Auth(format!("open browser: {err}")))
    });
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    Arc::new(|url: &str| {
        open::that_detached(url).map_err(|err| ClientError::Auth(format!("open browser: {err}")))
    })
}

/// The token pair connetto-server returns from its token and refresh endpoints.
#[derive(Debug, Deserialize)]
struct TokenResponse<Id> {
    access_token: String,
    refresh_token: String,
    user_id: Id,
    session_expires_at: u64,
}

/// The outcome of an acquisition: the access token for the handshake plus the
/// identity and session deadline the client needs to select its replica file
/// and to warn before an offline session lapses with unsynced data.
///
/// No key material rides this: the replica's encryption key is minted on the
/// device. Derive the replica name from
/// [`user_id`](Self::user_id) and pass it to [`provision_replica_key`](crate::replica::provision_replica_key) for a
/// fresh replica, or to [`ReplicaKeyStore::load`] for one already on disk.
#[derive(Debug, Clone)]
pub struct AcquiredSession<Id> {
    /// connetto's short-lived access token, presented as one grant on the handshake.
    pub access_token: String,
    /// The typed `user_id` this session belongs to. It selects the replica
    /// file through
    /// [`replica_db_name`](crate::replica::replica_db_name), so a
    /// re-authentication that resolves to a different identity opens a
    /// different file instead of resuming onto this one's data.
    pub user_id: Id,
    /// When the local session lapses if never refreshed again.
    pub session_expires_at: SystemTime,
}

impl<Id> From<TokenResponse<Id>> for AcquiredSession<Id> {
    fn from(response: TokenResponse<Id>) -> Self {
        Self {
            access_token: response.access_token,
            user_id: response.user_id,
            session_expires_at: UNIX_EPOCH + Duration::from_secs(response.session_expires_at),
        }
    }
}

/// What [`AuthorizationSession::authorize`] resolves to.
pub type SessionFuture =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<String, ClientError>> + Send>>;

/// The platform's browser session a login runs in, returning through a
/// redirect the operating system routes to the app.
///
/// On a phone, RFC 8252 has the login open in an in-app browser tab that
/// returns through an app-claimed redirect, where a desktop listens on
/// loopback instead.
pub trait AuthorizationSession: Send + Sync {
    /// Open `url` and resolve to the redirect URL delivered back to the app,
    /// which carries `code` and `state`.
    fn authorize(&self, url: String) -> SessionFuture;

    /// A redirect this process received before it started any login, which is
    /// what a process the system started to deliver it holds.
    fn delivered(&self) -> Option<String>;
}

/// An app-claimed redirect and the session that receives it.
struct ClaimedRedirect {
    uri: String,
    session: Arc<dyn AuthorizationSession>,
}

/// A login through an app-claimed redirect, persisted before the browser tab
/// opens so that a process the redirect starts can finish it.
#[derive(serde::Serialize, serde::Deserialize)]
struct PendingLogin {
    verifier: String,
    state: String,
    redirect_uri: String,
}

/// Acquires and refreshes connetto's own tokens for a native client, driving the
/// Authorization Code plus PKCE flow against connetto-server, over loopback or
/// an app-claimed redirect.
///
/// It holds the account whose stored credential it should try, rather than
/// passing one at each call, so no two call sites can disagree about which
/// credential this is. A login or refresh that reveals the account replaces
/// it, so the token source and logout address the account signed in now.
pub struct NativeAuthenticator {
    server_base: String,
    login_base: Option<String>,
    provider: String,
    store: Arc<dyn RefreshTokenStore<Error = ClientError> + Send + Sync>,
    account: std::sync::Mutex<Option<String>>,
    opener: BrowserOpener,
    claimed: Option<ClaimedRedirect>,
    http: reqwest::Client,
}

/// One backing store's account refresh lock, retained only while callers hold it.
struct RefreshFlight {
    identity: Option<String>,
    store: std::sync::Weak<dyn RefreshTokenStore<Error = ClientError> + Send + Sync>,
    account: String,
    lock: std::sync::Weak<tokio::sync::Mutex<()>>,
}

/// Share an account's exchange lock across wrappers naming the same backing store.
fn refresh_lock(
    store: &Arc<dyn RefreshTokenStore<Error = ClientError> + Send + Sync>,
    account: &str,
) -> Arc<tokio::sync::Mutex<()>> {
    static FLIGHTS: std::sync::Mutex<Vec<RefreshFlight>> = std::sync::Mutex::new(Vec::new());
    let mut flights = FLIGHTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    flights.retain(|flight| flight.lock.strong_count() != 0);
    let identity = store.storage_identity();
    let weak_store = Arc::downgrade(store);
    for flight in flights.iter() {
        let same_store = match (flight.identity.as_deref(), identity) {
            (Some(held), Some(requested)) => held == requested,
            (None, None) => flight.store.ptr_eq(&weak_store),
            _ => false,
        };
        if same_store
            && flight.account == account
            && let Some(lock) = flight.lock.upgrade()
        {
            return lock;
        }
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    flights.push(RefreshFlight {
        identity: identity.map(str::to_owned),
        store: weak_store,
        account: account.to_owned(),
        lock: Arc::downgrade(&lock),
    });
    lock
}

/// Acquire one account's refresh unit within the monotonic wait bound.
async fn refresh_guard(
    store: &Arc<dyn RefreshTokenStore<Error = ClientError> + Send + Sync>,
    account: &str,
) -> Result<tokio::sync::OwnedMutexGuard<()>, ClientError> {
    tokio::time::timeout(
        Duration::from_secs(30),
        refresh_lock(store, account).lock_owned(),
    )
    .await
    .map_err(|error| ClientError::Transport(format!("waiting for token rotation {error}")))
}

/// Wait until an account's in-flight refresh unit has persisted its rotation.
pub(crate) async fn await_refresh_idle(
    store: &Arc<dyn RefreshTokenStore<Error = ClientError> + Send + Sync>,
    account: &str,
) -> Result<(), ClientError> {
    drop(refresh_guard(store, account).await?);
    Ok(())
}

impl NativeAuthenticator {
    /// Build over connetto-server's auth base URL (for example
    /// `http://127.0.0.1:8081`), the provider name to log in with, a refresh
    /// token store, and the account whose stored credential to try. Uses the
    /// system browser.
    ///
    /// `account` is `None` when there is nothing to try, which is a first run and
    /// any start where nothing was remembered. It is not a placeholder for an
    /// unknown account: the token is what reveals the account, so a run with none
    /// skips the silent attempt rather than addressing a literal. Read the
    /// remembered one with [`remembered_account`].
    #[must_use]
    pub fn new(
        server_base: impl Into<String>,
        provider: impl Into<String>,
        store: Arc<dyn RefreshTokenStore<Error = ClientError> + Send + Sync>,
        account: Option<String>,
    ) -> Self {
        Self {
            server_base: server_base.into(),
            login_base: None,
            provider: provider.into(),
            store,
            account: std::sync::Mutex::new(account),
            opener: system_browser_opener(),
            claimed: None,
            http: reqwest::Client::new(),
        }
    }

    /// Replace the browser opener. Tests inject a fake that drives the loopback.
    #[must_use]
    pub fn with_browser_opener(mut self, opener: BrowserOpener) -> Self {
        self.opener = opener;
        self
    }

    /// The origin the login page navigates to, when it differs from the
    /// origin the token endpoints live under. The token fetches keep
    /// `server_base`, and only the navigation uses this.
    #[must_use]
    pub fn with_login_base(mut self, base: Option<String>) -> Self {
        self.login_base = base;
        self
    }

    /// Log in through `redirect_uri`, a redirect the app registered with its
    /// operating system, with `session` running the browser and returning what
    /// the redirect delivered, instead of a loopback listener. The server must
    /// list `redirect_uri` in its redirect allowlist.
    ///
    /// Such a login is persisted in the refresh-token store while the browser
    /// is open, so a process the system restarts to deliver the redirect can
    /// finish it.
    #[must_use]
    pub fn with_claimed_redirect(
        mut self,
        redirect_uri: impl Into<String>,
        session: Arc<dyn AuthorizationSession>,
    ) -> Self {
        self.claimed = Some(ClaimedRedirect {
            uri: redirect_uri.into(),
            session,
        });
        self
    }

    /// Obtain an access token: silently refresh when a refresh token is stored,
    /// otherwise run the interactive loopback login.
    ///
    /// `Id` is the deployment's typed user id, deserialized straight from the
    /// token response. It never round-trips through text.
    ///
    /// # Errors
    ///
    /// [`ClientError::Auth`] if both refresh and login fail.
    pub async fn acquire<Id: DeserializeOwned + serde::Serialize>(
        &self,
    ) -> Result<AcquiredSession<Id>, ClientError> {
        if let Some(account) = self.account()
            && self.store.load(&account).await?.is_some()
            && let Ok(session) = self.refresh_access().await
        {
            return Ok(session);
        }
        let session = self.login().await?;
        Ok(session)
    }

    /// Silently refresh the access token from the stored refresh token, rotating
    /// and re-storing it. Never opens a browser.
    ///
    /// # Errors
    ///
    /// [`ClientError::Auth`] if no refresh token is stored or the refresh fails.
    pub async fn refresh_access<Id: DeserializeOwned + serde::Serialize>(
        &self,
    ) -> Result<AcquiredSession<Id>, ClientError> {
        let response = self.refresh_tokens::<Id>().await?;
        self.remember(encode_identity(&response.user_id)?).await?;
        Ok(response.into())
    }

    /// Persist each rotation before another refresh can load it, even when its caller is dropped.
    async fn refresh_tokens<Id: DeserializeOwned>(&self) -> Result<TokenResponse<Id>, ClientError> {
        let account = self
            .account()
            .ok_or_else(|| ClientError::Auth("no account to refresh".to_owned()))?;
        let store = Arc::clone(&self.store);
        let guard = refresh_guard(&store, &account).await?;
        let http = self.http.clone();
        let url = format!("{}/auth/refresh", self.server_base);
        let headless = crate::headless::active();
        let exchange = async move {
            let _guard = guard;
            let refresh = store
                .load(&account)
                .await?
                .ok_or_else(|| ClientError::Auth("no stored refresh token".to_owned()))?;
            let response = Self::post(
                &http,
                &url,
                &serde_json::json!({ "refresh_token": refresh }),
            )
            .await?;
            let body = response
                .bytes()
                .await
                .map_err(|error| ClientError::Protocol(format!("decoding {url}: {error}")))?;
            let response: TokenResponse<serde::de::IgnoredAny> = serde_json::from_slice(&body)
                .map_err(|error| ClientError::Protocol(format!("decoding {url}: {error}")))?;
            store.store(&account, &response.refresh_token).await?;
            Ok::<_, ClientError>((body, url))
        };
        // Native authentication requires Tokio's TCP runtime.
        let (body, url) = tokio::spawn(async move {
            if headless {
                crate::headless::scope(exchange).await
            } else {
                exchange.await
            }
        })
        .await
        .map_err(|error| ClientError::Auth(format!("refresh task failed {error}")))??;
        // Decode the caller's identity outside the task so it need not implement `Send`.
        serde_json::from_slice(&body)
            .map_err(|error| ClientError::Protocol(format!("decoding {url}: {error}")))
    }

    /// Run the interactive login: open connetto-server's login endpoint, catch
    /// the redirected code, exchange it with the PKCE verifier, and store the
    /// refresh token. The code comes back through the app-claimed redirect when
    /// one is set, and through a `127.0.0.1` listener otherwise.
    ///
    /// With a claimed redirect, a login an earlier process started and the
    /// system killed is finished first when its redirect was delivered to this
    /// one, and replaced by a new login otherwise.
    ///
    /// # Errors
    ///
    /// [`ClientError::Auth`] on any redirect, browser, or exchange failure, and
    /// when the returned `state` is not the one this login sent.
    pub async fn login<Id: DeserializeOwned + serde::Serialize>(
        &self,
    ) -> Result<AcquiredSession<Id>, ClientError> {
        if let Some(claimed) = &self.claimed
            && let Some(session) = self.resume(claimed).await?
        {
            return Ok(session);
        }
        let verifier = random_token();
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let state = random_token();
        let login_url = |redirect_uri: &str| {
            format!(
                "{}/auth/login?provider={}&redirect_uri={}&code_challenge={}&state={}",
                self.login_base.as_deref().unwrap_or(&self.server_base),
                percent_encode(&self.provider),
                percent_encode(redirect_uri),
                percent_encode(&challenge),
                percent_encode(&state),
            )
        };
        let (code, returned_state) = if let Some(claimed) = &self.claimed {
            let pending = PendingLogin {
                verifier: verifier.clone(),
                state: state.clone(),
                redirect_uri: claimed.uri.clone(),
            };
            let pending = serde_json::to_string(&pending)
                .map_err(|err| ClientError::Auth(format!("recording the login: {err}")))?;
            self.store.store(PENDING_LOGIN_RECORD, &pending).await?;
            let delivered = claimed.session.authorize(login_url(&claimed.uri)).await;
            // This process saw the login end, so nothing is left to resume.
            self.store.clear(PENDING_LOGIN_RECORD).await?;
            let delivered = delivered?;
            code_and_state(query_of(&delivered), "redirect")?
        } else {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(|err| ClientError::Auth(format!("loopback bind: {err}")))?;
            let port = listener
                .local_addr()
                .map_err(|err| ClientError::Auth(format!("loopback addr: {err}")))?
                .port();
            (self.opener)(&login_url(&format!("http://127.0.0.1:{port}/callback")))?;
            accept_loopback_code(&listener).await?
        };
        if returned_state != state {
            return Err(ClientError::Auth("login state mismatch".to_owned()));
        }
        self.redeem(&code, &verifier).await
    }

    /// Finish the login an earlier process persisted, when the redirect that
    /// carries its `state` was delivered to this one. `None` means a new login
    /// has to start, and the persisted record is gone either way.
    async fn resume<Id: DeserializeOwned + serde::Serialize>(
        &self,
        claimed: &ClaimedRedirect,
    ) -> Result<Option<AcquiredSession<Id>>, ClientError> {
        let Some(pending) = self.store.load(PENDING_LOGIN_RECORD).await? else {
            return Ok(None);
        };
        self.store.clear(PENDING_LOGIN_RECORD).await?;
        let Some(delivered) = claimed.session.delivered() else {
            return Ok(None);
        };
        let Ok(pending) = serde_json::from_str::<PendingLogin>(&pending) else {
            return Ok(None);
        };
        let Ok((code, state)) = code_and_state(query_of(&delivered), "redirect") else {
            return Ok(None);
        };
        if state != pending.state || pending.redirect_uri != claimed.uri {
            return Ok(None);
        }
        match self.redeem(&code, &pending.verifier).await {
            Ok(session) => Ok(Some(session)),
            // An expired or spent code, so a new login is the way forward.
            Err(ClientError::Auth(_)) => Ok(None),
            Err(other) => Err(other),
        }
    }

    /// Exchange `code` with its PKCE `verifier` and store the credential it
    /// yields under the account it reveals.
    async fn redeem<Id: DeserializeOwned + serde::Serialize>(
        &self,
        code: &str,
        verifier: &str,
    ) -> Result<AcquiredSession<Id>, ClientError> {
        let response: TokenResponse<Id> = self
            .post_json(
                &format!("{}/auth/token", self.server_base),
                &serde_json::json!({ "code": code, "code_verifier": verifier }),
            )
            .await?;
        // Keyed off the response, because a first login has no account to key on
        // and learns it here. The marker's value is the same encoding, so it is
        // literally the key of the record it points at.
        self.store
            .store(
                &encode_identity(&response.user_id)?,
                &response.refresh_token,
            )
            .await?;
        self.remember(encode_identity(&response.user_id)?).await?;
        Ok(response.into())
    }

    /// Write which account this device signed in as, beside its credential.
    ///
    /// Both token paths call it, because either can be the one that establishes
    /// who this device is: a silent refresh on a start, or an interactive login
    /// on a first run or after the credential lapsed.
    async fn remember(&self, account: String) -> Result<(), ClientError> {
        self.store.store(IDENTITY_RECORD, &account).await?;
        *self
            .account
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(account);
        Ok(())
    }

    /// The account whose stored credential this authenticator addresses.
    pub(crate) fn account(&self) -> Option<String> {
        self.account
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Every account the refresh store holds a credential for.
    pub(crate) async fn stored_accounts(&self) -> Result<Vec<String>, ClientError> {
        self.store.accounts().await
    }

    /// This authenticator's server and store addressing `account`, so the
    /// session of a stored account that is not the live one can be revoked.
    pub(crate) fn for_account(&self, account: String) -> Self {
        Self {
            server_base: self.server_base.clone(),
            login_base: self.login_base.clone(),
            provider: self.provider.clone(),
            store: Arc::clone(&self.store),
            account: std::sync::Mutex::new(Some(account)),
            opener: Arc::clone(&self.opener),
            claimed: None,
            http: self.http.clone(),
        }
    }

    /// Clear the stored credential without asking the server, for a session
    /// the server already ended (R105 decision 10). Idempotent.
    pub(crate) async fn forget_credential(&self) -> Result<(), ClientError> {
        match self.account() {
            Some(account) => self.store.clear(&account).await,
            None => Ok(()),
        }
    }

    /// A silent-refresh [`AccessTokenSource`] for
    /// [`ConnettoConnection::with_token_source`](crate::ConnettoConnection::with_token_source).
    /// It only refreshes (never opens a browser), so a reconnect whose refresh
    /// token is gone surfaces an error rather than a surprise browser window.
    ///
    /// A resume needs only the access token, and the replica file was already
    /// selected from the identity at acquisition, so the response's `user_id`
    /// is discarded here rather than deserialized into a type this seam would
    /// otherwise have to name.
    #[must_use]
    pub fn token_source(self: &Arc<Self>) -> AccessTokenSource {
        let authenticator = Arc::clone(self);
        AccessTokenSource::new(move || {
            let authenticator = Arc::clone(&authenticator);
            async move {
                authenticator
                    .refresh_tokens::<serde::de::IgnoredAny>()
                    .await
                    .map(|session| session.access_token)
            }
        })
    }

    /// Credential teardown: revoke the session server-side and clear the stored
    /// refresh token, so re-authentication is required.
    ///
    /// This is one half of the logout grid. It touches no data: the replica and
    /// its key survive, which is what lets a returning user resume from their
    /// persisted cursor instead of re-syncing. For the other half see
    /// [`wipe_replica`](crate::teardown::wipe_replica), and for both under one
    /// guard see [`NativeClient::forget_device`](crate::NativeClient::forget_device).
    ///
    /// The revoke is awaited, and **the local clear happens either way**. A
    /// device with no connectivity must still be able to log out, so a failed
    /// revoke is reported rather than allowed to keep the credential on disk.
    /// The caller can therefore distinguish the two outcomes: `Ok` means the
    /// session is refused at the next handshake, and an error means local state
    /// is gone but the session stays live server-side until it expires on its
    /// own. Queueing the revoke for later is not an option, since after the
    /// clear there is no credential left to authenticate it with.
    ///
    /// Revocation is liveness, not expiry: any access token already minted stays
    /// signature-valid until its own short TTL runs out.
    ///
    /// Idempotent. With no refresh token stored there is nothing to revoke and
    /// nothing to clear, and it returns `Ok`.
    ///
    /// # Errors
    ///
    /// [`ClientError::Auth`] if the store cannot be read or cleared, and else
    /// [`ClientError::Transport`] or [`ClientError::Auth`] if the revoke fails,
    /// after the local clear.
    pub async fn logout(&self) -> Result<(), ClientError> {
        let signed_out = self.sign_out().await;
        signed_out.credential.and(signed_out.revoke)
    }

    /// [`Self::logout`] with the clear and the revoke reported apart.
    pub(crate) async fn sign_out(&self) -> SignedOut {
        // Signing out is per account: any other stored credential survives, and
        // the marker is left naming an account with none, which the next start
        // answers with an interactive login rather than by picking somebody else.
        let Some(account) = self.account() else {
            return SignedOut::default();
        };
        let refresh = match self.store.load(&account).await {
            Ok(Some(refresh)) => refresh,
            Ok(None) => return SignedOut::default(),
            Err(err) => {
                return SignedOut {
                    credential: Err(err),
                    revoke: Err(ClientError::Auth(
                        "the stored credential could not be read, so the session was not revoked"
                            .to_owned(),
                    )),
                };
            }
        };
        let revoke = Self::post(
            &self.http,
            &format!("{}/auth/logout", self.server_base),
            &serde_json::json!({ "refresh_token": refresh }),
        )
        .await
        .map(drop);
        SignedOut {
            credential: self.store.clear(&account).await,
            revoke,
        }
    }

    /// Decode a successful token endpoint response.
    async fn post_json<R: DeserializeOwned>(
        &self,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<R, ClientError> {
        let response = Self::post(&self.http, url, body).await?;
        // A decode failure on a success response is a protocol mismatch.
        response
            .json()
            .await
            .map_err(|error| ClientError::Protocol(format!("decoding {url}: {error}")))
    }

    /// Post `body` and classify the status before the caller reads the response.
    async fn post(
        http: &reqwest::Client,
        url: &str,
        body: &serde_json::Value,
    ) -> Result<reqwest::Response, ClientError> {
        // Transport failures leave the credential eligible for a reconnect.
        let response = http
            .post(url)
            .json(body)
            .send()
            .await
            .map_err(|error| ClientError::Transport(format!("request to {url}: {error}")))?;
        let status = response.status();
        if !status.is_success() {
            // Server faults permit a retry while credential failures require a login.
            return Err(if status.is_server_error() {
                ClientError::Transport(format!("{url} returned {status}"))
            } else {
                ClientError::Auth(format!("{url} returned {status}"))
            });
        }
        Ok(response)
    }
}

/// How each half of a sign-out went.
#[derive(Debug)]
pub(crate) struct SignedOut {
    /// Reading and clearing the stored credential.
    pub(crate) credential: Result<(), ClientError>,
    /// Revoking the session on the server.
    pub(crate) revoke: Result<(), ClientError>,
}

impl Default for SignedOut {
    fn default() -> Self {
        Self {
            credential: Ok(()),
            revoke: Ok(()),
        }
    }
}

/// A 256-bit random token as URL-safe base64, for the PKCE verifier and the
/// CSRF state.
fn random_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("platform RNG");
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Accept one loopback connection, read the GET request, reply with a small
/// page, and return the `code` and `state` from its query.
async fn accept_loopback_code(listener: &TcpListener) -> Result<(String, String), ClientError> {
    let (mut stream, _) = listener
        .accept()
        .await
        .map_err(|err| ClientError::Auth(format!("loopback accept: {err}")))?;
    let mut buf = [0u8; 4096];
    let read = stream
        .read(&mut buf)
        .await
        .map_err(|err| ClientError::Auth(format!("loopback read: {err}")))?;
    let request = String::from_utf8_lossy(&buf[..read]);
    let target = request
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("");
    let query = target.split_once('?').map_or("", |(_, query)| query);
    let delivered = code_and_state(query, "loopback callback");

    let page = if delivered.is_ok() {
        LOGIN_COMPLETE_PAGE
    } else {
        LOGIN_FAILED_PAGE
    };
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{page}",
        page.len(),
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
    delivered
}

/// The page a completed login ends on, which closes itself where the browser
/// allows, since only a tab with one history entry may.
const LOGIN_COMPLETE_PAGE: &str = "<!doctype html><html><body><script>window.close()</script>\
     Login complete. Return to the app.</body></html>";

/// The page a refused or malformed redirect ends on.
const LOGIN_FAILED_PAGE: &str =
    "<!doctype html><html><body>The login did not complete. Return to the app.</body></html>";

/// The query of a URL, or nothing when it has none.
fn query_of(url: &str) -> &str {
    url.split_once('?').map_or("", |(_, query)| query)
}

/// The `code` and `state` a redirect's query carries, where `what` names the
/// redirect in the error.
fn code_and_state(query: &str, what: &str) -> Result<(String, String), ClientError> {
    let mut code = None;
    let mut state = None;
    for pair in query.split('&') {
        if let Some(value) = pair.strip_prefix("code=") {
            code = Some(percent_decode(value));
        } else if let Some(value) = pair.strip_prefix("state=") {
            state = Some(percent_decode(value));
        }
    }
    let code = code.ok_or_else(|| ClientError::Auth(format!("the {what} had no code")))?;
    let state = state.ok_or_else(|| ClientError::Auth(format!("the {what} had no state")))?;
    Ok((code, state))
}

#[cfg(test)]
mod tests {
    use connetto_core::ReplicaKey;

    #[cfg(target_os = "linux")]
    use super::KeyringStore;
    use super::{indexed_with, indexed_without};
    use crate::MemoryKeyStore;
    use crate::replica::provision_replica_key;
    #[cfg(target_os = "linux")]
    use connetto_core::traits::RefreshTokenStore as _;
    use connetto_core::traits::ReplicaKeyStore as _;

    /// An idle account needs no wait before its runtime can stop.
    #[tokio::test]
    async fn an_idle_refresh_drain_is_ready_immediately() {
        let store: std::sync::Arc<
            dyn connetto_core::traits::RefreshTokenStore<Error = crate::ClientError> + Send + Sync,
        > = std::sync::Arc::new(crate::MemoryRefreshStore::default());
        let mut idle = Box::pin(super::await_refresh_idle(&store, "account"));
        assert!(matches!(
            futures_util::poll!(&mut idle),
            std::task::Poll::Ready(Ok(()))
        ));
    }

    /// A runtime drain waits until its account's refresh unit releases ownership.
    #[tokio::test]
    async fn a_refresh_drain_waits_for_the_in_flight_unit() {
        let store: std::sync::Arc<
            dyn connetto_core::traits::RefreshTokenStore<Error = crate::ClientError> + Send + Sync,
        > = std::sync::Arc::new(crate::MemoryRefreshStore::default());
        let guard = super::refresh_guard(&store, "account").await.unwrap();
        let mut idle = Box::pin(super::await_refresh_idle(&store, "account"));
        assert!(futures_util::poll!(&mut idle).is_pending());
        drop(guard);
        tokio::time::timeout(std::time::Duration::from_secs(1), idle)
            .await
            .expect("refresh drain exceeded its bound")
            .expect("the refresh unit completed");
    }
    fn names(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| (*v).to_owned()).collect()
    }

    /// The browser tab the login ends in, as the loopback listener answers a
    /// redirect to `query`.
    async fn loopback_page(query: &str) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("port").port();
        let request = format!("GET /callback?{query} HTTP/1.1\r\n\r\n");
        let browser = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("connect");
            stream.write_all(request.as_bytes()).await.expect("request");
            let mut page = String::new();
            stream.read_to_string(&mut page).await.expect("response");
            page
        });
        let _ = super::accept_loopback_code(&listener).await;
        browser.await.expect("browser")
    }

    #[tokio::test]
    async fn the_login_tab_says_whether_the_login_completed() {
        let completed = loopback_page("code=abc&state=xyz").await;
        assert!(completed.contains("Login complete"), "{completed}");
        let refused = loopback_page("error=access_denied&state=xyz").await;
        assert!(
            !refused.contains("Login complete"),
            "a refused login is not reported complete: {refused}"
        );
    }

    /// R42: the native account index, which is the only thing that can answer
    /// what the OS keyring holds. `keyring` 3.6.3 exposes no enumeration on any
    /// backend, so a wrong answer here is a picker offering accounts that are not
    /// there or hiding ones that are.
    ///
    /// Its twin against a durable store is the read phase in
    /// `tests/it/linux_custody.rs`, which asserts the accounts a fresh process
    /// lists after another one wrote them. This half needs no secure storage.
    #[test]
    fn the_account_index_records_each_account_once() {
        assert_eq!(
            indexed_with(&[], "\"alice\"").as_deref(),
            Some(names(&["\"alice\""]).as_slice()),
            "a first account enters the index"
        );
        assert_eq!(
            indexed_with(&names(&["\"alice\""]), "\"bob\"").as_deref(),
            Some(names(&["\"alice\"", "\"bob\""]).as_slice()),
            "and a second joins it rather than replacing it, which is the phase"
        );
        assert_eq!(
            indexed_with(&names(&["\"alice\""]), "\"alice\""),
            None,
            "a rotation re-stores the same account, and must not duplicate it"
        );
    }

    /// Connetto's own records share the key namespace with the accounts, so the
    /// marker must never reach the index. It is written on every single token
    /// acquisition, so getting this wrong offers it to every picker.
    #[test]
    fn the_account_index_refuses_connettos_own_records() {
        assert_eq!(
            indexed_with(&[], crate::IDENTITY_RECORD),
            None,
            "the last-used marker is not somebody to sign in as"
        );
        assert_eq!(
            indexed_with(&[], super::super::replica::ACCOUNTS_RECORD),
            None,
            "and neither is the index itself"
        );
    }

    /// Signing one account out leaves the others listed, which is what makes the
    /// remaining ones still signed in.
    #[test]
    fn the_account_index_drops_only_the_account_signed_out() {
        assert_eq!(
            indexed_without(&names(&["\"alice\"", "\"bob\""]), "\"alice\"").as_deref(),
            Some(names(&["\"bob\""]).as_slice()),
            "the other account stays signed in"
        );
        assert_eq!(
            indexed_without(&names(&["\"bob\""]), "\"alice\""),
            None,
            "clearing an account that was never there writes nothing"
        );
        assert_eq!(
            indexed_without(&names(&["\"bob\""]), crate::IDENTITY_RECORD),
            None,
            "and clearing the marker leaves the accounts alone"
        );
    }

    /// R42 correction: the index the last account emptied is an absent record,
    /// not one holding `[]`, so a store whose accounts are all gone leaves
    /// nothing in the OS keyring under its own name.
    ///
    /// This reads the index back through the store's own keyring, which needs a
    /// live secret store, so it stands beside the pure-logic
    /// `the_account_index_drops_only_the_account_signed_out` above.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn clearing_the_last_account_removes_the_index_record() {
        let _keyring = connetto_test_harness::isolated_session_keyring();
        let service = format!("connetto-index-clear-{}", std::process::id());
        let store = KeyringStore::with_linux_store(&service, crate::LinuxStore::Keyutils);
        store
            .store("\"alice\"", "token")
            .await
            .expect("store one account");
        store
            .clear("\"alice\"")
            .await
            .expect("clear the only account");
        assert_eq!(
            store
                .keyring
                .read(crate::replica::ACCOUNTS_RECORD)
                .await
                .expect("read the index record"),
            None,
            "the last account's departure removes the index record rather than leaving it holding []",
        );
    }

    fn key_from_byte(b: u8) -> ReplicaKey {
        ReplicaKey::from_bytes([b; ReplicaKey::LEN])
    }

    /// Provision-once: a key already cached for this replica is handed straight
    /// back and nothing is minted. Without this a second login would silently
    /// re-key the replica and strand everything already written under the old
    /// key.
    #[tokio::test]
    async fn a_cached_key_wins_over_minting_a_fresh_one() {
        let store = MemoryKeyStore::default();
        store
            .store("replica-a", &key_from_byte(0xaa))
            .await
            .unwrap();

        let effective = provision_replica_key(&store, "replica-a")
            .await
            .expect("a cached key resolves");

        assert_eq!(effective, key_from_byte(0xaa));
        assert_eq!(
            store.load("replica-a").await.unwrap(),
            Some(key_from_byte(0xaa)),
            "provisioning must not overwrite the cache"
        );
    }

    /// First sight of a replica on a device: nothing is cached, so a key is
    /// minted locally and written through before it is handed back. Two
    /// different replicas mint independently, which is what makes the key per
    /// replica rather than per device.
    #[tokio::test]
    async fn a_key_is_minted_and_cached_when_nothing_is_stored() {
        let store = MemoryKeyStore::default();

        let minted = provision_replica_key(&store, "replica-a")
            .await
            .expect("a key is minted");
        assert_eq!(store.load("replica-a").await.unwrap(), Some(minted.clone()));
        assert_eq!(
            provision_replica_key(&store, "replica-a").await.unwrap(),
            minted,
            "the minted key is stable across calls"
        );

        let other = provision_replica_key(&store, "replica-b")
            .await
            .expect("a second key is minted");
        assert_ne!(other, minted, "each replica mints its own key");
    }

    /// The mint draws on the platform RNG rather than any fixed or derived
    /// value, so no two replicas and no two devices share a key.
    #[tokio::test]
    async fn a_minted_key_is_neither_constant_nor_derived_from_the_name() {
        let first = MemoryKeyStore::default();
        let second = MemoryKeyStore::default();

        let a = provision_replica_key(&first, "replica-a").await.unwrap();
        let b = provision_replica_key(&second, "replica-a").await.unwrap();

        assert_ne!(a, b, "the same name on two devices mints two keys");
        assert_ne!(
            a,
            key_from_byte(0),
            "an all-zero key would mean the fill never ran"
        );
    }

    /// Two identities signed in on one device keep separate keys, which is
    /// what makes the key per replica rather than per user. A single-slot
    /// store would collide here and hand one identity the other's key.
    #[tokio::test]
    async fn keys_are_isolated_per_replica_name() {
        let store = MemoryKeyStore::default();
        store
            .store("replica-a", &key_from_byte(0x11))
            .await
            .unwrap();
        store
            .store("replica-b", &key_from_byte(0x22))
            .await
            .unwrap();

        assert_eq!(
            store.load("replica-a").await.unwrap(),
            Some(key_from_byte(0x11))
        );
        assert_eq!(
            store.load("replica-b").await.unwrap(),
            Some(key_from_byte(0x22))
        );

        // Crypto-shredding one replica leaves the other readable.
        store.clear("replica-a").await.unwrap();
        assert_eq!(store.load("replica-a").await.unwrap(), None);
        assert_eq!(
            store.load("replica-b").await.unwrap(),
            Some(key_from_byte(0x22))
        );
    }

    /// A refresh store holding one token whose reads or clears fail as told.
    struct BrokenRefresh {
        load_fails: bool,
    }

    impl connetto_core::traits::RefreshTokenStore for BrokenRefresh {
        type Error = crate::ClientError;

        fn load<'a>(
            &'a self,
            _account: &'a str,
        ) -> connetto_core::traits::RefreshFuture<'a, Option<String>, crate::ClientError> {
            let token = if self.load_fails {
                Err(crate::ClientError::Auth(
                    "the store cannot be read".to_owned(),
                ))
            } else {
                Ok(Some("session-id.secret".to_owned()))
            };
            Box::pin(std::future::ready(token))
        }

        fn store<'a>(
            &'a self,
            _account: &'a str,
            _token: &'a str,
        ) -> connetto_core::traits::RefreshFuture<'a, (), crate::ClientError> {
            Box::pin(std::future::ready(Ok(())))
        }

        fn clear<'a>(
            &'a self,
            _account: &'a str,
        ) -> connetto_core::traits::RefreshFuture<'a, (), crate::ClientError> {
            Box::pin(std::future::ready(Err(crate::ClientError::Auth(
                "the store cannot be cleared".to_owned(),
            ))))
        }

        fn accounts(
            &self,
        ) -> connetto_core::traits::RefreshFuture<'_, Vec<String>, crate::ClientError> {
            Box::pin(std::future::ready(Ok(vec!["account".to_owned()])))
        }

        fn protection(&self) -> crate::Custody {
            crate::Custody::Unverified(crate::NoGate::Unsupported)
        }
    }

    /// An authenticator over `store` whose server is unreachable, since
    /// nothing listens on port 1.
    fn offline_authenticator(store: BrokenRefresh) -> super::NativeAuthenticator {
        super::NativeAuthenticator::new(
            "http://127.0.0.1:1",
            "dev-idp",
            std::sync::Arc::new(store),
            Some("account".to_owned()),
        )
    }

    /// A credential that cannot be cleared is reported as kept, apart from
    /// the revoke, which fails on its own.
    #[tokio::test]
    async fn a_failed_clear_reports_the_credential_apart_from_the_revoke() {
        let signed_out = offline_authenticator(BrokenRefresh { load_fails: false })
            .sign_out()
            .await;
        assert!(
            matches!(&signed_out.credential, Err(crate::ClientError::Auth(message)) if message.contains("cleared")),
            "the clear failed, got {signed_out:?}"
        );
        assert!(
            matches!(signed_out.revoke, Err(crate::ClientError::Transport(_))),
            "and the revoke failed on the unreachable server"
        );
    }

    /// A credential that cannot be read cannot be revoked either.
    #[tokio::test]
    async fn an_unreadable_credential_is_neither_cleared_nor_revoked() {
        let signed_out = offline_authenticator(BrokenRefresh { load_fails: true })
            .sign_out()
            .await;
        assert!(signed_out.credential.is_err(), "the read failed");
        assert!(signed_out.revoke.is_err(), "so nothing could be revoked");
    }
}
