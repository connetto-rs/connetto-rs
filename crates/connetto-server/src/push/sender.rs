//! The push senders: one wake per binding, sent to its provider, retried,
//! held and dropped as the sender situations of the push wake plan say.

use super::credentials::{MintError, Minted, Minter};
use super::note::WakeContent;
use super::{PushConfig, PushError, WakeStore, WakeTarget};
use connetto_core::{
    SessionId,
    codec::encode_note,
    messages::push::{PUSH_NOTE_PADDED_LEN, Token},
};
use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use core::time::Duration;
use pushups_sender::http::{self, HeaderValue, Request, Response, Uri, header::AUTHORIZATION};
use pushups_sender::{
    Answer, RequestError, RetryAfter, SealError, Sealed, Visibility, apns, fcm, web_push, wns,
};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::SystemTime;
use tokio::sync::{Notify, watch};
use tokio::task::AbortHandle;
use tokio::time::Instant;

/// How long a provider stays held before its credential is minted again.
const HOLD: Duration = Duration::from_hours(1);
/// The first backoff delay without a `Retry-After`.
const BACKOFF_FIRST: Duration = Duration::from_secs(1);
/// The longest backoff delay without a `Retry-After`.
const BACKOFF_CAP: Duration = Duration::from_mins(10);
/// How long one provider request may take before it counts as unanswered.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Which HTTP client a request needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lane {
    /// Whatever the server negotiates.
    Any,
    /// HTTP/2 only, which APNs requires.
    Http2,
}

/// A request that got no answer, the connection failure or timeout described.
#[derive(Debug)]
pub(crate) struct NoAnswer(pub(crate) String);

/// One provider exchange in flight.
pub(crate) type Exchange =
    Pin<Box<dyn Future<Output = Result<Response<Vec<u8>>, NoAnswer>> + Send>>;

/// Sends one request to a provider.
pub(crate) trait Http: Send + Sync {
    /// Sends `request` over `lane` and reads the whole answer.
    fn send(&self, lane: Lane, request: Request<Vec<u8>>) -> Exchange;
}

/// The production [`Http`], two reqwest clients.
pub(crate) struct Reqwest {
    any: reqwest::Client,
    http2: reqwest::Client,
}

impl Reqwest {
    pub(crate) fn new() -> Result<Self, reqwest::Error> {
        Ok(Self {
            any: reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .build()?,
            http2: reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .http2_prior_knowledge()
                .build()?,
        })
    }
}

impl Http for Reqwest {
    fn send(&self, lane: Lane, request: Request<Vec<u8>>) -> Exchange {
        let client = match lane {
            Lane::Any => self.any.clone(),
            Lane::Http2 => self.http2.clone(),
        };
        Box::pin(async move {
            let request =
                reqwest::Request::try_from(request).map_err(|error| NoAnswer(error.to_string()))?;
            let response = client
                .execute(request)
                .await
                .map_err(|error| NoAnswer(error.to_string()))?;
            let status = response.status();
            let headers = response.headers().clone();
            let body = response
                .bytes()
                .await
                .map_err(|error| NoAnswer(error.to_string()))?;
            let mut answer = Response::new(body.to_vec());
            *answer.status_mut() = status;
            *answer.headers_mut() = headers;
            Ok(answer)
        })
    }
}

/// The transport a binding's token belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Fcm,
    Apns,
    WebPush,
    Wns,
}

impl Transport {
    const fn of(token: &Token) -> Option<Self> {
        match token {
            Token::Fcm { .. } => Some(Self::Fcm),
            Token::Apns { .. } => Some(Self::Apns),
            Token::WebPush { .. } => Some(Self::WebPush),
            Token::Wns { .. } => Some(Self::Wns),
            _ => None,
        }
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Fcm => "FCM",
            Self::Apns => "APNs",
            Self::WebPush => "Web Push",
            Self::Wns => "WNS",
        }
    }
}

/// What one [`PushWaker::wake`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Wake {
    /// A wake is on its way to the binding's provider, replacing any pending one.
    Queued,
    /// The session has no binding.
    Unbound,
    /// A foreground client of the session is receiving, so it needs no wake.
    Foreground,
    /// The session ended, was revoked or passed a deadline.
    Ended,
    /// The deployment configured no credentials for the binding's transport.
    Unconfigured,
}

/// Sends wakes to bound devices, the server's push senders.
///
/// [`ServerHandle::push_waker`](crate::ServerHandle::push_waker) hands it out
/// when the deployment turned push on.
#[derive(Clone)]
pub struct PushWaker {
    dispatch: Arc<Dispatch>,
}

impl core::fmt::Debug for PushWaker {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_struct("PushWaker").finish_non_exhaustive()
    }
}

impl PushWaker {
    pub(crate) fn new(config: &PushConfig, store: Arc<dyn WakeStore>, http: Arc<dyn Http>) -> Self {
        let provider =
            |minter: Option<Minter>| minter.map(|minter| Arc::new(Authority::new(minter)));
        Self {
            dispatch: Arc::new(Dispatch {
                store,
                http,
                ttl: config.ttl(),
                fcm: provider(config.fcm.clone().map(Minter::Fcm)),
                apns: provider(config.apns.clone().map(Minter::Apns)),
                wns: provider(config.wns.clone().map(Minter::Wns)),
                vapid: config.web_push.clone(),
                origins: parking_lot::Mutex::new(HashMap::new()),
                pending: parking_lot::Mutex::new(HashMap::new()),
                generation: AtomicU64::new(0),
                settled: Notify::new(),
                unconfigured: [const { AtomicBool::new(false) }; 4],
            }),
        }
    }

    /// Sends one wake to `session`'s bound device, a visible push when its
    /// user allows alerts and a silent one otherwise.
    ///
    /// It returns once the wake is queued. The provider's answer then decides
    /// whether the binding is deleted, the wake retried within the deployment's
    /// TTL, or the provider held. A newer wake for the same session replaces a
    /// pending one.
    ///
    /// # Errors
    ///
    /// [`PushError`] when the binding cannot be read.
    pub async fn wake(&self, session: SessionId) -> Result<Wake, PushError> {
        self.wake_with(session, WakeContent::default()).await
    }

    /// Why a wake of `session` would send nothing now, `None` when it would send.
    pub(crate) async fn withheld(&self, session: SessionId) -> Result<Option<Wake>, PushError> {
        Ok(match self.dispatch.store.target(session).await? {
            None => Some(Wake::Unbound),
            Some(WakeTarget::Ended) => Some(Wake::Ended),
            Some(WakeTarget::Foreground) => Some(Wake::Foreground),
            Some(WakeTarget::Live { .. }) => None,
        })
    }

    /// [`wake`](Self::wake) with a note telling `content`, and what a pending
    /// wake it replaces told.
    pub(crate) async fn wake_with(
        &self,
        session: SessionId,
        content: WakeContent,
    ) -> Result<Wake, PushError> {
        let Some(target) = self.dispatch.store.target(session).await? else {
            return Ok(Wake::Unbound);
        };
        match target {
            WakeTarget::Ended => Ok(Wake::Ended),
            WakeTarget::Foreground => Ok(Wake::Foreground),
            WakeTarget::Live { token, alerts } => {
                let parsed: Token =
                    serde_json::from_str(&token).map_err(|error| PushError(error.to_string()))?;
                Ok(self.dispatch.queue(session, parsed, token, alerts, content))
            }
        }
    }

    /// Stops every pending wake and credential retry.
    pub(crate) fn close(&self) {
        for (_, pending) in self.dispatch.pending.lock().drain() {
            pending.task.abort();
        }
        let authorities = [&self.dispatch.fcm, &self.dispatch.apns, &self.dispatch.wns];
        for authority in authorities.into_iter().flatten() {
            authority.stop();
        }
        for authority in self.dispatch.origins.lock().values() {
            authority.stop();
        }
    }

    /// Waits until no wake is pending.
    #[cfg(test)]
    pub(crate) async fn settled(&self) {
        loop {
            let notified = self.dispatch.settled.notified();
            if self.dispatch.pending.lock().is_empty() {
                return;
            }
            notified.await;
        }
    }
}

/// One provider's credential, or one Web Push origin's, with its hold.
#[derive(Debug)]
struct Authority {
    minter: Minter,
    cache: tokio::sync::Mutex<Option<Minted>>,
    /// `true` while held.
    held: watch::Sender<bool>,
    remint: parking_lot::Mutex<Option<AbortHandle>>,
    /// A Web Push origin accepted a push since its last refusal of one
    /// subscription.
    accepted: AtomicBool,
}

impl Authority {
    fn new(minter: Minter) -> Self {
        Self {
            minter,
            cache: tokio::sync::Mutex::new(None),
            held: watch::Sender::new(false),
            remint: parking_lot::Mutex::new(None),
            accepted: AtomicBool::new(false),
        }
    }

    /// The cached credential while it lasts, else a fresh one, with whether it
    /// is fresh.
    async fn credential(&self, http: &dyn Http) -> Result<(String, bool), MintError> {
        let mut cache = self.cache.lock().await;
        if let Some(minted) = cache
            .as_ref()
            .filter(|minted| minted.expires > Instant::now())
        {
            return Ok((minted.value.clone(), false));
        }
        let minted = self.minter.mint(http).await?;
        let value = minted.value.clone();
        *cache = Some(minted);
        Ok((value, true))
    }

    /// Drops the cached credential when it is still `stale`.
    async fn forget(&self, stale: &str) {
        let mut cache = self.cache.lock().await;
        if cache.as_ref().is_some_and(|minted| minted.value == stale) {
            *cache = None;
        }
    }

    /// Holds this authority, and from the first hold mints again every
    /// [`HOLD`] until a mint succeeds and releases it.
    fn hold(self: &Arc<Self>, http: &Arc<dyn Http>, label: &str, reason: &str) {
        if self.held.send_replace(true) {
            return;
        }
        tracing::warn!(
            provider = label,
            reason,
            "push credentials refused, holding sends"
        );
        let authority = Arc::clone(self);
        let http = Arc::clone(http);
        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(HOLD).await;
                *authority.cache.lock().await = None;
                if authority.credential(&*http).await.is_ok() {
                    authority.held.send_replace(false);
                    return;
                }
            }
        });
        if let Some(previous) = self.remint.lock().replace(task.abort_handle()) {
            previous.abort();
        }
    }

    /// Waits until the authority is not held, `false` when `deadline` comes first.
    async fn open_by(&self, deadline: Instant) -> bool {
        let mut held = self.held.subscribe();
        matches!(
            tokio::time::timeout_at(deadline, held.wait_for(|held| !held)).await,
            Ok(Ok(_))
        )
    }

    fn stop(&self) {
        if let Some(task) = self.remint.lock().take() {
            task.abort();
        }
    }
}

/// The shared state of every pending wake.
struct Dispatch {
    store: Arc<dyn WakeStore>,
    http: Arc<dyn Http>,
    ttl: Duration,
    fcm: Option<Arc<Authority>>,
    apns: Option<Arc<Authority>>,
    wns: Option<Arc<Authority>>,
    vapid: Option<super::VapidCredentials>,
    origins: parking_lot::Mutex<HashMap<String, Arc<Authority>>>,
    pending: parking_lot::Mutex<HashMap<SessionId, Pending>>,
    generation: AtomicU64,
    settled: Notify,
    unconfigured: [AtomicBool; 4],
}

/// A wake its provider has not settled.
struct Pending {
    generation: u64,
    task: AbortHandle,
    content: WakeContent,
}

/// One binding's wake, as read when it was asked for.
struct Delivery {
    session: SessionId,
    token: Token,
    stored: String,
    alerts: bool,
    transport: Transport,
    authority: Arc<Authority>,
    deadline: Instant,
    content: WakeContent,
}

/// How a delivery ends or continues after one step.
enum Step {
    Done,
    Again,
}

impl Dispatch {
    fn queue(
        self: &Arc<Self>,
        session: SessionId,
        token: Token,
        stored: String,
        alerts: bool,
        mut content: WakeContent,
    ) -> Wake {
        let Some(transport) = Transport::of(&token) else {
            return Wake::Unconfigured;
        };
        let authority = match transport {
            Transport::Fcm => self.fcm.clone(),
            Transport::Apns => self.apns.clone(),
            Transport::Wns => self.wns.clone(),
            Transport::WebPush => self.origin_of(&token),
        };
        let Some(authority) = authority else {
            let index = match transport {
                Transport::Fcm => 0,
                Transport::Apns => 1,
                Transport::WebPush => 2,
                Transport::Wns => 3,
            };
            if !self.unconfigured[index].swap(true, Ordering::Relaxed) {
                tracing::warn!(
                    provider = transport.name(),
                    "a binding of a transport without push credentials gets no wakes"
                );
            }
            return Wake::Unconfigured;
        };
        let generation = self.generation.fetch_add(1, Ordering::Relaxed);
        let mut pending = self.pending.lock();
        if let Some(replaced) = pending.remove(&session) {
            replaced.task.abort();
            content.merge(replaced.content);
        }
        let delivery = Delivery {
            session,
            token,
            stored,
            alerts,
            transport,
            authority,
            deadline: Instant::now() + self.ttl,
            content: content.clone(),
        };
        let dispatch = Arc::clone(self);
        let task = tokio::spawn(async move {
            dispatch.deliver(delivery).await;
            dispatch.finish(session, generation);
        });
        pending.insert(
            session,
            Pending {
                generation,
                task: task.abort_handle(),
                content,
            },
        );
        Wake::Queued
    }

    /// The authority of a Web Push token's origin, absent without VAPID
    /// credentials. An endpoint without an origin gets a fresh authority, and
    /// the request builder then refuses it.
    fn origin_of(&self, token: &Token) -> Option<Arc<Authority>> {
        let vapid = self.vapid.as_ref()?;
        let Token::WebPush { endpoint, .. } = token else {
            return None;
        };
        let origin = endpoint
            .parse::<Uri>()
            .ok()
            .and_then(|uri| Some(format!("{}://{}", uri.scheme_str()?, uri.authority()?)))
            .unwrap_or_default();
        Some(Arc::clone(
            self.origins
                .lock()
                .entry(origin.clone())
                .or_insert_with(|| Arc::new(Authority::new(Minter::Vapid(vapid.clone(), origin)))),
        ))
    }

    fn finish(&self, session: SessionId, generation: u64) {
        let mut pending = self.pending.lock();
        if pending
            .get(&session)
            .is_some_and(|current| current.generation == generation)
        {
            pending.remove(&session);
        }
        drop(pending);
        self.settled.notify_waiters();
    }

    async fn deliver(&self, delivery: Delivery) {
        if expired(&delivery.token) {
            self.forget(&delivery).await;
            return;
        }
        let sealed = match encode_note(&delivery.content.note()) {
            Ok(note) => {
                match pushups_sender::encrypt_padded(&delivery.token, &note, PUSH_NOTE_PADDED_LEN) {
                    Ok(sealed) => Some(sealed),
                    Err(SealError::NoKeys) => None,
                    Err(SealError::InvalidKey) => {
                        self.forget(&delivery).await;
                        return;
                    }
                    Err(error) => {
                        tracing::error!(%error, "a push note could not be sealed");
                        return;
                    }
                }
            }
            Err(error) => {
                tracing::error!(%error, "a push note could not be encoded");
                return;
            }
        };
        let mut attempt = 0;
        loop {
            match self.attempt(&delivery, sealed.clone(), &mut attempt).await {
                Step::Done => return,
                Step::Again => {}
            }
        }
    }

    /// One try, from waiting out a hold to acting on the provider's answer.
    async fn attempt(
        &self,
        delivery: &Delivery,
        sealed: Option<Sealed>,
        attempt: &mut u32,
    ) -> Step {
        let authority = &delivery.authority;
        if !authority.open_by(delivery.deadline).await {
            return Step::Done;
        }
        let (credential, fresh) = match authority.credential(&*self.http).await {
            Ok(credential) => credential,
            Err(MintError::Refused(reason)) => {
                authority.hold(&self.http, delivery.transport.name(), &reason);
                return Step::Again;
            }
            Err(MintError::Unavailable(reason)) => {
                tracing::debug!(
                    provider = delivery.transport.name(),
                    reason,
                    "a token exchange failed, retrying"
                );
                return self.back_off(delivery, attempt, None).await;
            }
        };
        let (lane, request) = match self.request(delivery, sealed, &credential) {
            Ok(request) => request,
            Err(RequestError::Invalid(_)) => {
                self.forget(delivery).await;
                return Step::Done;
            }
            Err(error) => {
                tracing::error!(%error, "a push request could not be built");
                return Step::Done;
            }
        };
        let Ok(response) = self.http.send(lane, request).await else {
            return self.back_off(delivery, attempt, None).await;
        };
        let (status, headers, body) = (response.status(), response.headers(), response.body());
        let answer = match delivery.transport {
            Transport::Fcm => fcm::classify(status, headers, body),
            Transport::Apns => apns::classify(status, headers, body),
            Transport::WebPush => web_push::classify(status, headers, body),
            Transport::Wns => wns::classify(status, headers, body),
        };
        match answer {
            Answer::Accepted => {
                authority.accepted.store(true, Ordering::Relaxed);
                Step::Done
            }
            Answer::TokenGone | Answer::OtherSender => {
                self.forget(delivery).await;
                Step::Done
            }
            Answer::SubscriptionRefused { reason } => {
                if authority.accepted.swap(false, Ordering::Relaxed) {
                    self.forget(delivery).await;
                    Step::Done
                } else {
                    authority.hold(
                        &self.http,
                        delivery.transport.name(),
                        reason.as_deref().unwrap_or(""),
                    );
                    Step::Again
                }
            }
            Answer::Throttled { retry_after } | Answer::ProviderFailure { retry_after } => {
                self.back_off(delivery, attempt, retry_after).await
            }
            Answer::CredentialExpired if !fresh => {
                authority.forget(&credential).await;
                Step::Again
            }
            Answer::CredentialExpired => {
                authority.hold(
                    &self.http,
                    delivery.transport.name(),
                    "a fresh credential expired",
                );
                Step::Again
            }
            Answer::CredentialsRefused { reason } => {
                authority.hold(
                    &self.http,
                    delivery.transport.name(),
                    reason.as_deref().unwrap_or(""),
                );
                Step::Again
            }
            Answer::Malformed { reason } => {
                tracing::error!(
                    provider = delivery.transport.name(),
                    reason = reason.as_deref().unwrap_or(""),
                    "a provider refused a push request as malformed"
                );
                Step::Done
            }
        }
    }

    fn request(
        &self,
        delivery: &Delivery,
        sealed: Option<Sealed>,
        credential: &str,
    ) -> Result<(Lane, Request<Vec<u8>>), RequestError> {
        let visibility = if delivery.alerts {
            Visibility::Visible
        } else {
            Visibility::Silent
        };
        let token = &delivery.token;
        let (lane, mut request, endpoint) = match &delivery.authority.minter {
            Minter::Fcm(credentials) => (
                Lane::Any,
                fcm::request(
                    credentials.project_id(),
                    token,
                    sealed,
                    visibility,
                    self.ttl,
                )?,
                credentials.endpoint(),
            ),
            Minter::Apns(credentials) => {
                let alert = credentials.alert();
                let push = if delivery.alerts {
                    apns::Push::Alert(apns::Alert {
                        title: alert.title.as_deref(),
                        body: &alert.body,
                    })
                } else {
                    apns::Push::Background
                };
                (
                    Lane::Http2,
                    apns::request(
                        credentials.environment(),
                        credentials.topic(),
                        token,
                        sealed,
                        push,
                        self.ttl,
                        SystemTime::now(),
                    )?,
                    credentials.endpoint(),
                )
            }
            Minter::Vapid(..) => (
                Lane::Any,
                web_push::request(token, sealed, visibility, self.ttl)?,
                None,
            ),
            Minter::Wns(_) => (Lane::Any, wns::request(token, sealed, self.ttl)?, None),
        };
        if let Some(endpoint) = endpoint {
            let mut parts = request.uri().clone().into_parts();
            let base = endpoint.clone().into_parts();
            parts.scheme = base.scheme;
            parts.authority = base.authority;
            *request.uri_mut() = Uri::from_parts(parts)
                .map_err(|error| RequestError::Invalid(http::Error::from(error)))?;
        }
        let value = HeaderValue::from_str(credential)
            .map_err(|error| RequestError::Invalid(http::Error::from(error)))?;
        request.headers_mut().insert(AUTHORIZATION, value);
        Ok((lane, request))
    }

    /// Waits before the next try, `Done` when it would fall after the deadline.
    async fn back_off(
        &self,
        delivery: &Delivery,
        attempt: &mut u32,
        retry_after: Option<RetryAfter>,
    ) -> Step {
        let delay = match retry_after {
            Some(RetryAfter::Delay(delay)) => delay,
            Some(RetryAfter::At(at)) => at.duration_since(SystemTime::now()).unwrap_or_default(),
            None => jitter(
                BACKOFF_FIRST
                    .saturating_mul(2_u32.saturating_pow(*attempt))
                    .min(BACKOFF_CAP),
            ),
        };
        *attempt = attempt.saturating_add(1);
        let due = Instant::now() + delay;
        if due > delivery.deadline {
            return Step::Done;
        }
        tokio::time::sleep_until(due).await;
        Step::Again
    }

    /// Deletes the binding when its row still holds the token this wake read.
    async fn forget(&self, delivery: &Delivery) {
        if let Err(error) = self
            .store
            .drop_token(delivery.session, delivery.stored.clone())
            .await
        {
            tracing::warn!(%error, "an unusable push binding could not be deleted");
        }
    }
}

/// Whether the token's own expiry passed.
fn expired(token: &Token) -> bool {
    let expires = match token {
        Token::Wns { expires, .. } => Some(*expires),
        Token::WebPush { expires, .. } => *expires,
        _ => None,
    };
    expires.is_some_and(|expires| expires <= SystemTime::now())
}

/// A uniformly random delay up to `cap`, full jitter.
fn jitter(cap: Duration) -> Duration {
    let mut bytes = [0_u8; 8];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut bytes).is_err() {
        return cap;
    }
    let span = u64::try_from(cap.as_nanos()).unwrap_or(u64::MAX);
    Duration::from_nanos(u64::from_le_bytes(bytes) % span.saturating_add(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::push::{
        ApnsAlert, ApnsCredentials, ApnsEnvironment, CredentialError, FcmCredentials, PushFuture,
        TargetFuture, VapidCredentials, WnsCredentials,
    };
    use connetto_core::messages::push::EncryptionKeys;
    use http::{HeaderMap, StatusCode};
    use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};

    const FCM_ACCOUNT: &str =
        include_str!("../../tests/fixtures/push/fcm-test-service-account.json");
    const TOKEN_ENDPOINT: &str = "https://login.test/token";
    const PUSH_SERVICE: &str = "https://push.test";

    /// One request a sender made, with the paused clock's reading.
    #[derive(Debug, Clone)]
    struct Sent {
        at: Instant,
        lane: Lane,
        uri: String,
        headers: HeaderMap,
        body: Vec<u8>,
    }

    impl Sent {
        fn header(&self, name: &str) -> &str {
            self.headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
        }

        fn json(&self) -> serde_json::Value {
            serde_json::from_slice(&self.body).expect("a JSON body")
        }
    }

    type Responder = Box<dyn FnMut(&Sent) -> Result<Response<Vec<u8>>, NoAnswer> + Send>;

    /// A provider double that answers through a script and records every request.
    struct FakeHttp {
        sent: parking_lot::Mutex<Vec<Sent>>,
        responder: parking_lot::Mutex<Responder>,
    }

    impl FakeHttp {
        fn new(
            responder: impl FnMut(&Sent) -> Result<Response<Vec<u8>>, NoAnswer> + Send + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                sent: parking_lot::Mutex::new(Vec::new()),
                responder: parking_lot::Mutex::new(Box::new(responder)),
            })
        }

        /// The requests to anything but the token endpoint.
        fn pushes(&self) -> Vec<Sent> {
            self.sent
                .lock()
                .iter()
                .filter(|sent| sent.uri != TOKEN_ENDPOINT)
                .cloned()
                .collect()
        }

        fn exchanges(&self) -> usize {
            self.sent
                .lock()
                .iter()
                .filter(|sent| sent.uri == TOKEN_ENDPOINT)
                .count()
        }
    }

    impl Http for FakeHttp {
        fn send(&self, lane: Lane, request: Request<Vec<u8>>) -> Exchange {
            let sent = Sent {
                at: Instant::now(),
                lane,
                uri: request.uri().to_string(),
                headers: request.headers().clone(),
                body: request.body().clone(),
            };
            let answer = (self.responder.lock())(&sent);
            self.sent.lock().push(sent);
            Box::pin(async move { answer })
        }
    }

    fn answer(
        status: u16,
        headers: &[(&'static str, &'static str)],
        body: &str,
    ) -> Response<Vec<u8>> {
        let mut response = Response::new(body.as_bytes().to_vec());
        *response.status_mut() = StatusCode::from_u16(status).expect("a status");
        for (name, value) in headers {
            response
                .headers_mut()
                .insert(*name, HeaderValue::from_static(value));
        }
        response
    }

    fn granted() -> Response<Vec<u8>> {
        answer(200, &[], r#"{"access_token":"granted","expires_in":3600}"#)
    }

    /// Answers token exchanges with a grant and every push with `push`.
    fn provider(
        mut push: impl FnMut(&Sent) -> Result<Response<Vec<u8>>, NoAnswer> + Send + 'static,
    ) -> Arc<FakeHttp> {
        FakeHttp::new(move |sent| {
            if sent.uri == TOKEN_ENDPOINT {
                Ok(granted())
            } else {
                push(sent)
            }
        })
    }

    /// The binding store double.
    #[derive(Default)]
    struct FakeStore {
        bindings: parking_lot::Mutex<HashMap<SessionId, WakeTarget>>,
    }

    impl FakeStore {
        fn with(session: SessionId, target: WakeTarget) -> Arc<Self> {
            let store = Self::default();
            store.bindings.lock().insert(session, target);
            Arc::new(store)
        }

        fn bound(&self, session: SessionId) -> bool {
            self.bindings.lock().contains_key(&session)
        }
    }

    impl WakeStore for FakeStore {
        fn target(&self, session: SessionId) -> TargetFuture<'_> {
            let target = self.bindings.lock().get(&session).cloned();
            Box::pin(async move { Ok(target) })
        }
        fn drop_token(&self, session: SessionId, token: String) -> PushFuture<'_> {
            let mut bindings = self.bindings.lock();
            if matches!(bindings.get(&session), Some(WakeTarget::Live { token: stored, .. }) if *stored == token)
            {
                bindings.remove(&session);
            }
            Box::pin(async { Ok(()) })
        }
    }

    fn p256_pem() -> Vec<u8> {
        let document = EcdsaKeyPair::generate_pkcs8(
            &ECDSA_P256_SHA256_FIXED_SIGNING,
            &ring::rand::SystemRandom::new(),
        )
        .expect("a P-256 key");
        pem::encode(&pem::Pem::new("PRIVATE KEY", document.as_ref().to_vec())).into_bytes()
    }

    fn device_keys() -> EncryptionKeys {
        let private = ring::agreement::EphemeralPrivateKey::generate(
            &ring::agreement::ECDH_P256,
            &ring::rand::SystemRandom::new(),
        )
        .expect("a device key");
        let public = private.compute_public_key().expect("its public half");
        EncryptionKeys {
            p256dh: public.as_ref().try_into().expect("an uncompressed point"),
            auth: [7; 16],
        }
    }

    fn apns_token() -> Token {
        Token::Apns {
            device_token: vec![0xab, 0xcd],
            keys: Some(device_keys()),
        }
    }

    fn fcm_token(keys: Option<EncryptionKeys>) -> Token {
        Token::Fcm {
            token: "registration".to_owned(),
            keys,
        }
    }

    fn wns_token() -> Token {
        Token::Wns {
            channel_uri: "https://wns.test/channel".to_owned(),
            expires: SystemTime::now() + Duration::from_hours(240),
            keys: Some(device_keys()),
        }
    }

    fn web_push_token(path: &str, expires: Option<SystemTime>) -> Token {
        let keys = device_keys();
        Token::WebPush {
            endpoint: format!("{PUSH_SERVICE}/{path}"),
            p256dh: keys.p256dh,
            auth: keys.auth,
            expires,
        }
    }

    fn config() -> PushConfig {
        PushConfig::default()
            .with_ttl(Duration::from_hours(3))
            .with_fcm(
                FcmCredentials::from_service_account(FCM_ACCOUNT).expect("the fixture account"),
            )
            .with_apns(
                ApnsCredentials::new(
                    &p256_pem(),
                    "KEYID",
                    "TEAMID",
                    "dev.connetto.test",
                    ApnsEnvironment::Sandbox,
                    ApnsAlert {
                        title: Some("Connetto".to_owned()),
                        body: "Something changed".to_owned(),
                    },
                )
                .expect("a P-256 key"),
            )
            .with_web_push(
                VapidCredentials::new(&p256_pem(), "mailto:push@connetto.test")
                    .expect("a P-256 key"),
            )
            .with_wns(
                WnsCredentials::new("tenant", "client", "secret")
                    .with_token_endpoint(TOKEN_ENDPOINT)
                    .expect("an absolute URI"),
            )
    }

    fn live(token: &Token, alerts: bool) -> WakeTarget {
        WakeTarget::Live {
            token: serde_json::to_string(token).expect("a token encodes"),
            alerts,
        }
    }

    fn session(byte: u8) -> SessionId {
        SessionId::from_uuid(uuid::Uuid::from_bytes([byte; 16]))
    }

    fn waker(config: &PushConfig, store: Arc<FakeStore>, http: Arc<FakeHttp>) -> PushWaker {
        PushWaker::new(config, store, http)
    }

    /// Wakes `session` once and waits until nothing is pending.
    async fn wake_once(waker: &PushWaker, session: SessionId) {
        assert_eq!(
            waker.wake(session).await.expect("the store answers"),
            Wake::Queued
        );
        waker.settled().await;
    }

    fn sealed_len(token: &Token) -> usize {
        pushups_sender::encrypt_padded(token, &[], PUSH_NOTE_PADDED_LEN)
            .expect("the device keys seal")
            .to_base64url()
            .len()
    }

    #[tokio::test(start_paused = true)]
    async fn a_visible_apns_wake_carries_the_fallback_alert_and_a_padded_note() {
        let http = provider(|_| Ok(answer(200, &[], "")));
        let token = apns_token();
        let store = FakeStore::with(session(1), live(&token, true));
        let waker = waker(&config(), Arc::clone(&store), Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        let pushes = http.pushes();
        assert_eq!(pushes.len(), 1);
        let push = &pushes[0];
        assert_eq!(push.lane, Lane::Http2);
        assert_eq!(push.uri, "https://api.sandbox.push.apple.com/3/device/abcd");
        assert_eq!(push.header("apns-push-type"), "alert");
        assert_eq!(push.header("apns-topic"), "dev.connetto.test");
        assert!(push.header("authorization").starts_with("bearer "));
        let body = push.json();
        assert_eq!(body["aps"]["alert"]["body"], "Something changed");
        assert_eq!(body["aps"]["mutable-content"], 1);
        let note = body[pushups_sender::ENCRYPTED_FIELD]
            .as_str()
            .expect("a sealed note");
        assert_eq!(note.len(), sealed_len(&token));
        assert!(store.bound(session(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_fcm_wake_exchanges_the_service_account_and_sends_at_normal_priority() {
        let http = FakeHttp::new(|sent| {
            if sent.uri == "https://oauth2.googleapis.com/token" {
                Ok(answer(
                    200,
                    &[],
                    r#"{"access_token":"fcm-access","expires_in":3600}"#,
                ))
            } else {
                Ok(answer(200, &[], "{}"))
            }
        });
        let store = FakeStore::with(session(1), live(&fcm_token(Some(device_keys())), false));
        let waker = waker(&config(), store, Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        let sent = http.sent.lock().clone();
        assert_eq!(sent.len(), 2);
        let grant = String::from_utf8(sent[0].body.clone()).expect("a form");
        assert!(grant.starts_with(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion="
        ));
        let push = &sent[1];
        assert_eq!(
            push.uri,
            "https://fcm.googleapis.com/v1/projects/connetto-push-test/messages:send"
        );
        assert_eq!(push.header("authorization"), "Bearer fcm-access");
        let body = push.json();
        assert_eq!(body["message"]["android"]["priority"], "NORMAL");
        assert_eq!(body["message"]["android"]["ttl"], "10800s");
        assert!(body["message"]["data"][pushups_sender::ENCRYPTED_FIELD].is_string());
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_without_keys_gets_a_wake_without_a_note() {
        let http = FakeHttp::new(|_| Ok(granted()));
        let store = FakeStore::with(session(1), live(&fcm_token(None), true));
        let waker = waker(&config(), store, Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        let push = http.sent.lock()[1].clone();
        assert!(push.json()["message"].get("data").is_none());
        assert_eq!(push.json()["message"]["android"]["priority"], "HIGH");
    }

    #[tokio::test(start_paused = true)]
    async fn a_web_push_wake_signs_vapid_for_the_endpoint_origin() {
        let http = provider(|_| Ok(answer(201, &[], "")));
        let store = FakeStore::with(session(1), live(&web_push_token("a", None), false));
        let vapid =
            VapidCredentials::new(&p256_pem(), "mailto:push@connetto.test").expect("a P-256 key");
        let waker = waker(
            &config().with_web_push(vapid.clone()),
            store,
            Arc::clone(&http),
        );
        wake_once(&waker, session(1)).await;
        let push = &http.pushes()[0];
        assert_eq!(push.uri, format!("{PUSH_SERVICE}/a"));
        assert_eq!(push.header("urgency"), "normal");
        assert_eq!(push.header("content-encoding"), "aes128gcm");
        let authorization = push.header("authorization");
        let (jwt, key) = authorization
            .strip_prefix("vapid t=")
            .and_then(|rest| rest.split_once(", k="))
            .expect("a VAPID header");
        assert_eq!(key, vapid.public_key());
        let (signed, signature) = jwt.rsplit_once('.').expect("a signed JWT");
        let decode = |text: &str| {
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, text)
                .expect("base64url")
        };
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_FIXED,
            decode(vapid.public_key()),
        )
        .verify(signed.as_bytes(), &decode(signature))
        .expect("the subscribed key verifies the push");
        let payload = signed.split('.').nth(1).expect("a JWT payload");
        let claims: serde_json::Value =
            serde_json::from_slice(&decode(payload)).expect("JSON claims");
        assert_eq!(claims["aud"], PUSH_SERVICE);
        assert_eq!(claims["sub"], "mailto:push@connetto.test");
    }

    #[tokio::test(start_paused = true)]
    async fn a_gone_token_deletes_its_binding() {
        let http = provider(|_| Ok(answer(410, &[], r#"{"reason":"Unregistered"}"#)));
        let store = FakeStore::with(session(1), live(&apns_token(), true));
        let waker = waker(&config(), Arc::clone(&store), Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        assert!(!store.bound(session(1)));
        assert_eq!(http.pushes().len(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_token_of_another_sender_deletes_its_binding() {
        let http = provider(|_| Ok(answer(403, &[], "")));
        let store = FakeStore::with(session(1), live(&wns_token(), true));
        let waker = waker(&config(), Arc::clone(&store), http);
        wake_once(&waker, session(1)).await;
        assert!(!store.bound(session(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_rebound_token_survives_the_answer_for_the_old_one() {
        let store = Arc::new(FakeStore::default());
        let held = Arc::clone(&store);
        let rebound = live(&apns_token(), true);
        let replacement = rebound.clone();
        let http = provider(move |_| {
            held.bindings.lock().insert(session(1), replacement.clone());
            Ok(answer(410, &[], r#"{"reason":"Unregistered"}"#))
        });
        store
            .bindings
            .lock()
            .insert(session(1), live(&apns_token(), true));
        let waker = waker(&config(), Arc::clone(&store), http);
        wake_once(&waker, session(1)).await;
        assert_eq!(store.bindings.lock().get(&session(1)), Some(&rebound));
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_subscription_after_an_acceptance_on_its_origin_deletes_it() {
        let http = provider(|sent| {
            if sent.uri.ends_with("/good") {
                Ok(answer(201, &[], ""))
            } else {
                Ok(answer(403, &[], "unknown subscription"))
            }
        });
        let store = FakeStore::with(session(1), live(&web_push_token("good", None), true));
        store
            .bindings
            .lock()
            .insert(session(2), live(&web_push_token("stale", None), true));
        let waker = waker(&config(), Arc::clone(&store), Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        wake_once(&waker, session(2)).await;
        assert!(!store.bound(session(2)));
        assert_eq!(http.pushes().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_subscription_without_an_acceptance_holds_the_origin_for_an_hour() {
        let refusals = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&refusals);
        let http = provider(move |_| {
            if counted.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(answer(403, &[], ""))
            } else {
                Ok(answer(201, &[], ""))
            }
        });
        let store = FakeStore::with(session(1), live(&web_push_token("a", None), true));
        let waker = waker(&config(), Arc::clone(&store), Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        let pushes = http.pushes();
        assert_eq!(pushes.len(), 2);
        assert!(pushes[1].at - pushes[0].at >= HOLD);
        assert!(store.bound(session(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_wake_replacing_a_pending_one_keeps_what_it_told() {
        let http = provider(|_| Ok(answer(429, &[("retry-after", "120")], "")));
        let store = FakeStore::with(session(1), live(&web_push_token("a", None), true));
        let waker = waker(&config(), store, http);
        let mut both = WakeContent::default();
        for name in ["first", "second"] {
            let mut content = WakeContent::default();
            content.add(name.to_owned(), None);
            both.merge(content.clone());
            waker
                .wake_with(session(1), content)
                .await
                .expect("the store answers");
        }
        assert_eq!(waker.dispatch.pending.lock()[&session(1)].content, both);
        waker.close();
    }

    #[tokio::test(start_paused = true)]
    async fn a_throttled_push_waits_for_its_retry_after() {
        let tries = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&tries);
        let http = provider(move |_| {
            if counted.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(answer(429, &[("retry-after", "120")], ""))
            } else {
                Ok(answer(201, &[], ""))
            }
        });
        let store = FakeStore::with(session(1), live(&web_push_token("a", None), true));
        let waker = waker(&config(), store, Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        let pushes = http.pushes();
        assert_eq!(pushes.len(), 2);
        assert_eq!(pushes[1].at - pushes[0].at, Duration::from_secs(120));
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_provider_is_retried_with_doubling_jittered_backoff_until_the_ttl() {
        let http = FakeHttp::new(|_| Err(NoAnswer("connection refused".to_owned())));
        let store = FakeStore::with(session(1), live(&web_push_token("a", None), true));
        let started = Instant::now();
        let waker = waker(&config(), store, Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        let pushes = http.pushes();
        assert!(pushes.len() > 10, "{} tries", pushes.len());
        for (index, pair) in pushes.windows(2).enumerate() {
            let cap = BACKOFF_FIRST
                .saturating_mul(2_u32.saturating_pow(u32::try_from(index).expect("few tries")))
                .min(BACKOFF_CAP);
            assert!(pair[1].at - pair[0].at <= cap);
        }
        let last = pushes.last().expect("a try");
        assert!(last.at - started <= Duration::from_hours(3));
        assert!(Instant::now() - started <= Duration::from_hours(3));
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_cached_credential_is_minted_again_and_resent_once() {
        let tries = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&tries);
        let http = provider(move |_| match counted.fetch_add(1, Ordering::Relaxed) {
            1 => Ok(answer(401, &[], "")),
            _ => Ok(answer(200, &[], "")),
        });
        let store = FakeStore::with(session(1), live(&wns_token(), true));
        store
            .bindings
            .lock()
            .insert(session(2), live(&wns_token(), true));
        let waker = waker(&config(), store, Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        wake_once(&waker, session(2)).await;
        assert_eq!(http.pushes().len(), 3);
        assert_eq!(http.exchanges(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_fresh_credential_holds_the_provider_and_mints_again_an_hour_later() {
        let tries = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&tries);
        let http = provider(move |_| {
            if counted.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(answer(401, &[], ""))
            } else {
                Ok(answer(200, &[], ""))
            }
        });
        let store = FakeStore::with(session(1), live(&wns_token(), true));
        let waker = waker(&config(), store, Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        let pushes = http.pushes();
        assert_eq!(pushes.len(), 2);
        assert!(pushes[1].at - pushes[0].at >= HOLD);
        assert_eq!(http.exchanges(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn a_refused_exchange_holds_the_provider_until_a_mint_succeeds() {
        let exchanges = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&exchanges);
        let http = FakeHttp::new(move |sent| {
            if sent.uri != TOKEN_ENDPOINT {
                Ok(answer(200, &[], ""))
            } else if counted.fetch_add(1, Ordering::Relaxed) < 2 {
                Ok(answer(400, &[], r#"{"error":"invalid_client"}"#))
            } else {
                Ok(granted())
            }
        });
        let store = FakeStore::with(session(1), live(&wns_token(), true));
        let started = Instant::now();
        let waker = waker(&config(), store, Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        let pushes = http.pushes();
        assert_eq!(pushes.len(), 1);
        assert!(pushes[0].at - started >= HOLD * 2);
        assert_eq!(http.exchanges(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn an_unanswered_or_failing_exchange_retries_the_wake_without_a_hold() {
        let exchanges = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&exchanges);
        let http = FakeHttp::new(move |sent| {
            if sent.uri != TOKEN_ENDPOINT {
                return Ok(answer(200, &[], ""));
            }
            match counted.fetch_add(1, Ordering::Relaxed) {
                0 => Err(NoAnswer("connection reset".to_owned())),
                1 => Ok(answer(503, &[], "")),
                _ => Ok(granted()),
            }
        });
        let store = FakeStore::with(session(1), live(&wns_token(), true));
        let started = Instant::now();
        let waker = waker(&config(), store, Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        let pushes = http.pushes();
        assert_eq!(pushes.len(), 1);
        assert!(pushes[0].at - started < HOLD);
        assert_eq!(http.exchanges(), 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_hold_outliving_the_ttl_drops_the_wake() {
        let http = FakeHttp::new(|sent| {
            if sent.uri == TOKEN_ENDPOINT {
                Ok(answer(401, &[], ""))
            } else {
                Ok(answer(200, &[], ""))
            }
        });
        let store = FakeStore::with(session(1), live(&wns_token(), true));
        let waker = waker(&config(), store, Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        assert!(http.pushes().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn a_malformed_push_is_dropped_and_its_binding_kept() {
        let http = provider(|_| Ok(answer(400, &[], r#"{"reason":"BadPriority"}"#)));
        let store = FakeStore::with(session(1), live(&apns_token(), true));
        let waker = waker(&config(), Arc::clone(&store), Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        assert_eq!(http.pushes().len(), 1);
        assert!(store.bound(session(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_newer_wake_replaces_a_pending_retry() {
        let tries = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&tries);
        let http = provider(move |_| {
            if counted.fetch_add(1, Ordering::Relaxed) == 0 {
                Ok(answer(503, &[("retry-after", "600")], ""))
            } else {
                Ok(answer(201, &[], ""))
            }
        });
        let store = FakeStore::with(session(1), live(&web_push_token("a", None), true));
        let waker = waker(&config(), store, Arc::clone(&http));
        assert_eq!(waker.wake(session(1)).await.expect("read"), Wake::Queued);
        tokio::time::sleep(Duration::from_secs(1)).await;
        wake_once(&waker, session(1)).await;
        tokio::time::sleep(Duration::from_hours(1)).await;
        assert_eq!(http.pushes().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn an_expired_or_unusable_token_deletes_its_binding_unsent() {
        let http = provider(|_| Ok(answer(201, &[], "")));
        let expired = web_push_token("a", Some(SystemTime::now() - Duration::from_secs(1)));
        let Token::WebPush {
            endpoint,
            auth,
            expires,
            ..
        } = web_push_token("b", None)
        else {
            unreachable!("a Web Push token");
        };
        let off_curve = Token::WebPush {
            endpoint,
            p256dh: [4; 65],
            auth,
            expires,
        };
        let store = FakeStore::with(session(1), live(&expired, true));
        store
            .bindings
            .lock()
            .insert(session(2), live(&off_curve, true));
        let waker = waker(&config(), Arc::clone(&store), Arc::clone(&http));
        wake_once(&waker, session(1)).await;
        wake_once(&waker, session(2)).await;
        assert!(http.pushes().is_empty());
        assert!(!store.bound(session(1)));
        assert!(!store.bound(session(2)));
    }

    #[tokio::test(start_paused = true)]
    async fn ineligible_and_unconfigured_bindings_get_no_wake() {
        let http = provider(|_| Ok(answer(200, &[], "")));
        let store = FakeStore::with(session(1), WakeTarget::Foreground);
        store.bindings.lock().insert(session(2), WakeTarget::Ended);
        let unconfigured = [
            apns_token(),
            fcm_token(None),
            web_push_token("a", None),
            wns_token(),
        ];
        for (index, token) in (3..).zip(&unconfigured) {
            store
                .bindings
                .lock()
                .insert(session(index), live(token, true));
        }
        let waker = waker(&PushConfig::default(), store, Arc::clone(&http));
        assert_eq!(
            waker.wake(session(1)).await.expect("read"),
            Wake::Foreground
        );
        assert_eq!(waker.wake(session(2)).await.expect("read"), Wake::Ended);
        for index in 3..7 {
            assert_eq!(
                waker.wake(session(index)).await.expect("read"),
                Wake::Unconfigured
            );
        }
        assert_eq!(waker.wake(session(7)).await.expect("read"), Wake::Unbound);
        assert!(http.sent.lock().is_empty());
    }

    /// The base64 body of a PEM document, the secret its header wraps.
    fn pem_body(document: &str) -> String {
        document
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect()
    }

    /// The fixture service account's RSA private key.
    fn account_key() -> String {
        let account: serde_json::Value =
            serde_json::from_str(FCM_ACCOUNT).expect("the fixture account");
        account["private_key"]
            .as_str()
            .expect("a private key")
            .to_owned()
    }

    fn apns_credentials(pem: &[u8]) -> Result<ApnsCredentials, CredentialError> {
        ApnsCredentials::new(
            pem,
            "KEYID",
            "TEAMID",
            "dev.connetto.test",
            ApnsEnvironment::Sandbox,
            ApnsAlert {
                title: None,
                body: "Something changed".to_owned(),
            },
        )
    }

    #[test]
    fn printed_credentials_show_no_secret() {
        let apns_pem = p256_pem();
        let vapid_pem = p256_pem();
        let printed = format!(
            "{:?} {:?} {:?} {:?}",
            FcmCredentials::from_service_account(FCM_ACCOUNT).expect("the fixture account"),
            apns_credentials(&apns_pem).expect("a P-256 key"),
            VapidCredentials::new(&vapid_pem, "mailto:push@connetto.test").expect("a P-256 key"),
            WnsCredentials::new("tenant", "wns-client", "wns-client-secret"),
        );
        // A P-256 document's first line holds the start of its private scalar
        // and none of the public key, which a VAPID key prints by design.
        let private_line =
            |pem: &[u8]| pem_body(core::str::from_utf8(pem).expect("PEM text"))[..64].to_owned();
        let secrets = [
            pem_body(&account_key()),
            private_line(&apns_pem),
            private_line(&vapid_pem),
            "wns-client-secret".to_owned(),
        ];
        for secret in secrets {
            for piece in secret.as_bytes().as_chunks::<16>().0 {
                let piece = core::str::from_utf8(piece).expect("ASCII");
                assert!(!printed.contains(piece), "{printed} shows {piece}");
            }
        }
        for named in [
            "connetto-push-test",
            "KEYID",
            "dev.connetto.test",
            "mailto:push@connetto.test",
            "wns-client",
        ] {
            assert!(printed.contains(named), "{printed} lacks {named}");
        }
    }

    #[test]
    fn unusable_credentials_are_refused_naming_the_cause() {
        let account = |edit: fn(&mut serde_json::Value)| {
            let mut account: serde_json::Value =
                serde_json::from_str(FCM_ACCOUNT).expect("the fixture account");
            edit(&mut account);
            FcmCredentials::from_service_account(&account.to_string()).map(drop)
        };
        assert!(matches!(
            FcmCredentials::from_service_account("not JSON").map(drop),
            Err(CredentialError::ServiceAccount(_))
        ));
        assert!(matches!(
            account(|account| drop(
                account
                    .as_object_mut()
                    .map(|fields| fields.remove("client_email"))
            )),
            Err(CredentialError::ServiceAccount(_))
        ));
        assert!(matches!(
            account(|account| account["private_key"] = "not a key".into()),
            Err(CredentialError::Key(_))
        ));
        assert!(matches!(
            apns_credentials(b"not a key").map(drop),
            Err(CredentialError::Key(_))
        ));
        let rsa = account_key();
        for pem in [&b"not a key"[..], rsa.as_bytes()] {
            assert!(matches!(
                VapidCredentials::new(pem, "mailto:push@connetto.test").map(drop),
                Err(CredentialError::Key(_))
            ));
        }
        let fcm = FcmCredentials::from_service_account(FCM_ACCOUNT).expect("the fixture account");
        let apns = apns_credentials(&p256_pem()).expect("a P-256 key");
        for origin in ["not a URI", "/a/relative/path", ""] {
            assert!(matches!(
                fcm.clone().with_endpoint(origin).map(drop),
                Err(CredentialError::Endpoint(_))
            ));
            assert!(matches!(
                apns.clone().with_endpoint(origin).map(drop),
                Err(CredentialError::Endpoint(_))
            ));
            assert!(matches!(
                WnsCredentials::new("tenant", "client", "secret")
                    .with_token_endpoint(origin)
                    .map(drop),
                Err(CredentialError::Endpoint(_))
            ));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn closing_stops_a_pending_retry() {
        let http = provider(|_| Ok(answer(503, &[("retry-after", "60")], "")));
        let store = FakeStore::with(session(1), live(&web_push_token("a", None), true));
        let waker = waker(&config(), store, Arc::clone(&http));
        assert_eq!(waker.wake(session(1)).await.expect("read"), Wake::Queued);
        tokio::time::sleep(Duration::from_secs(1)).await;
        waker.close();
        tokio::time::sleep(Duration::from_hours(1)).await;
        assert_eq!(http.pushes().len(), 1);
    }
}
