//! The one assembly path for the connetto server.
//!
//! [`ServerBuilder`] holds the named collaborators a deployment hands over,
//! [`ServerBuilder::build`] assembles them and returns the unbound
//! [`ServerParts`], and [`ServerParts::serve`] owns the serving lifecycle
//! until the shutdown signal or a terminal change-stream outcome, which
//! [`ServerBuilder::serve`] runs right after the build. The library
//! never calls `std::process::exit`, installs no signal handlers, and
//! initializes no logging.
//!
//! The sync route answers at [`SYNC_PATH`] on the same listener
//! the login endpoints and file routes answer on.

mod content;
mod ws;

use std::fmt;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::{Duration, SystemTime};

use axum::Router;
use futures_util::FutureExt as _;
use thiserror::Error;
use tokio::net::TcpListener;
use tower_http::cors::{AllowCredentials, AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};

use crate::audit::{AccountEventStore, MintedKey, SyncOp, SyncStore, pg_audit_hook, pg_sync_hook};
use crate::auth::{Authorization, WatcherContext};
use crate::capability::{BindingSettings, CallerBinding};

use crate::bots::{ConnettoBotSchema, InstalledApp, pg_bot_registry};
use crate::defaults::ConnettoDefaults;
use crate::device_cert::{Device, DeviceCertConfig, DeviceEnrolment, EnrolmentError, StatusList};
use crate::manager_builder::ManagerBuilder;
use crate::materializer::Materializer;
use crate::oplog::{OplogConfig, PgOplog};
use crate::portability::{
    DataRequestError, DataRequester, DownloadReceipt, PersonEnded, PortabilityError,
    PortabilityList, PortabilityState, ReaderCheckError, ValidatedList, reader_in_recovery,
};
use crate::reserve::{ReaderGate, ReaderReserve};
use crate::rules::{Rules, SetupError};
use crate::schema::ConnettoSchema;
use crate::session::{
    ReconnectEvent, ReconnectPolicy, ResumePoint, SessionConfig, SessionError, SessionManager,
    StreamCheck, StreamCheckError,
};
use crate::throttle::{ThrottleConfig, Tier};
use crate::writer_schema;
use connetto_core::auth::{AuthContext, KindRoles, Principal, Subject};
use connetto_core::device_cert::KeyId;
use connetto_core::messages::{ContentVerb, FatalErrorReason};
use connetto_core::traits::{ContentTicketSigner, HandshakeAuthority};
use diesel_async::AsyncConnection as _;
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::bb8::Pool;
use sql_traits::prelude::DatabaseLike as _;
use subql::backend::Pg18;
use subql::visibility::PolicyReach as _;
use subql::{PgDieselDatabase, PgStreamingConfig};
use tokio::io::AsyncWrite;

use crate::{
    AbuseConfig, Artifact, AuthConfig, AuthHooks, AuthService, AuthStoreError, BanError, BanFuture,
    BannedSessions, CallerMappings, CommittedNotice, CookieSameSite, DbAuthStore, DefaultAuthHooks,
    EndCause, GenericOidcProvider, IdentityProvider, LivenessError, OidcProviderConfig,
    PgReadConnector, PgSnapshotSource, PgWriteTarget, ProviderRegistry, RedirectPolicy,
    RequestGuard, RuntimeWritableCatalog, SessionId, SessionRecord, TokenAuthority,
    VerifiedSession, auth_router, is_loopback_host, pg_ban_store, pg_write_target, preflight,
};

/// The path the sync route answers on.
pub const SYNC_PATH: &str = ws::SYNC_PATH;

/// How long a shutdown waits for the live sessions to flush their close frame
/// and tear down before returning anyway.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);
/// The writer sweep's cadence (R75 decision 5).
pub const WRITER_SWEEP_CADENCE: Duration = Duration::from_secs(60);

/// The file-serving half of the assembled server.
pub use content::{ContentBuildError, ContentSettings, StoreSpec};

/// The Postgres pool every assembled server owns.
type PgPool = Pool<AsyncPgConnection>;

/// The change-path executor the assembled server serves through.
type ServerAuth = Authorization;

/// The concrete session manager the assembled server runs over the
/// deployment's schema `D`.
pub type ServerManager<D = ConnettoDefaults> =
    SessionManager<PgSnapshotSource, ServerAuth, D, PgReadConnector, PgOplog, ContentSigner>;

/// The content ticket signer the built server mints with.
pub enum ContentSigner {
    /// The deployment serves no files.
    None,
    /// The file server's signer, boxed so the variant stays small.
    #[cfg(feature = "content")]
    Files(Box<connetto_file_server::TicketSigner>),
}

/// Why one mint through [`ContentSigner`] failed.
#[derive(Debug, Error)]
pub enum ContentSignerError {
    /// The deployment serves no files.
    #[error("this deployment serves no files")]
    NotConfigured,
    /// The file server's signer refused.
    #[cfg(feature = "content")]
    #[error(transparent)]
    Ticket(#[from] connetto_file_server::ticket::TicketError),
}

impl ContentTicketSigner for ContentSigner {
    type Error = ContentSignerError;

    #[cfg_attr(
        not(feature = "content"),
        expect(
            clippy::unused_async_trait_impl,
            reason = "only the file server's signer awaits"
        )
    )]
    async fn mint(
        &self,
        caller: &connetto_core::auth::ContentCaller,
        file_id: [u8; 32],
        verb: ContentVerb,
        carry: Option<&connetto_core::auth::ContentCarry>,
    ) -> Result<String, Self::Error> {
        // The no-content build has no file arm, so keep the parameters used.
        let _ = (caller, file_id, verb, carry);
        match self {
            Self::None => Err(ContentSignerError::NotConfigured),
            #[cfg(feature = "content")]
            Self::Files(signer) => {
                ContentTicketSigner::mint(signer.as_ref(), caller, file_id, verb, carry)
                    .await
                    .map_err(ContentSignerError::Ticket)
            }
        }
    }
}

/// Why a Postgres connection pool could not be built.
#[derive(Debug, Error)]
#[error("building the Postgres pool at {url}: {source}")]
pub struct PoolError {
    /// The conninfo the pool tried to open against, its password redacted.
    pub url: String,
    /// The pool builder's own error.
    #[source]
    pub source: diesel_async::pooled_connection::PoolError,
}

/// The conninfo for the error text and the `Debug` line, its password made
/// unreadable in a URL's userinfo or query string and in a key-value conninfo.
fn redact_password(conninfo: &str) -> String {
    if conninfo.contains("://") {
        redact_query_password(&redact_userinfo(conninfo))
    } else {
        redact_key_value_password(conninfo)
    }
}

/// A URL with the password in its userinfo replaced.
fn redact_userinfo(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_owned();
    };
    let userinfo_start = scheme_end + "://".len();
    let authority_end = url[userinfo_start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |end| userinfo_start + end);
    let Some(at) = url[userinfo_start..authority_end].rfind('@') else {
        return url.to_owned();
    };
    let at = userinfo_start + at;
    match url[userinfo_start..at].find(':') {
        Some(colon) => {
            let mut redacted = url.to_owned();
            redacted.replace_range(userinfo_start + colon + 1..at, "****");
            redacted
        }
        None => url.to_owned(),
    }
}

/// A URL with the value of a `password` query parameter replaced.
fn redact_query_password(url: &str) -> String {
    let Some(query_start) = url.find('?') else {
        return url.to_owned();
    };
    let (base, query) = url.split_at(query_start + 1);
    let query = query
        .split('&')
        .map(|pair| match pair.split_once('=') {
            Some((key, _)) if key.eq_ignore_ascii_case("password") => format!("{key}=****"),
            _ => pair.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("&");
    format!("{base}{query}")
}

/// A key-value conninfo with the value of its `password` key replaced,
/// quoted or not, with libpq's backslash escapes honoured.
fn redact_key_value_password(conninfo: &str) -> String {
    let mut redacted = String::with_capacity(conninfo.len());
    let mut rest = conninfo;
    while let Some(start) = rest.find("password") {
        let (before, from_key) = rest.split_at(start);
        redacted.push_str(before);
        let after_key = from_key["password".len()..].trim_start();
        let Some(value) = after_key.strip_prefix('=') else {
            redacted.push_str("password");
            rest = &from_key["password".len()..];
            continue;
        };
        let value = value.trim_start();
        redacted.push_str("password=****");
        rest = &value[key_value_end(value)..];
    }
    redacted.push_str(rest);
    redacted
}

/// The byte length of the key-value conninfo value `value` opens with.
fn key_value_end(value: &str) -> usize {
    let quoted = value.starts_with('\'');
    let mut chars = value.char_indices().skip(usize::from(quoted));
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '\'' if quoted => return at + 1,
            c if !quoted && c.is_whitespace() => return at,
            _ => {}
        }
    }
    value.len()
}

async fn build_pool(url: &str, size: u32) -> Result<PgPool, PoolError> {
    build_pool_with_instrumentation(url, size, false).await
}

#[derive(Debug)]
struct AuthorizationInstrumentation;

impl diesel::connection::Instrumentation for AuthorizationInstrumentation {
    fn on_connection_event(&mut self, event: diesel::connection::InstrumentationEvent<'_>) {
        if matches!(
            event,
            diesel::connection::InstrumentationEvent::BeginTransaction { .. }
        ) {
            crate::counters::add(&crate::counters::AUTHORIZATION_CALLS, 1);
        }
    }
}

/// Counts each transaction a pooled connection begins into [`AUTHORIZATION_CALLS`](crate::counters::AUTHORIZATION_CALLS), for the pool the policy judges on.
#[derive(Debug)]
pub struct AuthorizationConnections;

impl bb8::CustomizeConnection<AsyncPgConnection, diesel_async::pooled_connection::PoolError>
    for AuthorizationConnections
{
    fn on_acquire<'connection>(
        &'connection self,
        connection: &'connection mut AsyncPgConnection,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<(), diesel_async::pooled_connection::PoolError>>
                + Send
                + 'connection,
        >,
    > {
        connection.set_instrumentation(AuthorizationInstrumentation);
        Box::pin(async { Ok(()) })
    }
}

async fn build_pool_with_instrumentation(
    url: &str,
    size: u32,
    instrument: bool,
) -> Result<PgPool, PoolError> {
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url.to_owned());
    let mut builder = Pool::builder().max_size(size);
    if instrument {
        builder = builder.connection_customizer(Box::new(AuthorizationConnections));
    }
    builder.build(manager).await.map_err(|source| PoolError {
        url: redact_password(url),
        source,
    })
}

/// The two database roles the server runs over.
#[derive(Clone)]
pub struct Database {
    owner_url: String,
    reader_url: String,
}

impl fmt::Debug for Database {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Database")
            .field("owner_url", &redact_password(&self.owner_url))
            .field("reader_url", &redact_password(&self.reader_url))
            .finish()
    }
}

impl Database {
    /// Name the two roles, the owner for connetto's bookkeeping and the
    /// non-superuser reader subject to row-level security for everything a
    /// caller touches.
    #[must_use]
    pub fn new(owner_url: impl Into<String>, reader_url: impl Into<String>) -> Self {
        Self {
            owner_url: owner_url.into(),
            reader_url: reader_url.into(),
        }
    }
}

/// The persisted JWT keypair, both halves PKCS8 PEM Ed25519.
#[derive(Clone)]
pub struct TokenKeys {
    private: Vec<u8>,
    public: Vec<u8>,
}

impl fmt::Debug for TokenKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenKeys")
            .field("private", &"present")
            .field("public", &"present")
            .finish()
    }
}

impl TokenKeys {
    /// Hold the private and public halves as read from the deployment's key
    /// files.
    #[must_use]
    pub fn from_pem(private: impl Into<Vec<u8>>, public: impl Into<Vec<u8>>) -> Self {
        Self {
            private: private.into(),
            public: public.into(),
        }
    }
}

/// An identity provider the login endpoints serve.
#[derive(Clone, Debug)]
pub enum OidcProvider {
    /// Google's fixed issuer.
    Google(OidcProviderConfig),
    /// Microsoft's fixed issuer.
    Microsoft(OidcProviderConfig),
    /// A deployment's own issuer, discovered from the config's.
    Generic(OidcProviderConfig),
}

impl OidcProvider {
    /// The configured name the login endpoints select this provider by.
    fn name(&self) -> &str {
        match self {
            Self::Google(config) | Self::Microsoft(config) | Self::Generic(config) => config.name(),
        }
    }

    /// Whether the provider this discovers verifies tokens from `issuer`.
    fn claims_issuer(&self, issuer: &str) -> bool {
        match self {
            Self::Google(_) => crate::authn::provider_oidc::google_claims_issuer(issuer),
            Self::Microsoft(_) => crate::authn::provider_oidc::microsoft_claims_issuer(issuer),
            Self::Generic(config) => config.claims_issuer(issuer),
        }
    }
}

/// Why [`ServerBuilder::build`] refused to assemble the server.
#[derive(Debug, Error)]
pub enum BuildError {
    /// A Postgres connection pool could not be built.
    #[error(transparent)]
    Pool(#[from] PoolError),
    /// The served catalog could not be read from the live database.
    #[error(transparent)]
    Served(#[from] crate::served::ServedCatalogError),
    /// A deployment artifact the server needs is absent.
    #[error(transparent)]
    Preflight(#[from] crate::preflight::PreflightError),
    /// The schema major's reconnect log could not be provisioned.
    #[error(transparent)]
    Oplog(#[from] crate::oplog::PgOplogError),
    /// The translation artifact holds no catalog this build reads.
    #[error(transparent)]
    Artifact(#[from] connetto_translate::ArtifactError),
    /// The live database lacks a table the translation artifact declares.
    #[error("the live database lacks the table {table} the translation artifact declares")]
    CatalogMismatch {
        /// The table's stored name.
        table: String,
    },
    /// The translation step ran on another PostgreSQL major than the live
    /// server's.
    #[error(
        "the translation artifact comes from PostgreSQL {artifact} and the live server is PostgreSQL {live}, so run the translation step on PostgreSQL {live}"
    )]
    ServerMismatch {
        /// The major the step ran on.
        artifact: u32,
        /// The live server's major.
        live: u32,
    },
    /// The live database lacks an extension the translation step had, or
    /// holds another version of it.
    #[error(
        "the translation artifact comes from a database with the extension {name} {artifact}, and the live database has {}",
        live.as_deref().unwrap_or("none")
    )]
    ExtensionMismatch {
        /// The extension's name.
        name: String,
        /// The version the step had.
        artifact: String,
        /// The live version, absent when the extension is not installed.
        live: Option<String>,
    },
    /// The device certificate settings cannot issue.
    #[error("device identity: {0}")]
    DeviceIdentity(#[source] crate::device_cert::ConfigError),
    /// The push senders' HTTP clients could not start.
    #[error("starting the push senders: {0}")]
    PushClient(#[source] reqwest::Error),
    /// The JWT keypair failed to load.
    #[error("loading the JWT keypair: {0}")]
    TokenKeys(#[source] crate::authn::token::TokenError),
    /// An identity provider could not be configured.
    #[error("configuring the identity providers: {0}")]
    Providers(String),
    /// No identity provider is configured, so no client can log in.
    #[error("no identity providers configured, so no client can log in")]
    NoProviders,
    /// Two identity providers share a name, so a login could not tell which
    /// one it asked for.
    #[error("two identity providers are named {name:?}")]
    DuplicateProvider {
        /// The name both providers carry.
        name: String,
    },
    /// A provider the deployment built names an issuer an OIDC provider
    /// verifies or an earlier built provider names, so its users would share
    /// that provider's identities.
    #[error("the identity provider {name:?} names the issuer {issuer:?} another provider verifies")]
    ClaimedIssuer {
        /// The provider the deployment built.
        name: String,
        /// The issuer it names.
        issuer: String,
    },
    /// A pool named no connections, which the pool builder panics on.
    #[error("the {what} is zero, and a pool needs at least one connection")]
    PoolSizeZero {
        /// Which pool named no connections.
        what: String,
    },
    /// A reader reserve that overruns the pool it reserves.
    #[error("the reader reserve of {reserved} connections overruns the reader pool's {total}")]
    ReserveOverTotal {
        /// How many connections the reserve holds back.
        reserved: u32,
        /// The reader pool the reserve is expressed against.
        total: u32,
    },
    /// The authorization rules could not be built.
    #[error(transparent)]
    Authorization(#[from] SetupError),
    /// The snapshot source failed to build.
    #[error(transparent)]
    Snapshot(#[from] crate::snapshot::SnapshotError),
    /// The materializer failed to build.
    #[error(transparent)]
    Materializer(#[from] crate::materializer::MaterializerError),
    /// The artifact's documents did not parse.
    #[error(transparent)]
    Schema(#[from] connetto_translate::SchemaError),
    /// A registered download query was refused.
    #[error("download query {name:?} refused")]
    Portability {
        /// The query's description.
        name: String,
        /// Why it was refused.
        #[source]
        source: PortabilityError,
    },
    /// The client replica schema the download writes its archive in does
    /// not apply.
    #[error("the download's archive schema does not apply")]
    PortabilityReplica(#[source] PortabilityError),
    /// An owner download query is registered while the reader is a hot
    /// standby, whose snapshot the owner role on the primary cannot import
    /// (R61 decision 12).
    #[error("an owner download query needs the reader on the primary, and it is a standby")]
    OwnerReadStandby,
    /// The reader's recovery state could not be read.
    #[error("the reader's recovery state could not be read")]
    ReaderRecovery(#[source] ReaderCheckError),
    /// The database's cluster and the slot could not be settled before
    /// serving.
    #[error(transparent)]
    Settle(#[from] SettleError),
    /// The change feed could not be checked before serving.
    #[error(transparent)]
    StreamCheck(#[from] StreamCheckError),
    /// The boot database rules could not be read.
    #[error(transparent)]
    LiveRules(#[from] crate::drift::GuardConnectError),
    /// The boot authorization generation could not be installed.
    #[error(transparent)]
    FollowRules(#[from] SessionError),
    /// The file half refused to build.
    #[error(transparent)]
    Content(#[from] ContentBuildError),
}

/// Why settling the cluster and the slot refused.
#[derive(Debug, Error)]
pub enum SettleError {
    /// The recorded cluster could not be read or written.
    #[error(transparent)]
    Epoch(#[from] crate::epoch::EpochError),
    /// Every session could not be revoked after a restore.
    #[error(transparent)]
    Revoke(#[from] crate::authn::service::AuthError),
    /// The reconnect log could not be trimmed past a gap.
    #[error(transparent)]
    Reconcile(#[from] SessionError),
}

/// Why reconnecting the change stream could not open a source.
#[derive(Debug, Error)]
pub enum StreamConnectError {
    /// The change feed could not be checked.
    #[error(transparent)]
    Check(#[from] StreamCheckError),
    /// The cluster and slot could not be settled.
    #[error(transparent)]
    Settle(#[from] SettleError),
    /// The guarded CDC stream would not open.
    #[error(transparent)]
    Guard(#[from] crate::drift::GuardConnectError),
    /// The live rules could not be followed before streaming.
    #[error("following live rules: {0}")]
    Rules(#[source] SessionError),
    /// The refusals an earlier process persisted could not be settled.
    #[error("settling earlier refusals: {0}")]
    Refusals(#[source] SessionError),
    /// The durable engine could not be settled before streaming (R101).
    #[error("settling the durable engine: {0}")]
    Durable(#[source] SessionError),
}

/// Why [`ServerParts::serve`] or [`ServerBuilder::serve`] stopped.
#[derive(Debug, Error)]
pub enum ServeError {
    /// Building the server refused.
    #[error(transparent)]
    Build(#[from] BuildError),
    /// The stream cannot be served, because a row's previous version or its authorization answer cannot be had.
    #[error("the change stream is unusable: {0}")]
    ChangeStreamUnusable(String),
    /// The stream gave up reconnecting, or its source ended.
    #[error("the change stream stopped: {0}")]
    ChangeStreamStopped(String),
    /// The HTTP listener failed.
    #[error("the HTTP server failed: {0}")]
    Http(#[source] std::io::Error),
    /// A spawned half of the server failed to join.
    #[error("the server task failed: {0}")]
    Task(String),
}

/// The assembled server, unbound.
pub struct ServerParts<D = ConnettoDefaults>
where
    D: ConnettoSchema,
{
    /// The merged router, sync route and HTTP routes.
    pub router: Router,
    /// The sync route alone, for a deployment that serves WebSocket traffic
    /// from a dedicated host.
    pub sync_routes: Router,
    /// The HTTP routes alone, login endpoints and file routes under the CORS
    /// layer.
    pub http_routes: Router,
    /// The change stream. Serve it, for example with `tokio::spawn`, and it
    /// ends with a [`ServeError`] when delivery can no longer be live.
    pub change_stream: ChangeStream,
    /// The shutdown handle.
    pub handle: ServerHandle<D>,
}

/// The change-stream future the parts hand over.
pub type ChangeStream = Pin<Box<dyn Future<Output = Result<(), ServeError>> + Send>>;

/// One background loop the build started, the slot-lag watcher and the
/// content sweep, shared by the handle's clones and stopped by the last one.
#[derive(Clone)]
struct BackgroundTask {
    task: Arc<AbortOnDrop>,
}

type TaskCompletion = futures_util::future::Shared<
    futures_util::future::Map<tokio::task::JoinHandle<()>, fn(Result<(), tokio::task::JoinError>)>,
>;

/// Completion of the server's background loops, independent of their owners.
#[derive(Clone, Default)]
pub struct BackgroundCompletion {
    lag_watch: Option<TaskCompletion>,
    sweep: Option<TaskCompletion>,
    status: Option<TaskCompletion>,
    writer_sweep: Option<TaskCompletion>,
}

impl BackgroundCompletion {
    /// Wait until all observed tasks and their resources have been dropped.
    pub async fn wait(&self) {
        for completion in [
            &self.lag_watch,
            &self.sweep,
            &self.status,
            &self.writer_sweep,
        ]
        .into_iter()
        .flatten()
        {
            completion.clone().await;
        }
    }
}

/// The spawned loop, aborted when the last clone sharing it is dropped.
struct AbortOnDrop {
    abort: tokio::task::AbortHandle,
    completion: TaskCompletion,
}

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

impl BackgroundTask {
    /// Own one spawned loop, so its stop follows the handle's clones.
    fn new(task: tokio::task::JoinHandle<()>) -> Self {
        let abort = task.abort_handle();
        let completion = task
            .map(drop as fn(Result<(), tokio::task::JoinError>))
            .shared();
        Self {
            task: Arc::new(AbortOnDrop { abort, completion }),
        }
    }

    /// Stop the loop now, idempotent, so an explicit stop and the last drop compose.
    fn stop(&self) {
        self.task.abort.abort();
    }

    /// Observe termination without retaining ownership of the running loop.
    fn completion(&self) -> TaskCompletion {
        self.task.completion.clone()
    }
}

/// The ticker a sweep loop runs on. A pass slower than the cadence delays the
/// next pass by the missed time, so a slow database draws one delayed pass
/// rather than a burst of the passes it skipped (chapter 21, class C).
fn sweep_interval(cadence: Duration) -> tokio::time::Interval {
    let mut ticker = tokio::time::interval(cadence);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker
}

/// Spawn the writer sweep (R75 decision 5), the loop that prunes the settled
/// rows of every device writer whose enrolment has been revoked or has gone
/// absent, at the fixed cadence, the first pass at once.
fn spawn_writer_sweep<D: ConnettoSchema>(manager: Arc<ServerManager<D>>) -> BackgroundTask {
    BackgroundTask::new(tokio::spawn(async move {
        let mut ticker = sweep_interval(WRITER_SWEEP_CADENCE);
        // The first tick completes at once, so the first pass does not wait
        // a full cadence.
        ticker.tick().await;
        loop {
            match manager.sweep_writer_rows().await {
                Ok(0) => {}
                Ok(pruned) => {
                    tracing::info!(pruned, "the writer sweep pruned dead device writers");
                }
                Err(err) => {
                    tracing::warn!(error = %err, "the writer sweep failed, the next pass retries");
                }
            }
            ticker.tick().await;
        }
    }))
}

/// The running half of a built server: its shutdown, and the session
/// surfaces an application calls from its own handlers (R105).
pub struct ServerHandle<D = ConnettoDefaults>
where
    D: ConnettoSchema,
{
    manager: Arc<ServerManager<D>>,
    service: Arc<AuthService<D>>,
    pool: PgPool,
    lag_watch: Option<BackgroundTask>,
    sweep: Option<BackgroundTask>,
    status: Option<BackgroundTask>,
    writer_sweep: BackgroundTask,
    /// The push senders, absent when push is off.
    push: Option<crate::PushWaker>,
    /// The registered download, absent when none is registered.
    portability: Option<Arc<PortabilityState>>,
}

impl<D> Clone for ServerHandle<D>
where
    D: ConnettoSchema,
{
    fn clone(&self) -> Self {
        Self {
            manager: Arc::clone(&self.manager),
            service: Arc::clone(&self.service),
            pool: self.pool.clone(),
            lag_watch: self.lag_watch.clone(),
            sweep: self.sweep.clone(),
            status: self.status.clone(),
            writer_sweep: self.writer_sweep.clone(),
            push: self.push.clone(),
            portability: self.portability.clone(),
        }
    }
}

/// One place a person is signed in: a live session, with the device that
/// enrolled its key during it when one did.
#[derive(Debug, Clone)]
pub struct SignedInPlace {
    /// How the session began and when it last refreshed.
    pub session: SessionRecord,
    /// The device whose key last enrolled or renewed during the session,
    /// absent for a browser and for a device that never enrolled.
    pub device: Option<Device>,
}

/// What ending sessions answers: the sessions it ended and what they left
/// behind, for the person to withdraw (R105 decision 5).
#[derive(Debug, Clone)]
pub struct Ended {
    /// The sessions it ended, none when nothing ended.
    pub sessions: Vec<SessionId>,
    /// The share links those sessions minted.
    pub share_keys: Vec<MintedKey>,
    /// Every installation of an organization the person administers, since
    /// an installation records no session. The person removes one they did
    /// not make by deleting its row.
    pub installations: Vec<InstalledApp>,
}

impl Ended {
    /// The answer when no session ended.
    const fn nothing() -> Self {
        Self {
            sessions: Vec::new(),
            share_keys: Vec::new(),
            installations: Vec::new(),
        }
    }
}

/// One writer a session wrote as (R105 decision 6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionWrites {
    /// The writer's server-issued number.
    pub writer: u64,
    /// The device key the writer is, absent for a number writer.
    pub device: Option<KeyId>,
    /// Whether the writer has retired.
    pub retired: bool,
    /// The sequences the session settled under the writer, absent when it
    /// settled none.
    pub seqs: Option<RangeInclusive<u64>>,
}

/// Why a session surface could not answer.
#[derive(Debug, thiserror::Error)]
pub enum SessionsError {
    /// The auth store failed.
    #[error(transparent)]
    Auth(#[from] crate::AuthError),
    /// The enrolment table could not be read.
    #[error(transparent)]
    Devices(#[from] crate::device_cert::EnrolmentError),
    /// A device's key could not be revoked.
    #[error(transparent)]
    Revoke(#[from] crate::device_cert::RevokeError),
    /// What the ended sessions left behind could not be read.
    #[error("reading what the ended sessions left behind: {0}")]
    LeftBehind(String),
    /// The writer tables could not be read.
    #[error("reading the writers a session wrote as: {0}")]
    Writers(String),
}

impl SessionsError {
    /// The error of a transaction joining the auth store and the enrolment
    /// table, the auth store's own when it or a hook failed.
    fn of_transaction(err: EnrolmentError) -> Self {
        match err {
            EnrolmentError::Auth(err) => Self::Auth(err.into()),
            other => Self::Devices(other),
        }
    }
}

impl<D> ServerHandle<D>
where
    D: ConnettoSchema,
{
    /// Subscribe before writing to observe recorded and acknowledged commits through [`SessionManager::ingested_commits`].
    pub fn ingested_commits(&self) -> tokio::sync::broadcast::Receiver<subql::PgCommit> {
        self.manager.ingested_commits()
    }

    /// Observe background-loop termination without keeping the server running.
    pub fn background_completion(&self) -> BackgroundCompletion {
        BackgroundCompletion {
            lag_watch: self.lag_watch.as_ref().map(BackgroundTask::completion),
            sweep: self.sweep.as_ref().map(BackgroundTask::completion),
            status: self.status.as_ref().map(BackgroundTask::completion),
            writer_sweep: Some(self.writer_sweep.completion()),
        }
    }

    /// Stop the background loops the build started, close every live session
    /// with `ServerShuttingDown` and wait up to [`SHUTDOWN_GRACE`] for their
    /// own close, so the close frame is delivered rather than raced. Returns
    /// how many were told.
    pub async fn shutdown(&self) -> usize {
        if let Some(watch) = &self.lag_watch {
            watch.stop();
        }
        if let Some(sweep) = &self.sweep {
            sweep.stop();
        }
        self.writer_sweep.stop();
        self.manager.close_wakes();
        if let Some(push) = &self.push {
            push.close();
        }
        if let Some(status) = &self.status {
            status.stop();
        }
        let told = self.manager.shutdown().await;
        await_sessions_drained(&self.manager).await;
        self.background_completion().wait().await;
        told
    }

    /// The push senders, absent unless [`ServerBuilder::push`] turned push on.
    #[must_use]
    pub fn push_waker(&self) -> Option<&crate::PushWaker> {
        self.push.as_ref()
    }

    /// How many sessions are live right now.
    pub async fn live_connections(&self) -> usize {
        self.manager.live_connections().await
    }

    /// The person and session a login access token names, once its
    /// signature verifies, its session is live and its identity is not
    /// banned, the check the sync handshake makes, so a handler refuses an
    /// ended session at once (R105 decisions 7 and 8).
    ///
    /// # Errors
    ///
    /// [`LivenessError::Refused`] for anything but a valid login access
    /// token, [`LivenessError::Revoked`] when its session ended,
    /// [`LivenessError::Banned`] when its identity is banned, and
    /// [`LivenessError::Store`] or [`LivenessError::BanList`] when the store
    /// or the ban list cannot answer.
    pub async fn verify_live(&self, access_token: &str) -> Result<VerifiedSession, LivenessError> {
        self.service.verify_live(access_token).await
    }

    /// Every place `user` is signed in, oldest first, each a live session
    /// showing the device that enrolled during it (R105 decision 4).
    ///
    /// # Errors
    ///
    /// [`SessionsError`] when the auth store or the enrolment table fails.
    pub async fn signed_in_places(
        &self,
        user: &rosetta_uuid::Uuid,
    ) -> Result<Vec<SignedInPlace>, SessionsError> {
        let devices = self.live_devices_of(user).await?;
        Ok(self
            .service
            .sessions_of(user)
            .await?
            .into_iter()
            .map(|session| SignedInPlace {
                device: devices
                    .iter()
                    .find(|device| device.session == session.session_id)
                    .cloned(),
                session,
            })
            .collect())
    }

    /// End `user`'s session `session`, recording `ended_by_owner`, and answer
    /// what it left behind. Every device key enrolled during it is revoked in
    /// the same transaction, and each such device is closed with
    /// `DeviceRevoked`. A session that is not `user`'s or not live ends
    /// nothing, and the answer is empty.
    ///
    /// # Errors
    ///
    /// [`SessionsError`] when the auth store, the application's hooks, the
    /// enrolment table, the issuer or the audit and registry tables fail.
    pub async fn end_session(
        &self,
        user: &rosetta_uuid::Uuid,
        session: SessionId,
    ) -> Result<Ended, SessionsError> {
        let Some(enrolment) = self.manager.device_enrolment() else {
            let ended = if self.service.end_session(user, session).await? {
                vec![session]
            } else {
                Vec::new()
            };
            return self.left_behind(user, ended).await;
        };
        let store = self.service.store();
        let mut conn = store.pool().get().await.map_err(EnrolmentError::Pool)?;
        let (ended, keys) = conn
            .transaction::<_, EnrolmentError, _>(async move |transaction| {
                if !store
                    .end_owned_in(transaction, user, session, EndCause::EndedByOwner)
                    .await?
                {
                    return Ok((false, Vec::new()));
                }
                let keys = enrolment
                    .revoke_keys_in(transaction, user, Some(session))
                    .await?;
                Ok((true, keys))
            })
            .await
            .map_err(SessionsError::of_transaction)?;
        if !ended {
            return Ok(Ended::nothing());
        }
        let announced = self.announce_keys(enrolment, user, &keys).await;
        self.service
            .ended_elsewhere(user, &[session], EndCause::EndedByOwner);
        announced?;
        self.left_behind(user, vec![session]).await
    }

    /// End every session of `user`, recording `ended_all`, and answer what
    /// they left behind. No device key is revoked, so a sign-out everywhere
    /// wipes no device.
    ///
    /// # Errors
    ///
    /// [`SessionsError`] when the auth store or the audit and registry
    /// tables fail.
    pub async fn end_all_sessions(
        &self,
        user: &rosetta_uuid::Uuid,
    ) -> Result<Ended, SessionsError> {
        let ended = self.service.end_sessions(user, None).await?;
        self.left_behind(user, ended).await
    }

    /// End every session of `user` but `current`, recording `ended_others`,
    /// and answer what they left behind. No device key is revoked.
    ///
    /// # Errors
    ///
    /// [`SessionsError`] when the auth store or the audit and registry
    /// tables fail.
    pub async fn end_other_sessions(
        &self,
        user: &rosetta_uuid::Uuid,
        current: SessionId,
    ) -> Result<Ended, SessionsError> {
        let ended = self.service.end_sessions(user, Some(current)).await?;
        self.left_behind(user, ended).await
    }

    /// Every writer `session` wrote as, each with the sequences it settled
    /// under that writer, so the application finds the rows one login wrote
    /// among another's on the same writer and decides what undoing means
    /// (R105 decision 6). A session's sequences on a writer run from its
    /// first bind to just before the next session's bind of that writer, or
    /// to the writer's frontier. A deployment stamping its rows with the
    /// writer and sequence a write binds finds them by that range. Empty
    /// when the session bound no writer.
    ///
    /// # Errors
    ///
    /// [`SessionsError::Writers`] when the writer tables cannot be read.
    pub async fn writes_of(&self, session: SessionId) -> Result<Vec<SessionWrites>, SessionsError> {
        let failed = |err: &dyn fmt::Display| SessionsError::Writers(err.to_string());
        let mut conn = self.pool.get().await.map_err(|err| failed(&err))?;
        let binds = conn
            .transaction(async move |connection| {
                crate::capability::act_as(connection, crate::capability::ServiceRole::Sync).await?;
                writer_schema::binds_of(connection, session.as_uuid()).await
            })
            .await
            .map_err(|err| failed(&err))?;
        Ok(binds
            .iter()
            .filter(|bind| bind.session_id == *session.as_uuid())
            .map(|own| {
                let next = binds
                    .iter()
                    .filter(|other| {
                        other.writer.writer == own.writer.writer
                            && other.session_id != own.session_id
                            && other.bound_at > own.bound_at
                    })
                    .map(|other| other.first_seq)
                    .min();
                let last = next.map_or(own.writer.frontier, |first| first - 1);
                SessionWrites {
                    writer: u64::try_from(own.writer.writer).unwrap_or(0),
                    device: own
                        .writer
                        .device_key
                        .as_deref()
                        .and_then(|key| <[u8; 32]>::try_from(key).ok())
                        .map(KeyId::from_bytes),
                    retired: own.writer.retired_at.is_some(),
                    seqs: (last >= own.first_seq)
                        .then(|| {
                            Some(u64::try_from(own.first_seq).ok()?..=u64::try_from(last).ok()?)
                        })
                        .flatten(),
                }
            })
            .collect())
    }

    /// The share keys `sessions` minted and every installation `user` owns,
    /// nothing when no session ended.
    async fn left_behind(
        &self,
        user: &rosetta_uuid::Uuid,
        sessions: Vec<SessionId>,
    ) -> Result<Ended, SessionsError> {
        if sessions.is_empty() {
            return Ok(Ended::nothing());
        }
        let failed = |err: &dyn fmt::Display| SessionsError::LeftBehind(err.to_string());
        let mut conn = self.pool.get().await.map_err(|err| failed(&err))?;
        let share_keys = AccountEventStore::minted_by(&self.pool, &sessions)
            .await
            .map_err(|err| failed(&err))?;
        let mut person = Principal::unidentified(sessions[0]);
        person
            .accept(Subject::Identity(VerifiedSession {
                context: Some(AuthContext::new(*user)),
                acting_app: None,
                session_id: sessions[0],
                bot_list: None,
                verified_email: None,
            }))
            .expect("an unidentified principal takes one identity");
        // Core's policies read core's settings and roles, whatever the
        // deployment renames.
        let binding = CallerBinding::of(
            &person,
            &BindingSettings::default().with_kind_roles(KindRoles::defaults().clone()),
        );
        let installations = conn
            .transaction(async move |conn| {
                binding.apply(conn).await?;
                <D::Bots as ConnettoBotSchema>::installations_of(conn).await
            })
            .await
            .map_err(|err: diesel::result::Error| failed(&err))?;
        Ok(Ended {
            sessions,
            share_keys,
            installations,
        })
    }

    /// `user`'s devices whose keys are not revoked, none when no enrolment is
    /// installed.
    async fn live_devices_of(
        &self,
        user: &rosetta_uuid::Uuid,
    ) -> Result<Vec<Device>, SessionsError> {
        let Some(enrolment) = self.manager.device_enrolment() else {
            return Ok(Vec::new());
        };
        let mut devices = enrolment.enrolled(user).await?;
        devices.retain(|device| device.revoked_at.is_none());
        Ok(devices)
    }

    /// Publish the list naming `keys` of `user`, revoked in a committed
    /// transaction, close each one's device with `DeviceRevoked` and tell
    /// [`committed`](crate::AuthHooks::committed) of each.
    async fn announce_keys(
        &self,
        enrolment: &DeviceEnrolment<D>,
        user: &rosetta_uuid::Uuid,
        keys: &[(KeyId, SessionId)],
    ) -> Result<(), SessionsError> {
        if keys.is_empty() {
            return Ok(());
        }
        let lists = enrolment.after_keys_revoked(user, keys).await?;
        for (_, session) in keys {
            self.manager
                .announce_revocation(*session, lists.clone())
                .await;
        }
        Ok(())
    }

    /// Record that the application erased `person`'s data, once its erasure
    /// recipe (chapter 20) has run. connetto deletes nothing itself, so the
    /// record is the application's act, named by `requester`, and the call
    /// returns once the row is written.
    ///
    /// # Errors
    ///
    /// [`DataRequestError::Audit`] when the row cannot be written.
    pub async fn record_erasure(
        &self,
        person: rosetta_uuid::Uuid,
        requester: &DataRequester,
    ) -> Result<(), DataRequestError> {
        SyncStore::record(&self.pool, requester.event(person, SyncOp::DataErased)).await?;
        Ok(())
    }

    /// Write `person`'s data archive to `sink` and record the download (R61).
    ///
    /// The archive is a zip holding `data.sqlite`, the rows the registered
    /// queries reach for `person` under one snapshot, and `manifest.json`
    /// naming the queries and that moment. A session requester must be live,
    /// bans are not consulted, and the call returns once the audit row is
    /// written.
    ///
    /// # Errors
    ///
    /// [`DataRequestError::SessionNotLive`] for a session the store does not
    /// hold live, [`DataRequestError::NoQueries`] when no query is
    /// registered, [`DataRequestError::RowTooWide`] for a row over the
    /// identified tier's ceiling, [`DataRequestError::Audit`] when the row
    /// cannot be written, and the read, archive or sink failure otherwise.
    pub async fn download_data<W>(
        &self,
        person: rosetta_uuid::Uuid,
        requester: &DataRequester,
        mut sink: W,
    ) -> Result<DownloadReceipt, DataRequestError>
    where
        W: AsyncWrite + Unpin + Send,
    {
        let session = match requester {
            DataRequester::Session(session) => {
                let live = self
                    .service
                    .session_is_live(*session)
                    .await
                    .map_err(DataRequestError::Liveness)?;
                if !live {
                    return Err(DataRequestError::SessionNotLive);
                }
                Some(*session)
            }
            DataRequester::Operator(_) => None,
        };
        let state = self
            .portability
            .as_ref()
            .filter(|state| !state.is_empty())
            .ok_or(DataRequestError::NoQueries)?;
        let archive_bytes = state.download(&person, session, &mut sink).await?;
        let query_list_hash = state.query_list_hash().to_hex().to_string();
        let event = requester
            .event(person, SyncOp::DataDownloaded)
            .about_download(
                *state.query_list_hash().as_bytes(),
                i64::try_from(archive_bytes).unwrap_or(i64::MAX),
            );
        SyncStore::record(&self.pool, event).await?;
        Ok(DownloadReceipt {
            archive_bytes,
            query_list_hash,
        })
    }

    /// Sign the person out everywhere, the step the erasure recipe runs
    /// before it deletes the person's rows (chapter 20).
    ///
    /// One transaction ends every live session the person holds, revokes
    /// every device key the person's account enrolled and runs
    /// [`person_erased`](crate::AuthHooks::person_erased). Once it commits,
    /// each live connection is closed with `SessionRevoked` and each
    /// revocation recorded as `session_revoked`, and the revocation list is
    /// published, closing each revoked device's connection.
    ///
    /// # Errors
    ///
    /// [`SessionsError`] when the auth store, the application's hooks, the
    /// enrolment table or the issuer fails. A hook's error leaves every
    /// session and key standing.
    pub async fn end_person(
        &self,
        person: &rosetta_uuid::Uuid,
    ) -> Result<PersonEnded, SessionsError> {
        let store = self.service.store();
        let enrolment = self.manager.device_enrolment();
        let mut conn = store.pool().get().await.map_err(EnrolmentError::Pool)?;
        let (sessions, keys) = conn
            .transaction::<_, EnrolmentError, _>(async move |transaction| {
                let sessions = store
                    .end_all_of_in(transaction, person, None, EndCause::Erased)
                    .await?;
                let keys = match enrolment {
                    Some(enrolment) => enrolment.revoke_keys_in(transaction, person, None).await?,
                    None => Vec::new(),
                };
                store
                    .hooks()
                    .person_erased(transaction, person)
                    .await
                    .map_err(AuthStoreError::Hook)?;
                Ok((sessions, keys))
            })
            .await
            .map_err(SessionsError::of_transaction)?;
        self.service
            .ended_elsewhere(person, &sessions, EndCause::Erased);
        let announced = match enrolment {
            Some(enrolment) => self.announce_keys(enrolment, person, &keys).await,
            None => Ok(()),
        };
        store
            .hooks()
            .committed(CommittedNotice::PersonErased { person: *person });
        announced?;
        Ok(PersonEnded {
            sessions: u64::try_from(sessions.len()).unwrap_or(u64::MAX),
            devices: u64::try_from(keys.len()).unwrap_or(u64::MAX),
        })
    }
}

async fn close_every_session<D: ConnettoSchema>(manager: &Arc<ServerManager<D>>) {
    let told = manager.shutdown().await;
    tracing::info!(closed = told, "closed every session");
    await_sessions_drained(manager).await;
}

// The close frame is queued, not sent, and the registry drains at the
// moment of the close, so the exit waits on the run loops that are still
// open rather than on the registry.
async fn await_sessions_drained<D: ConnettoSchema>(manager: &ServerManager<D>) {
    let poll = async {
        while manager.open_sessions() > 0 {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    if tokio::time::timeout(SHUTDOWN_GRACE, poll).await.is_err() {
        tracing::warn!("shutdown grace elapsed with sessions still open");
    }
}

/// The one assembly path for the connetto server, over the deployment's
/// schema `D`.
#[derive(Debug)]
pub struct ServerBuilder<D: ConnettoSchema = ConnettoDefaults> {
    database: Database,
    artifact: connetto_translate::Artifact,
    keys: TokenKeys,
    slot: String,
    publication: String,
    owner_pool_size: u32,
    slot_lag_watch: Duration,
    drift_reconciliation: Option<Duration>,
    durable_quota: usize,
    durable_capture_deadline: Duration,
    durable_instance_limit: u64,
    sunset: Option<time::OffsetDateTime>,
    courier: bool,
    /// Boxed, so its credentials stay out of every `build` future.
    push: Option<Box<crate::PushConfig>>,
    alert_texts: crate::push::AlertTexts,
    oplog_config: OplogConfig,
    reader_reserve: ReaderReserve,
    throttle: ThrottleConfig,
    abuse: AbuseConfig,
    bans: bool,
    providers: Providers,
    auth_config: AuthConfig,
    redirect_allowlist: Vec<String>,
    cors_origins: Vec<String>,
    cookie_same_site: CookieSameSite,
    session_config: SessionConfig,
    reconnect_policy: ReconnectPolicy,
    writable: RuntimeWritableCatalog,
    content: Option<ContentSettings>,
    device_identity: Option<DeviceCertConfig>,
    portability: Option<PortabilityList>,
    hooks: Hooks<D>,
    deployment_schema: PhantomData<fn() -> D>,
}

/// The application's auth hooks, opaque to the builder's `Debug`.
struct Hooks<D: ConnettoSchema>(Arc<dyn AuthHooks<D>>);

impl<D: ConnettoSchema> fmt::Debug for Hooks<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hooks(..)")
    }
}

/// The identity providers the login endpoints serve, the OIDC ones the build
/// discovers and the ones the deployment built itself, named in the
/// builder's `Debug`.
#[derive(Default)]
struct Providers {
    discovered: Vec<OidcProvider>,
    built: Vec<Arc<dyn IdentityProvider>>,
    oauth: Vec<crate::OAuthProviderConfig>,
    roots: Vec<Vec<u8>>,
}

impl fmt::Debug for Providers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Providers")
            .field("discovered", &self.discovered)
            .field("oauth", &self.oauth)
            .field("root_certificates", &self.roots.len())
            .field(
                "built",
                &self
                    .built
                    .iter()
                    .map(|provider| provider.name())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl Providers {
    fn prepare(mut self) -> Result<Self, BuildError> {
        for config in self.oauth.drain(..) {
            let provider = crate::OAuthProvider::new_with_root_certificates(config, &self.roots)
                .map_err(|error| BuildError::Providers(error.to_string()))?;
            self.built.push(Arc::new(provider));
        }
        Ok(self)
    }

    /// Refuse a set no client can log in through, one where a login could
    /// not tell which of two providers it named, or one where a provider the
    /// deployment built would mint identities another provider's users hold.
    fn check(&self) -> Result<(), BuildError> {
        if self.discovered.is_empty() && self.built.is_empty() {
            return Err(BuildError::NoProviders);
        }
        let mut names = std::collections::HashSet::new();
        let every_name = self
            .discovered
            .iter()
            .map(OidcProvider::name)
            .chain(self.built.iter().map(|provider| provider.name()));
        for name in every_name {
            if !names.insert(name) {
                return Err(BuildError::DuplicateProvider {
                    name: name.to_owned(),
                });
            }
        }
        for (index, provider) in self.built.iter().enumerate() {
            let issuer = provider.issuer();
            let claimed = self
                .discovered
                .iter()
                .any(|oidc| oidc.claims_issuer(issuer))
                || self.built[..index]
                    .iter()
                    .any(|earlier| earlier.issuer() == issuer);
            if claimed {
                return Err(BuildError::ClaimedIssuer {
                    name: provider.name().to_owned(),
                    issuer: issuer.to_owned(),
                });
            }
        }
        Ok(())
    }

    /// Discover each OIDC provider and register it beside the built ones.
    async fn registry(self) -> Result<ProviderRegistry, BuildError> {
        let http = crate::authn::provider::with_provider_roots(
            openidconnect::reqwest::ClientBuilder::new(),
            &self.roots,
        )
        .map_err(|error| BuildError::Providers(error.to_string()))?
        .build()
        .map_err(|error| BuildError::Providers(error.to_string()))?;
        let mut registry = ProviderRegistry::new();
        for provider in self.discovered {
            let discovered = match provider {
                OidcProvider::Google(config) => {
                    GenericOidcProvider::google(config, http.clone()).await
                }
                OidcProvider::Microsoft(config) => {
                    GenericOidcProvider::microsoft(config, http.clone()).await
                }
                OidcProvider::Generic(config) => {
                    GenericOidcProvider::discover(config, http.clone()).await
                }
            }
            .map_err(|err| BuildError::Providers(err.to_string()))?;
            registry.register(Arc::new(discovered));
        }
        for provider in self.built {
            registry.register(provider);
        }
        tracing::info!(providers = registry.len(), "identity providers registered");
        Ok(registry)
    }
}

/// What the auth service runs of the application's and the server's at each
/// sign-in.
struct SignInWiring<D: ConnettoSchema> {
    hooks: Arc<dyn AuthHooks<D>>,
    push: bool,
}

impl ServerBuilder {
    /// Name the database roles, the artifact the translation step wrote and
    /// the persisted JWT keypair.
    ///
    /// The artifact is the one the app build embeds, so both ends present one
    /// schema version. The step ran with
    /// [`crate::schema::catalog`] over the deployment's schema.
    #[must_use]
    pub fn new(
        database: Database,
        artifact: connetto_translate::Artifact,
        keys: TokenKeys,
    ) -> Self {
        Self {
            database,
            artifact,
            keys,
            slot: "connetto_slot".to_owned(),
            publication: "connetto_pub".to_owned(),
            owner_pool_size: 10,
            slot_lag_watch: Duration::from_secs(60),
            drift_reconciliation: None,
            durable_quota: crate::durable::DEFAULT_QUOTA,
            durable_capture_deadline: crate::durable::DEFAULT_CAPTURE_DEADLINE,
            durable_instance_limit: crate::durable::DEFAULT_INSTANCE_LIMIT,
            sunset: None,
            courier: false,
            push: None,
            alert_texts: crate::push::AlertTexts::new(),
            oplog_config: OplogConfig::default(),
            reader_reserve: ReaderReserve::new(),
            throttle: ThrottleConfig::default(),
            abuse: AbuseConfig::default(),
            bans: false,
            providers: Providers::default(),
            auth_config: AuthConfig::default(),
            redirect_allowlist: Vec::new(),
            cors_origins: Vec::new(),
            cookie_same_site: CookieSameSite::default(),
            session_config: SessionConfig::new(),
            reconnect_policy: ReconnectPolicy::default(),
            writable: RuntimeWritableCatalog::default(),
            content: None,
            device_identity: None,
            portability: None,
            hooks: Hooks(Arc::new(DefaultAuthHooks)),
            deployment_schema: PhantomData,
        }
    }
}

impl<D> ServerBuilder<D>
where
    D: ConnettoSchema,
{
    /// Serve over the deployment's own tables, named by `E`, in place of
    /// [`ConnettoDefaults`], running `hooks` at each auth event, whose
    /// [`user_for`](AuthHooks::user_for) answers `E`'s user id.
    #[must_use]
    pub fn deployment_schema<E: ConnettoSchema>(
        self,
        hooks: Arc<dyn AuthHooks<E>>,
    ) -> ServerBuilder<E> {
        let Self {
            database,
            artifact,
            keys,
            slot,
            publication,
            owner_pool_size,
            slot_lag_watch,
            drift_reconciliation,
            durable_quota,
            durable_capture_deadline,
            durable_instance_limit,
            sunset,
            courier,
            push,
            alert_texts,
            oplog_config,
            reader_reserve,
            throttle,
            abuse,
            bans,
            providers,
            auth_config,
            redirect_allowlist,
            cors_origins,
            cookie_same_site,
            session_config,
            reconnect_policy,
            writable,
            content,
            device_identity,
            portability,
            hooks: _,
            deployment_schema: _,
        } = self;
        ServerBuilder {
            database,
            artifact,
            keys,
            slot,
            publication,
            owner_pool_size,
            slot_lag_watch,
            drift_reconciliation,
            durable_quota,
            durable_capture_deadline,
            durable_instance_limit,
            sunset,
            courier,
            push,
            alert_texts,
            oplog_config,
            reader_reserve,
            throttle,
            abuse,
            bans,
            providers,
            auth_config,
            redirect_allowlist,
            cors_origins,
            cookie_same_site,
            session_config,
            reconnect_policy,
            writable,
            content,
            device_identity,
            portability,
            hooks: Hooks(hooks),
            deployment_schema: PhantomData,
        }
    }

    /// Run `hooks` at each auth event, inside the transaction that records
    /// it. Defaults to [`DefaultAuthHooks`] on [`ConnettoDefaults`], and
    /// [`deployment_schema`](Self::deployment_schema) takes its own.
    #[must_use]
    pub fn auth_hooks(mut self, hooks: Arc<dyn AuthHooks<D>>) -> Self {
        self.hooks = Hooks(hooks);
        self
    }

    /// Name the logical replication slot, `pgoutput` plugin.
    #[must_use]
    pub fn slot(mut self, slot: impl Into<String>) -> Self {
        self.slot = slot.into();
        self
    }

    /// Name the publication the change stream reads.
    #[must_use]
    pub fn publication(mut self, publication: impl Into<String>) -> Self {
        self.publication = publication.into();
        self
    }

    /// Size the owner pool.
    #[must_use]
    pub fn owner_pool_size(mut self, size: u32) -> Self {
        self.owner_pool_size = size;
        self
    }

    /// How often the slot's retained write-ahead log is written to the log,
    /// zero turning the watch off.
    #[must_use]
    pub fn slot_lag_watch(mut self, every: Duration) -> Self {
        self.slot_lag_watch = every;
        self
    }

    /// Turn on the drift guard's timed reconciliation, re-reading every table's
    /// live shape and rules `every` interval, so a change no row and no marker
    /// call has carried is still found. Off unless set.
    #[must_use]
    pub fn drift_reconciliation(mut self, every: Duration) -> Self {
        self.drift_reconciliation = Some(every);
        self
    }

    /// Hold each waking query to `bytes` of retained state (R101).
    #[must_use]
    pub fn durable_quota(mut self, bytes: usize) -> Self {
        self.durable_quota = bytes;
        self
    }

    /// Give each waking-query registration `deadline` from its call to its admission (R101).
    #[must_use]
    pub fn durable_capture_deadline(mut self, deadline: Duration) -> Self {
        self.durable_capture_deadline = deadline;
        self
    }

    /// Let each session hold at most `limit` live waking queries (R101).
    #[must_use]
    pub fn durable_instance_limit(mut self, limit: u64) -> Self {
        self.durable_instance_limit = limit;
        self
    }

    /// Set the application schema major's sunset (R107), the instant a
    /// handshake is refused with the update-required reason and every live
    /// connection is closed with it, checked against the deployment's wall
    /// clock. `None` turns the sunset off.
    #[must_use]
    pub fn sunset(mut self, sunset: Option<time::OffsetDateTime>) -> Self {
        self.sunset = sunset;
        self
    }

    /// Accept courier ranges, another device's signed entries a certified
    /// device relays (R78 decision 1). Off by default, and every handshake
    /// ack tells the client which.
    #[must_use]
    pub fn courier(mut self, on: bool) -> Self {
        self.courier = on;
        self
    }

    /// Accepts push bindings and renews foreground leases under this policy.
    #[must_use]
    pub fn push(mut self, config: crate::PushConfig) -> Self {
        self.push = Some(Box::new(config));
        self
    }

    /// Makes the alert text of the waking query `name` with `text`, replacing
    /// an earlier one for that name.
    ///
    /// A query asking for a server-made text under a name without one is
    /// refused.
    #[must_use]
    pub fn alert_text(mut self, name: impl Into<String>, text: crate::AlertText) -> Self {
        self.alert_texts.insert(name.into(), text);
        self
    }

    /// The reconnect log's own settings.
    #[must_use]
    pub fn oplog_config(mut self, config: OplogConfig) -> Self {
        self.oplog_config = config;
        self
    }

    /// The reader pool's size and its reserved share.
    #[must_use]
    pub fn reader_reserve(mut self, reserve: ReaderReserve) -> Self {
        self.reader_reserve = reserve;
        self
    }

    /// The request limits.
    #[must_use]
    pub fn throttle(mut self, config: ThrottleConfig) -> Self {
        self.throttle = config;
        self
    }

    /// The abuse thresholds.
    #[must_use]
    pub fn abuse(mut self, config: AbuseConfig) -> Self {
        self.abuse = config;
        self
    }

    /// Answer a person's data download with `list`'s queries (R61). Each is
    /// validated at [`build`](Self::build), which refuses the first that
    /// does not read one table's whole rows or key-carrying columns.
    #[must_use]
    pub fn portability(mut self, list: PortabilityList) -> Self {
        self.portability = Some(list);
        self
    }
    /// Ban an identity that crosses an abuse threshold as a core platform
    /// user block, when set.
    #[must_use]
    pub fn bans(mut self, ban: bool) -> Self {
        self.bans = ban;
        self
    }

    /// The identity providers the builder discovers at
    /// [`build`](Self::build), each from its configuration.
    #[must_use]
    pub fn oidc_providers(mut self, providers: Vec<OidcProvider>) -> Self {
        self.providers.discovered = providers;
        self
    }

    /// Adds a PEM or DER identity-provider root alongside system roots.
    #[must_use]
    pub fn identity_provider_root_certificate(mut self, certificate: impl Into<Vec<u8>>) -> Self {
        self.providers.roots.push(certificate.into());
        self
    }

    /// Builds an OAuth provider with the configured identity-provider roots.
    #[must_use]
    pub fn oauth_provider(mut self, config: crate::OAuthProviderConfig) -> Self {
        self.providers.oauth.push(config);
        self
    }

    /// Registers a custom provider that owns its HTTP client and trust configuration.
    #[must_use]
    pub fn identity_provider(mut self, provider: Arc<dyn IdentityProvider>) -> Self {
        self.providers.built.push(provider);
        self
    }

    /// The auth service's own settings, the refresh lifetimes above all.
    #[must_use]
    pub fn auth_config(mut self, config: AuthConfig) -> Self {
        self.auth_config = config;
        self
    }

    /// The exact non-loopback client redirect URIs that are permitted.
    #[must_use]
    pub fn redirect_allowlist(mut self, uris: Vec<String>) -> Self {
        self.redirect_allowlist = uris;
        self
    }

    /// The exact origins whose script may read a login response, credentials
    /// riding only these.
    #[must_use]
    pub fn cors_origins(mut self, origins: Vec<String>) -> Self {
        self.cors_origins = origins;
        self
    }

    /// The session cookie's same-site policy.
    #[must_use]
    pub fn cookie_same_site(mut self, same_site: CookieSameSite) -> Self {
        self.cookie_same_site = same_site;
        self
    }

    /// The session's own settings.
    #[must_use]
    pub fn session_config(mut self, config: SessionConfig) -> Self {
        self.session_config = config;
        self
    }

    /// How the change stream retries.
    #[must_use]
    pub fn reconnect_policy(mut self, policy: ReconnectPolicy) -> Self {
        self.reconnect_policy = policy;
        self
    }

    /// The write policy, the writable tables and their version columns.
    #[must_use]
    pub fn writable(mut self, catalog: RuntimeWritableCatalog) -> Self {
        self.writable = catalog;
        self
    }

    /// The file settings, `None` for the no-files deployment.
    #[must_use]
    pub fn content(mut self, settings: Option<ContentSettings>) -> Self {
        self.content = settings;
        self
    }

    /// The device certificate issuer and its lifetimes (R74), `None` for a
    /// deployment without device identity. With one, the deployment's
    /// enrolment tables are required at startup and every signed-in device
    /// may enrol its key.
    #[must_use]
    pub fn device_identity(mut self, config: Option<DeviceCertConfig>) -> Self {
        self.device_identity = config;
        self
    }

    /// Assemble the server from the named collaborators.
    ///
    /// Everything is built, checked and wired here so no setting is applied
    /// in a place a reader has to hunt for. The epoch is settled before any
    /// route is returned, and the withdrawal source and the revocation and
    /// ban hooks are installed once the manager exists.
    ///
    /// # Errors
    ///
    /// [`BuildError`] when any collaborator refuses.
    pub async fn build(self) -> Result<ServerParts<D>, BuildError> {
        let mut completion = BackgroundCompletion::default();
        let result = self.build_inner(&mut completion).await;
        if result.is_err() {
            completion.wait().await;
        }
        result
    }

    /// Assemble while retaining each started task's completion.
    #[expect(
        clippy::too_many_lines,
        reason = "startup reads as one straight deployment, in the order the checks must run"
    )]
    async fn build_inner(
        self,
        completion: &mut BackgroundCompletion,
    ) -> Result<ServerParts<D>, BuildError> {
        let Self {
            database,
            artifact,
            keys,
            slot,
            publication,
            owner_pool_size,
            slot_lag_watch,
            drift_reconciliation,
            durable_quota,
            durable_capture_deadline,
            durable_instance_limit,
            sunset,
            courier,
            push,
            alert_texts,
            oplog_config,
            reader_reserve,
            throttle,
            abuse,
            bans,
            providers,
            auth_config,
            redirect_allowlist,
            cors_origins,
            cookie_same_site,
            session_config,
            reconnect_policy,
            writable,
            content,
            device_identity,
            portability,
            hooks,
            deployment_schema: _,
        } = self;

        let providers = providers.prepare()?;
        providers.check()?;

        // The pool builder panics on a zero size and the gate on an overrun
        // reserve, so the arithmetic is refused before anything starts.
        if owner_pool_size == 0 {
            return Err(BuildError::PoolSizeZero {
                what: "owner pool".to_owned(),
            });
        }
        if reader_reserve.total() == 0 {
            return Err(BuildError::PoolSizeZero {
                what: "reader pool".to_owned(),
            });
        }
        if reader_reserve.reserved() > reader_reserve.total() {
            return Err(BuildError::ReserveOverTotal {
                reserved: reader_reserve.reserved(),
                total: reader_reserve.total(),
            });
        }
        if content
            .as_ref()
            .is_some_and(|settings| settings.owner_pool_size == 0)
        {
            return Err(BuildError::PoolSizeZero {
                what: "content owner pool".to_owned(),
            });
        }

        if let Some(config) = &device_identity
            && let Some(expiring) = config
                .check(SystemTime::now())
                .map_err(BuildError::DeviceIdentity)?
        {
            tracing::warn!(
                days_left = expiring.left.as_secs() / 86_400,
                "the device certificate issuer expires soon, sign a new one with connetto_ca::sign_issuer"
            );
        }

        let declared = Arc::new(artifact.catalog()?);
        let served =
            crate::served::read_catalog_at(&database.owner_url, artifact.schemas()).await?;
        require_same_server(&artifact, &served)?;
        let served_catalog = Arc::new(served.catalog);
        let (reader_role, kind_roles, unset) = (
            artifact.reader_role(),
            artifact.kind_roles(),
            artifact.unset_settings(),
        );

        // A refused download query stops the build before any pool opens.
        let serves_content = cfg!(feature = "content") && content.is_some();
        let portability = portability
            .map(|list| {
                crate::portability::validate(
                    list,
                    Arc::clone(&served_catalog),
                    artifact.bundle(),
                    &CallerMappings::of(reader_role, kind_roles, unset)?,
                    serves_content,
                )
            })
            .transpose()?;

        let major = artifact.major();
        let pool = build_pool(&database.owner_url, owner_pool_size).await?;
        require_schema_tables::<D>(&pool, bans, device_identity.is_some(), push.is_some()).await?;
        let synced = connetto_translate::schema_tables(artifact.schema_sql())?;
        // The replica holds the core tables too, read through the same roles.
        let replicated = connetto_translate::schema_tables(artifact.bundle().schema_source())?;
        require_cap_policies(&pool, &synced).await?;
        let (oplog, lag_watch) = prepare_change_log(
            &pool,
            &slot,
            &publication,
            major.get(),
            oplog_config,
            slot_lag_watch,
            device_identity.is_some(),
        )
        .await?;
        completion.lag_watch = lag_watch.as_ref().map(BackgroundTask::completion);
        let reader_pool_size = reader_reserve.total();
        let reader_pool =
            build_pool_with_instrumentation(&database.reader_url, reader_pool_size, true).await?;
        require_reader_role(&reader_pool, reader_role, kind_roles, &replicated).await?;
        if portability
            .as_ref()
            .is_some_and(ValidatedList::needs_owner_snapshot)
            && reader_in_recovery(&reader_pool)
                .await
                .map_err(BuildError::ReaderRecovery)?
        {
            return Err(BuildError::OwnerReadStandby);
        }
        // The computed reads the session and the engine run under a viewer's
        // binding, so both take the reader role, where the viewer's policies
        // scope the rows. Their own pool, sized at the owner pool's, keeps a
        // re-execution hold out of the gated reader pool the reader reserve
        // splits (R39).
        let reexec_pool = build_pool(&database.reader_url, owner_pool_size).await?;
        let connector = PgReadConnector::with_session_setup(reexec_pool.clone());
        let engine_connector = PgReadConnector::with_session_setup(reexec_pool.clone());
        let guard = build_guard(&pool, reader_reserve.gate(), &throttle, abuse, bans);
        let download_reader = reader_pool.clone();
        guard.set_audit_hook(pg_audit_hook(pool.clone()));
        let sync = pg_sync_hook(pool.clone());
        guard.set_sync_hook(Arc::clone(&sync));
        let (service, registry) = build_auth::<D>(
            &pool,
            Arc::clone(&guard),
            providers,
            &keys,
            &auth_config,
            SignInWiring {
                hooks: hooks.0,
                push: push.is_some(),
            },
        )
        .await?;
        let authority: Arc<dyn HandshakeAuthority> = Arc::new(service.handshake_authority());
        let snapshot = PgSnapshotSource::new(reader_pool.clone(), Arc::clone(&served_catalog))?
            .with_publication(publication.as_str())
            .with_unset_settings(unset)
            .with_kind_roles(kind_roles.clone());
        let mut reader = build_reader_side::<D>(
            &database,
            reader_pool,
            reader_pool_size,
            &artifact,
            snapshot,
            content,
            content::FileHooks {
                audit: sync,
                sessions: Arc::clone(&authority) as Arc<dyn connetto_core::SessionLiveness>,
            },
        )
        .await?;
        completion.sweep = reader.sweep.as_ref().map(BackgroundTask::completion);
        let portability = portability
            .map(|list| {
                list.serve(
                    download_reader,
                    pool.clone(),
                    guard.read_limits(Tier::Identified),
                    reader.files.take(),
                    unset,
                    kind_roles.clone(),
                )
                .map(Arc::new)
            })
            .transpose()?;
        preflight::require(&pool, &[Artifact::Table(crate::epoch::EPOCH_TABLE)]).await?;
        let feed = Feed {
            database_url: database.owner_url,
            slot,
            publication,
            guard: Arc::new(guard_catalog(declared, served_catalog)?),
            drift_reconciliation,
        };
        let file_router = reader.file_router;
        let sweep = reader.sweep;
        let push = push
            .as_ref()
            .map(|config| {
                crate::push::pg_push_waker::<D>(config, pool.clone()).map(|waker| (config, waker))
            })
            .transpose()
            .map_err(BuildError::PushClient)?;
        let alert_texts = Arc::new(alert_texts);
        // Scoped, so the write side's storage ends here rather than staying in
        // the future across the wiring below.
        let (manager, boot_rules) = {
            // Box the assembly future to keep the serving future small.
            let write_side = Box::pin(build_write_side::<D>(
                Pools {
                    owner: pool.clone(),
                    reader: reader.pool,
                },
                &artifact,
                &feed,
                writable,
                engine_connector,
            ))
            .await?;
            let manager = ManagerBuilder::new(
                write_side.materializer,
                reader.snapshot,
                write_side.auth,
                authority,
                connector,
                write_side.write,
            )
            .with_oplog(oplog)
            .with_guard(Arc::clone(&guard))
            .with_session(
                session_config
                    .with_schema_version(Some(artifact.version()))
                    .with_schema_major(Some(major))
                    .with_sunset(sunset)
                    .with_courier(courier)
                    .with_presence_lease(push.as_ref().map(|(config, _)| config.presence_lease()))
                    .with_alert_texts(Arc::clone(&alert_texts)),
            )
            .with_watchers(write_side.watchers)
            .with_rules(write_side.rules)
            .with_signer(reader.signer)
            .with_withdrawal_source(write_side.withdrawals)
            .with_bot_registry(pg_bot_registry::<D>(pool.clone()))
            .with_push_store(crate::push::pg_push_store::<D>(pool.clone()))
            .build();
            (manager, write_side.boot_rules)
        };
        let owners: Arc<dyn crate::durable::DurableOwners> = service.clone();
        if let Some((config, waker)) = &push {
            manager.install_wakes(crate::push::WakeTrigger::new(
                crate::durable::PgDurableStore::new(pool.clone(), major.get()),
                waker.clone(),
                crate::push::TextMaker {
                    texts: alert_texts,
                    callers: service.clone(),
                    queries: manager.translator(),
                    reader: reexec_pool,
                    binding: BindingSettings::default()
                        .with_unset(unset)
                        .with_kind_roles(kind_roles.clone()),
                    timeout: guard.read_limits(Tier::Identified).timeout,
                },
                config.wake_window(),
                config.presence_lease(),
            ));
        }
        // The manager was built a moment ago, so nothing installed one before.
        let _ = manager.install_durable(
            crate::durable::DurableHost::new(
                crate::durable::PgDurableStore::new(pool.clone(), major.get()),
                feed.slot.clone(),
                owners,
            )
            .with_quota(durable_quota)
            .with_capture_deadline(durable_capture_deadline)
            .with_instance_limit(durable_instance_limit),
        );
        wire_manager(&manager, &service, &guard, &pool, &feed, boot_rules).await?;
        let status =
            device_identity.map(|config| install_device_identity::<D>(&manager, &service, config));

        Ok(assemble_parts(
            Arc::clone(&manager),
            Arc::clone(&service),
            pool,
            portability,
            registry,
            Routes {
                redirect_allowlist,
                cookie_same_site,
                file_router,
                cors_origins,
            },
            StreamWiring {
                feed,
                policy: reconnect_policy,
                lag_watch,
                sweep,
                status,
                push: push.map(|(_, waker)| waker),
            },
        ))
    }

    /// Assemble the server and serve it on `listener` through
    /// [`ServerParts::serve`].
    ///
    /// # Errors
    ///
    /// [`ServeError`] when the build refused, the change stream ended
    /// terminally, or the HTTP listener failed.
    pub async fn serve<S>(self, listener: TcpListener, shutdown: S) -> Result<(), ServeError>
    where
        S: Future<Output = ()> + Send + 'static,
    {
        // The build is boxed so a caller awaiting `serve` holds a pointer to
        // it rather than its whole state.
        Box::pin(self.build())
            .await?
            .serve(listener, shutdown)
            .await
    }
}

impl<D> ServerParts<D>
where
    D: ConnettoSchema,
{
    /// Serve the assembled server on `listener` until the shutdown signal or
    /// a terminal change-stream outcome.
    ///
    /// The shutdown signal stops accepting, closes every session with
    /// `ServerShuttingDown`, a handshake still in flight told the same
    /// instead of registering, waits up to [`SHUTDOWN_GRACE`] for the
    /// sessions' own close, stops the change stream, the slot-lag watcher and
    /// the content sweep, and returns `Ok`. A change stream that cannot answer
    /// what a row looked like before it changed, gives up reconnecting, or
    /// ends its source closes every session the same way and returns the
    /// outcome, and the embedder decides what to do with it.
    ///
    /// # Errors
    ///
    /// [`ServeError`] when the change stream ended terminally or the HTTP
    /// listener failed.
    pub async fn serve<S>(self, listener: TcpListener, shutdown: S) -> Result<(), ServeError>
    where
        S: Future<Output = ()> + Send + 'static,
    {
        let router = self.router;
        let mut change_stream = tokio::spawn(self.change_stream);
        let mut http = tokio::spawn(async move {
            axum::serve(
                listener,
                router.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .map_err(ServeError::Http)
        });
        tokio::select! {
            outcome = &mut change_stream => {
                http.abort();
                outcome
                    .map_err(|err| ServeError::Task(format!("the change stream task failed: {err}")))
                    .flatten()
            }
            outcome = &mut http => {
                let told = self.handle.shutdown().await;
                tracing::info!(closed = told, "shutting down");
                change_stream.abort();
                outcome
                    .map_err(|err| ServeError::Task(format!("the HTTP task failed: {err}")))
                    .flatten()
            }
            () = shutdown => {
                // Stop accepting before the drain, so no session registers
                // into the registry the drain empties.
                http.abort();
                let told = self.handle.shutdown().await;
                tracing::info!(closed = told, "shutting down");
                // A stream that ends while the shutdown waits is of interest
                // only for its error, so give it the grace to end and log it.
                tokio::select! {
                    outcome = &mut change_stream => match outcome {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => {
                            tracing::error!(
                                error = %err,
                                "the change stream stopped while shutting down"
                            );
                        }
                        Err(err) => {
                            tracing::error!(
                                error = %err,
                                "the change stream task failed while shutting down"
                            );
                        }
                    },
                    () = tokio::time::sleep(SHUTDOWN_GRACE) => {
                        change_stream.abort();
                    }
                }
                Ok(())
            }
        }
    }
}

/// Refuse a deployment missing a table its schema's members name, the auth,
/// watermark, audit and bot registry tables always, since every connection
/// can register a bot and every server records access changes (R105
/// decision 5), and the ban and enrolment tables when turned on. The file
/// member is the file server's preflight to check. Only names are checked,
/// never columns.
async fn require_schema_tables<D: ConnettoSchema>(
    pool: &PgPool,
    bans: bool,
    devices: bool,
    push: bool,
) -> Result<(), BuildError> {
    let members: [(&[&str], bool); 8] = [
        (&["login_sessions", "login_provider_tokens"], true),
        (writer_schema::TABLES, true),
        (&["platform_user_blocks"], bans),
        (&["account_events"], true),
        (
            &[
                "connetto_sync_events",
                "connetto_sync_event_writes",
                "connetto_sync_event_downloads",
            ],
            true,
        ),
        (
            &[
                "device_enrolments",
                "device_enrolment_scopes",
                "device_certificates",
                "device_certificate_numbers",
                "revoked_device_certificates",
            ],
            devices,
        ),
        (<D::Bots as ConnettoBotSchema>::TABLES, true),
        (<D::Push as crate::push::ConnettoPushSchema>::TABLES, push),
    ];
    let required: Vec<Artifact<'_>> = members
        .into_iter()
        .filter(|(_, used)| *used)
        .flat_map(|(tables, _)| tables.iter().copied().map(Artifact::Table))
        .collect();
    preflight::require(pool, &required).await?;
    Ok(())
}

/// Refuse a live server of another PostgreSQL major than the step's, or a
/// live database without the extensions the step's had, at their versions,
/// since either answers the artifact's policies and expressions differently.
fn require_same_server(
    artifact: &connetto_translate::Artifact,
    served: &crate::served::ServedDatabase,
) -> Result<(), BuildError> {
    let major = artifact.server_version() / 10_000;
    if major != served.server_major {
        return Err(BuildError::ServerMismatch {
            artifact: major,
            live: served.server_major,
        });
    }
    for extension in artifact.extensions() {
        let live = served
            .catalog
            .extensions()
            .find(|live| live.name() == extension.name)
            .map(pg_diesel::model_metadata::PgExtensionEntry::version);
        if live != Some(extension.version.as_str()) {
            return Err(BuildError::ExtensionMismatch {
                name: extension.name.clone(),
                artifact: extension.version.clone(),
                live: live.map(str::to_owned),
            });
        }
    }
    Ok(())
}

/// Refuse a deployment whose synced tables are not held to the bot cap.
///
/// Asks Postgres for each synced table whether it carries row-level security
/// and the four `AS RESTRICTIVE` cap policies. Those are applied by the
/// deployment from the generated cap document, and connetto creates no server
/// objects of its own, so a table not capped is a deployment omission rather
/// than something connetto can fix.
async fn require_cap_policies(pool: &PgPool, synced: &[String]) -> Result<(), BuildError> {
    let required: Vec<Artifact<'_>> = synced
        .iter()
        .map(|table| Artifact::CappedTable(table.as_str()))
        .collect();
    preflight::require(pool, &required).await?;
    Ok(())
}

/// Refuse a reader URL that is not the reader role, a kind role the reader
/// cannot safely act as, or a reader or kind role the policies and grants of
/// a synced table do not bind.
///
/// Both translators model the rules that bind each kind role, so a reader
/// connection that logs in or acts as another role, a kind role that logs in,
/// bypasses the rules or that the reader inherits, or a role that owns a
/// synced table or inherits its owner's privileges, would read and write
/// around them. A missing kind role refuses too, since connetto creates no
/// server objects.
async fn require_reader_role(
    reader_pool: &PgPool,
    reader_role: &str,
    kind_roles: &connetto_core::KindRoles,
    synced: &[String],
) -> Result<(), BuildError> {
    let roles: Vec<&str> = std::iter::once(reader_role)
        .chain(kind_roles.iter().map(|(_, role)| role))
        .collect();
    let required: Vec<Artifact<'_>> = std::iter::once(Artifact::ActingRole(reader_role))
        .chain(kind_roles.iter().map(|(_, role)| Artifact::KindRole(role)))
        .chain(synced.iter().flat_map(|table| {
            roles.iter().map(|role| Artifact::PolicyBoundTable {
                role,
                table: table.as_str(),
            })
        }))
        .collect();
    preflight::require(reader_pool, &required).await?;
    Ok(())
}

/// Enrol devices under `config` through core's service functions,
/// whose writes join the auth store's transactions and run the application's
/// hooks.
fn install_device_identity<D: ConnettoSchema>(
    manager: &ServerManager<D>,
    service: &Arc<AuthService<D>>,
    config: DeviceCertConfig,
) -> BackgroundTask {
    // The status list's fetch task starts with the server and stops with it.
    let list = StatusList::new(config.android_status().clone());
    let status = BackgroundTask::new(list.spawn());
    let enrolment = DeviceEnrolment::new(config, Arc::clone(service)).with_status_list(list);
    // The manager was built a moment ago, so nothing installed one before.
    let _ = manager.install_device_enrolment(Arc::new(enrolment));
    status
}

/// What the log service writes of the reconnect log's and the durable engine's tables.
const LOG_ACCESS: [Artifact<'static>; 11] = [
    Artifact::ServiceAccess {
        role: crate::capability::ServiceRole::Log.name(),
        table: "connetto_oplog_entries",
        insert: &[
            "major",
            "commit_lsn",
            "xid",
            "ordinal",
            "table_name",
            "op",
            "pk",
            "is_tombstone",
            "event",
            "payload",
        ],
        update: &[],
        delete: true,
    },
    Artifact::ServiceAccess {
        role: crate::capability::ServiceRole::Log.name(),
        table: "connetto_oplog_commits",
        insert: &["major", "commit_lsn", "xid", "end_lsn", "xid_horizon"],
        update: &[
            "commit_lsn",
            "xid",
            "end_lsn",
            "xid_horizon",
            "first_receipt",
        ],
        delete: false,
    },
    Artifact::ServiceAccess {
        role: crate::capability::ServiceRole::Log.name(),
        table: "connetto_oplog_xids",
        insert: &["major", "xid", "commit_lsn"],
        update: &["commit_lsn"],
        delete: true,
    },
    Artifact::ServiceAccess {
        role: crate::capability::ServiceRole::Log.name(),
        table: "connetto_oplog_refusals",
        insert: &["major", "table_name"],
        update: &[],
        delete: true,
    },
    Artifact::ServiceAccess {
        role: crate::capability::ServiceRole::Log.name(),
        table: "connetto_oplog_rules",
        insert: &["major", "table_name", "fingerprint"],
        update: &["fingerprint"],
        delete: false,
    },
    Artifact::ServiceAccess {
        role: crate::capability::ServiceRole::Log.name(),
        table: "connetto_durable_receipts",
        insert: &[
            "major",
            "revision",
            "commit_lsn",
            "xid",
            "checkpoint",
            "operation",
            "source",
            "authority",
        ],
        update: &[
            "revision",
            "commit_lsn",
            "xid",
            "checkpoint",
            "operation",
            "source",
            "authority",
        ],
        delete: false,
    },
    Artifact::ServiceAccess {
        role: crate::capability::ServiceRole::Log.name(),
        table: "connetto_durable_instances",
        insert: &[
            "major", "instance", "owner", "name", "query", "binds", "alert", "tables",
        ],
        update: &["tables"],
        delete: false,
    },
    Artifact::ServiceAccess {
        role: crate::capability::ServiceRole::Log.name(),
        table: "connetto_durable_retirements",
        insert: &["major", "instance", "cause"],
        update: &["cause"],
        delete: false,
    },
    Artifact::ServiceAccess {
        role: crate::capability::ServiceRole::Log.name(),
        table: "connetto_durable_unread_changes",
        insert: &["major", "instance", "commit_lsn", "xid"],
        update: &["commit_lsn", "xid"],
        delete: true,
    },
    Artifact::ServiceAccess {
        role: crate::capability::ServiceRole::Log.name(),
        table: "connetto_durable_notified_changes",
        insert: &["major", "instance", "notified_lsn", "notified_xid"],
        update: &["notified_lsn", "notified_xid"],
        delete: false,
    },
    Artifact::ServiceAccess {
        role: crate::capability::ServiceRole::Log.name(),
        table: "connetto_durable_failures",
        insert: &[
            "major",
            "instance",
            "at_lsn",
            "at_xid",
            "last_valid_lsn",
            "last_valid_xid",
            "cause",
        ],
        update: &[],
        delete: true,
    },
];

/// Check the major's log state and the change stream before starting its slot watch.
async fn prepare_change_log(
    pool: &PgPool,
    slot: &str,
    publication: &str,
    major: u32,
    oplog_config: OplogConfig,
    lag_watch: Duration,
    device_identity: bool,
) -> Result<(PgOplog, Option<BackgroundTask>), BuildError> {
    let oplog = PgOplog::new(pool.clone(), major, oplog_config);
    let mut artifacts = vec![
        Artifact::ReplicationSlot(slot),
        Artifact::Publication(publication),
        Artifact::Table("connetto_oplog_entries"),
        Artifact::Table("connetto_oplog_commits"),
        Artifact::Table("connetto_oplog_xids"),
        Artifact::Table("connetto_oplog_refusals"),
        Artifact::Table("connetto_oplog_rules"),
        Artifact::MajorPartitions(major),
        Artifact::TableColumn {
            table: "connetto_oplog_entries",
            column: "payload",
        },
        Artifact::TableColumn {
            table: "connetto_oplog_commits",
            column: "xid_horizon",
        },
        Artifact::TableColumn {
            table: "connetto_oplog_commits",
            column: "first_receipt",
        },
        // Writer frontiers and transaction-completion markers must reach ingestion.
        Artifact::PublishedTable {
            publication,
            table: writer_schema::WRITERS_TABLE,
        },
        Artifact::PublishedTable {
            publication,
            table: writer_schema::SETTLED_TABLE,
        },
    ];
    artifacts.extend(LOG_ACCESS);
    artifacts.push(crate::audit::AUDITOR_ACCESS);
    // The enrolment table stands only with device identity, so its publication
    // is required only then (R77 decision 11).
    if device_identity {
        artifacts.push(Artifact::PublishedTable {
            publication,
            table: "device_enrolments",
        });
    }
    artifacts.push(Artifact::PreviousImages { publication });
    preflight::require(pool, &artifacts).await?;
    let watch = if lag_watch.is_zero() {
        tracing::warn!(
            "the slot lag watch is off, so nothing will report a slot filling \
             the primary's disk before it does"
        );
        None
    } else {
        Some(BackgroundTask::new(tokio::spawn(
            crate::slot::log_lag_forever(pool.clone(), slot.to_owned(), lag_watch),
        )))
    };
    Ok((oplog, watch))
}

/// Build the guard both surfaces share, the request limits and the abuse
/// thresholds, plus the ban list when asked.
fn build_guard(
    pool: &PgPool,
    reader_gate: ReaderGate,
    throttle: &ThrottleConfig,
    abuse: AbuseConfig,
    bans: bool,
) -> Arc<RequestGuard> {
    // Bans read and write on the owner pool, because on the reader pool RLS turns an invisible row into zero rows and the fail-closed check never fires.
    let guard = RequestGuard::new(*throttle, abuse).with_reader_gate(reader_gate);
    let guard = if bans {
        tracing::info!("banning identities that cross an abuse threshold");
        guard.with_bans(pool.clone(), pg_ban_store())
    } else {
        guard
    };
    Arc::new(guard)
}

/// Build the auth service and provider registry, the database store and the
/// persisted keypair.
async fn build_auth<D: ConnettoSchema>(
    pool: &PgPool,
    guard: Arc<RequestGuard>,
    providers: Providers,
    keys: &TokenKeys,
    config: &AuthConfig,
    wiring: SignInWiring<D>,
) -> Result<(Arc<AuthService<D>>, Arc<ProviderRegistry>), BuildError> {
    let store = DbAuthStore::<D>::new(pool.clone(), config.refresh_lifetimes(), wiring.hooks)
        .with_push(wiring.push);
    let authority = TokenAuthority::from_ed_pem(&keys.private, &keys.public, config)
        .map_err(BuildError::TokenKeys)?;
    let registry = Arc::new(providers.registry().await?);
    let service = AuthService::new(Arc::new(authority), Arc::new(store), guard)
        .with_registry(Arc::clone(&registry));
    let service = Arc::new(service);
    // Weak because the service holds the guard that holds this.
    service
        .guard()
        .set_banned_sessions(Arc::new(ServiceBans(Arc::downgrade(&service))));
    Ok((service, registry))
}

/// Finishes a banned identity's sessions through the auth service.
struct ServiceBans<D: ConnettoSchema>(Weak<AuthService<D>>);

impl<D: ConnettoSchema> BannedSessions for ServiceBans<D> {
    fn live<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        user_id: &'a rosetta_uuid::Uuid,
    ) -> BanFuture<'a, Vec<SessionId>> {
        Box::pin(async move {
            DbAuthStore::<D>::live_sessions_in(transaction, user_id)
                .await
                .map_err(BanError::new)
        })
    }

    fn end<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        user_id: &'a rosetta_uuid::Uuid,
        sessions: &'a [SessionId],
    ) -> BanFuture<'a, ()> {
        Box::pin(async move {
            let Some(service) = self.0.upgrade() else {
                return Ok(());
            };
            service
                .store()
                .ended_in(transaction, user_id, sessions, EndCause::Banned)
                .await
                .map_err(BanError::new)
        })
    }

    fn ended(&self, user_id: &rosetta_uuid::Uuid, sessions: &[SessionId]) {
        if let Some(service) = self.0.upgrade() {
            service.ended_elsewhere(user_id, sessions, EndCause::Banned);
        }
        tracing::warn!(user = %user_id, ended = sessions.len(), "the ban ended every session");
    }
}

/// The reader pool's consumers: the file half and its sweep, built over the
/// pool the call site opens from the reader conninfos, beside `snapshot`.
async fn build_reader_side<D: ConnettoSchema>(
    database: &Database,
    pool: PgPool,
    reader_pool_size: u32,
    artifact: &connetto_translate::Artifact,
    snapshot: PgSnapshotSource,
    content: Option<ContentSettings>,
    hooks: content::FileHooks,
) -> Result<ReaderSide, BuildError> {
    let content::FileHalf {
        signer,
        router: file_router,
        sweep,
        files,
    } = content::build::<D>(
        content,
        &database.owner_url,
        &database.reader_url,
        reader_pool_size,
        artifact.unset_settings(),
        artifact.kind_roles().clone(),
        hooks,
    )
    .await?;
    Ok(ReaderSide {
        pool,
        signer,
        file_router,
        sweep,
        snapshot,
        files,
    })
}

/// The auth listener's `CorsLayer`, loopback origins plus what is listed.
///
/// Credentials ride only the listed origins, so under `SameSite=None` no
/// local page can spend a user's refresh cookie and read the token.
fn cors_layer(cors_origins: &[String]) -> CorsLayer {
    let answered = cors_origins.to_vec();
    let credentialed = cors_origins.to_vec();
    CorsLayer::new()
        .allow_origin(AllowOrigin::predicate(move |origin, _parts| {
            origin.to_str().is_ok_and(|origin| {
                is_loopback_origin(origin) || answered.iter().any(|allowed| allowed == origin)
            })
        }))
        .allow_credentials(AllowCredentials::predicate(move |origin, _parts| {
            origin
                .to_str()
                .is_ok_and(|origin| credentialed.iter().any(|allowed| allowed == origin))
        }))
        // Wildcards are illegal with credentials, so the answer mirrors what
        // the preflight asked for.
        .allow_methods(AllowMethods::mirror_request())
        .allow_headers(AllowHeaders::mirror_request())
}

/// Whether `origin` is a loopback origin, so script served from it may read a
/// login response without being listed.
// No scheme condition, unlike the redirect policy's own loopback rule, because
// a page served over `https` from a loopback development server is still the
// developer's own.
fn is_loopback_origin(origin: &str) -> bool {
    url::Url::parse(origin).is_ok_and(|parsed| is_loopback_host(&parsed))
}

/// The `declared` catalog the guard judges beside the `served` one, refused
/// when `served` lacks a declared table.
fn guard_catalog(
    declared: Arc<PgDieselDatabase>,
    served: Arc<PgDieselDatabase>,
) -> Result<crate::drift::GuardCatalog, BuildError> {
    crate::drift::GuardCatalog::new(declared, served).map_err(|missing| {
        BuildError::CatalogMismatch {
            table: missing.table,
        }
    })
}

/// Require publication coverage for every table a policy reads.
async fn require_policy_tables(
    owner_pool: &PgPool,
    publication: &str,
    authorization: &Authorization,
    guard: &crate::drift::GuardCatalog,
) -> Result<(), BuildError> {
    let name = |table| {
        subql::catalog_helpers::table_name::<Pg18>(guard.served(), table)
            .ok_or_else(|| SetupError::Catalog(format!("unknown table {table}")))
    };
    let mut tables = Vec::new();
    let mut policy_tables = Vec::new();
    for table in guard.deployment_tables() {
        tables.push(name(table)?);
        for read in authorization.read_by(table).iter().copied() {
            policy_tables.push(name(read)?);
        }
    }
    policy_tables.sort_unstable();
    policy_tables.dedup();
    let mut required: Vec<_> = policy_tables
        .iter()
        .map(|table| Artifact::PublishedTable { publication, table })
        .collect();
    required.push(Artifact::PublishedTable {
        publication,
        table: crate::epoch::POLICY_CHANGES_TABLE,
    });
    required.extend(tables.iter().map(|table| Artifact::ReadInFull(table)));
    preflight::require(owner_pool, &required).await?;
    Ok(())
}

/// Assemble the manager's policy, materializer and write target.
async fn build_write_side<D: ConnettoSchema>(
    pools: Pools,
    artifact: &connetto_translate::Artifact,
    feed: &Feed,
    writable: RuntimeWritableCatalog,
    engine_connector: PgReadConnector,
) -> Result<WriteSide<D>, BuildError> {
    let (catalog, declared) = (feed.guard.served(), feed.guard.declared());
    let (reader_role, kind_roles, unset) = (
        artifact.reader_role(),
        artifact.kind_roles(),
        artifact.unset_settings(),
    );
    let documents = Rules::of(
        Arc::clone(catalog),
        Arc::clone(declared),
        reader_role,
        kind_roles,
        unset,
    )?;
    let read = crate::drift::read_rules(&feed.guard, &feed.database_url, &feed.publication).await?;
    let (rules, auth, accepted, boot_rules) = crate::rules::BootRules::read(
        documents,
        crate::rules::LiveRead::reading(catalog, Arc::clone(read.database())),
        pools.reader.clone(),
    )?;
    require_policy_tables(&pools.owner, &feed.publication, &auth, &feed.guard).await?;
    let watchers = WatcherContext::declared(catalog, declared, kind_roles.clone(), unset);
    let materializer = Materializer::builder(Arc::clone(catalog))
        .with_declared(Arc::clone(declared))
        .with_write_catalog(writable)
        .with_deployment(rules.deployment().clone())
        .with_policy_reach(Arc::new(auth.clone()))
        .with_caller(CallerMappings::of(reader_role, kind_roles, unset)?)
        .with_read_connector(engine_connector)
        .build()?;
    let write = pg_write_target::<D>(pools.reader.clone(), Arc::clone(catalog))
        .with_unset_settings(unset)
        .with_kind_roles(kind_roles.clone());
    let withdrawals =
        PgSnapshotSource::new(pools.owner, Arc::clone(catalog))?.with_unset_settings(unset);
    let rules = Arc::new(crate::rules::Coordinator::new(
        auth.clone(),
        rules,
        accepted,
        pools.reader,
    ));
    Ok(WriteSide {
        auth,
        materializer,
        watchers,
        rules,
        write,
        withdrawals,
        boot_rules,
    })
}

/// Report one change-stream or authorization retry, so reconnect churn and an
/// authorization outage are both visible to whatever the embedder already
/// runs.
fn log_reconnect(event: &ReconnectEvent<'_>) {
    let millis = |backoff: &Duration| u64::try_from(backoff.as_millis()).unwrap_or(u64::MAX);
    match event {
        ReconnectEvent::Retrying {
            attempt,
            backoff,
            error,
        } => tracing::warn!(
            attempt,
            backoff_ms = millis(backoff),
            error,
            "change stream lost, retrying"
        ),
        ReconnectEvent::GaveUp { attempts, error } => tracing::error!(
            attempts,
            error,
            "change stream gave up reconnecting, live delivery has stopped"
        ),
        ReconnectEvent::AuthRetrying {
            attempt,
            backoff,
            error,
        } => tracing::warn!(
            attempt,
            backoff_ms = millis(backoff),
            error,
            "authorization service unreachable, holding the event and retrying"
        ),
        ReconnectEvent::ReadRetrying {
            attempt,
            backoff,
            error,
        } => tracing::warn!(
            attempt,
            backoff_ms = millis(backoff),
            error,
            "computed read unreachable, holding the event and retrying"
        ),
    }
}

/// Revoke every login session when the feed reads from another cluster or the
/// slot resumed past the reconnect log, then record the cluster and settle the
/// log (R70 decisions 5 and 18, R122).
async fn settle_epoch<D: ConnettoSchema>(
    manager: &ServerManager<D>,
    service: &AuthService<D>,
    pool: &PgPool,
    check: StreamCheck,
) -> Result<(), SettleError> {
    let settled = crate::epoch::compare(pool, check.system).await?;
    if let Some(cause) = crate::epoch::revocation(settled, check) {
        let revoked = service.revoke_every_session().await?;
        tracing::error!(
            revoked,
            cause = %cause,
            "the database was restored or replaced, so every login session was revoked \
             and each device logs in again"
        );
    }
    // Recorded and settled only once the revocation held, so a failure meets
    // the same restore on the next try.
    if settled != crate::epoch::Epoch::Same {
        crate::epoch::record(pool, check.system).await?;
    }
    manager.settle_resume(check.resume).await?;
    Ok(())
}

/// The manager's post-boot wiring, the live-close hooks, the epoch settlement
/// and the boot's live rules.
async fn wire_manager<D: ConnettoSchema>(
    manager: &Arc<ServerManager<D>>,
    service: &AuthService<D>,
    guard: &Arc<RequestGuard>,
    pool: &PgPool,
    feed: &Feed,
    boot_rules: crate::rules::BootRules,
) -> Result<(), BuildError> {
    // Revoking a session closes its live connection rather than refusing its next handshake, so the close rides a spawned task.
    let revoke_manager = Arc::clone(manager);
    service.set_revocation_hook(Arc::new(move |session_id| {
        let manager = Arc::clone(&revoke_manager);
        tokio::spawn(async move {
            manager
                .close_session(session_id, FatalErrorReason::SessionRevoked)
                .await;
        });
    }));
    let ban_manager = Arc::clone(manager);
    guard.set_close_hook(Arc::new(move |user| {
        let manager = Arc::clone(&ban_manager);
        tokio::spawn(async move {
            manager.close_person(&user).await;
        });
    }));
    // A restore rewinds the session store with the rows, so the cluster and the slot settle before any route is returned (R70 decisions 5 and 10).
    let check = manager
        .check_before_stream(&feed.database_url, pool, &feed.slot)
        .await?;
    settle_epoch(manager, service, pool, check).await?;
    manager.settle_boot_rules(boot_rules).await?;
    Box::pin(manager.settle_durable(check.system)).await?;
    Ok(())
}

/// Where the change feed reads from.
struct Feed {
    database_url: String,
    slot: String,
    publication: String,
    /// The declared catalog every connect's guard judges, and the served one.
    guard: Arc<crate::drift::GuardCatalog>,
    drift_reconciliation: Option<Duration>,
}

/// The two pools the write side takes over.
struct Pools {
    owner: PgPool,
    reader: PgPool,
}

/// The reader pool's consumers, the pool, the file half, its sweep's stop
/// handle, the snapshot source, and the content store a download reads.
struct ReaderSide {
    pool: PgPool,
    signer: ContentSigner,
    file_router: Option<Router>,
    sweep: Option<BackgroundTask>,
    snapshot: PgSnapshotSource,
    files: Option<crate::portability::FileSource>,
}

/// The login and file routes' settings.
struct Routes {
    redirect_allowlist: Vec<String>,
    cookie_same_site: CookieSameSite,
    file_router: Option<Router>,
    cors_origins: Vec<String>,
}

/// The manager's policy, readers, writer and advertised schema.
struct WriteSide<D: ConnettoSchema> {
    auth: ServerAuth,
    materializer: Materializer<RuntimeWritableCatalog, PgReadConnector>,
    watchers: WatcherContext,
    rules: Arc<dyn crate::rules::RulesFollower>,
    write: PgWriteTarget<D>,
    withdrawals: PgSnapshotSource,
    /// The boot's read of the live rules, which the manager settles before the stream starts.
    boot_rules: crate::rules::BootRules,
}

/// The change-stream future, one reconnecting ingestion that closes every
/// session before returning a terminal outcome.
fn change_stream<D: ConnettoSchema>(
    manager: Arc<ServerManager<D>>,
    service: Arc<AuthService<D>>,
    pool: PgPool,
    feed: Feed,
    policy: ReconnectPolicy,
) -> ChangeStream {
    Box::pin(async move {
        let connect = |resume: ResumePoint| {
            let (url, slot, publication, guard, every) = (
                feed.database_url.clone(),
                feed.slot.clone(),
                feed.publication.clone(),
                Arc::clone(&feed.guard),
                feed.drift_reconciliation,
            );
            let (pool, manager, service) =
                (pool.clone(), Arc::clone(&manager), Arc::clone(&service));
            async move {
                let check = manager.check_before_stream(&url, &pool, &slot).await?;
                settle_epoch(&manager, &service, &pool, check).await?;
                // Read after the checks, which clear it on a changed timeline
                // or a skipped stretch.
                let config = PgStreamingConfig::new(url.clone(), slot, publication.clone())
                    .start(resume.get());
                let source =
                    crate::drift::connect_guarded(config, &guard, &url, &publication, every)
                        .await?;
                manager
                    .follow_live_rules(source.rules())
                    .await
                    .map_err(StreamConnectError::Rules)?;
                Box::pin(manager.settle_durable(check.system))
                    .await
                    .map_err(StreamConnectError::Durable)?;
                let source = Box::pin(source.start()).await?;
                manager
                    .watch_guard(source.refusals())
                    .await
                    .map_err(StreamConnectError::Refusals)?;
                Ok::<_, StreamConnectError>(source)
            }
        };
        match Box::pin(
            manager.ingest_with_reconnect(connect, &policy, |event| log_reconnect(&event)),
        )
        .await
        {
            Ok(()) => {
                // The source ended cleanly, which for a change stream is an
                // outcome the embedder has to act on, not a success, and the
                // sessions it would leave have no live delivery.
                close_every_session(&manager).await;
                Err(ServeError::ChangeStreamStopped(
                    "the change stream source ended".to_owned(),
                ))
            }
            // No restart of the stream changes what the deployment fixed (R6 decision 4).
            Err(
                err @ (SessionError::ChangeStreamUnusable(_)
                | SessionError::DriftUnserved(_)
                | SessionError::AuthorizationUnanswerable { .. }),
            ) => {
                close_every_session(&manager).await;
                Err(ServeError::ChangeStreamUnusable(err.to_string()))
            }
            Err(err) => {
                close_every_session(&manager).await;
                Err(ServeError::ChangeStreamStopped(err.to_string()))
            }
        }
    })
}

/// The change stream's feed and reconnect policy, beside the background loop
/// guards the builder spawned, carried as one param beside the shared
/// collaborators.
struct StreamWiring {
    feed: Feed,
    policy: ReconnectPolicy,
    lag_watch: Option<BackgroundTask>,
    sweep: Option<BackgroundTask>,
    status: Option<BackgroundTask>,
    push: Option<crate::PushWaker>,
}

/// The assembled server's parts, the three routers and the change stream.
fn assemble_parts<D: ConnettoSchema>(
    manager: Arc<ServerManager<D>>,
    service: Arc<AuthService<D>>,
    pool: PgPool,
    portability: Option<Arc<PortabilityState>>,
    registry: Arc<ProviderRegistry>,
    settings: Routes,
    wiring: StreamWiring,
) -> ServerParts<D> {
    let http_routes = auth_router(
        Arc::clone(&service),
        registry,
        RedirectPolicy::new(settings.redirect_allowlist),
        settings.cookie_same_site,
    )
    .merge(settings.file_router.unwrap_or_default())
    .layer(cors_layer(&settings.cors_origins));
    let sync_routes = ws::sync_routes(Arc::clone(&manager));
    let router = sync_routes.clone().merge(http_routes.clone());
    // The writer sweep is always on (R75 decision 5).
    let writer_sweep = spawn_writer_sweep(Arc::clone(&manager));

    ServerParts {
        router,
        sync_routes,
        http_routes,
        change_stream: change_stream(
            Arc::clone(&manager),
            Arc::clone(&service),
            pool.clone(),
            wiring.feed,
            wiring.policy,
        ),
        handle: ServerHandle {
            manager,
            service,
            pool,
            lag_watch: wiring.lag_watch,
            sweep: wiring.sweep,
            status: wiring.status,
            writer_sweep,
            push: wiring.push,
            portability,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Method, Request, StatusCode};
    use tower::{Layer, ServiceExt};

    #[tokio::test]
    async fn completion_observers_do_not_own_background_tasks() {
        use futures_util::FutureExt as _;

        for cancel in [false, true] {
            let (held, mut released) = tokio::sync::oneshot::channel::<()>();
            let (started, started_rx) = tokio::sync::oneshot::channel();
            let (finish, finish_rx) = tokio::sync::oneshot::channel::<()>();
            let task = BackgroundTask::new(tokio::spawn(async move {
                let _held = held;
                started.send(()).expect("the startup observer remains");
                let _ = finish_rx.await;
            }));
            tokio::time::timeout(Duration::from_secs(10), started_rx)
                .await
                .expect("the task starts within the bound")
                .expect("the task started");
            let completion = task.completion();
            let owner = task.clone();
            drop(task);
            assert!(completion.clone().now_or_never().is_none());
            if cancel {
                drop(owner);
            } else {
                finish.send(()).expect("the task remains running");
            }
            tokio::time::timeout(Duration::from_secs(10), completion.clone())
                .await
                .expect("the task finishes");
            assert_eq!(
                released.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Closed)
            );
            assert_eq!(completion.now_or_never(), Some(()));
        }
    }

    /// A caller carrying only an identity, which is what these mints exercise.
    fn identified(user_id: &str) -> connetto_core::auth::ContentCaller {
        connetto_core::auth::ContentCaller::new(
            Some(connetto_test_harness::ids::user(user_id)),
            Some(connetto_core::SessionId::from_token_hash(user_id)),
            None,
            connetto_core::BOT_LIST_WILDCARD.to_owned(),
        )
    }

    /// A pass slower than the cadence must delay the next pass by the missed
    /// time, not fire a burst of the passes it skipped (chapter 21, class C).
    #[tokio::test(start_paused = true)]
    async fn a_sweep_interval_drops_a_missed_period() {
        let mut ticker = sweep_interval(Duration::from_secs(60));
        ticker.tick().await;
        tokio::time::sleep(Duration::from_secs(180)).await;
        ticker.tick().await;
        let started = tokio::time::Instant::now();
        ticker.tick().await;
        assert!(
            started.elapsed() >= Duration::from_secs(59),
            "the next pass must be a full cadence away, not a catch-up burst"
        );
    }

    /// The deployment's tables in the order a deployment writes them, where
    /// core's tables sort ahead of `items` in a catalog.
    const NUMBERED: &str = "-- connetto:major 1\nCREATE TABLE items (id INT PRIMARY KEY, \
                            team INT); CREATE TABLE crew_members (team INT, member TEXT);";

    #[test]
    fn the_server_catalog_accepts_a_private_courier_audit_observation() {
        let mut materializer = crate::Materializer::builder(connetto_test_harness::catalog(
            &crate::schema::engine_ddl(NUMBERED),
        ))
        .build()
        .expect("the server catalog builds");
        materializer
            .register_courier_receipt(
                1,
                7,
                8,
                crate::reexec::ReadBudget::new(Duration::from_secs(5)),
            )
            .expect("the deployment audit table supports private observations");
    }

    /// A live database with a table of its own that sorts ahead of the
    /// declared ones numbers those differently, and startup maps each to the
    /// live table of its name.
    #[test]
    fn a_table_the_artifact_does_not_declare_shifts_no_other() {
        let ddl = crate::schema::engine_ddl(NUMBERED);
        let declared = connetto_test_harness::catalog(&ddl);
        let served = connetto_test_harness::catalog(&format!(
            "{ddl}\nCREATE TABLE aaa_extra (id INT PRIMARY KEY);"
        ));
        let id = subql::catalog_helpers::table_id::<subql::backend::Postgres>;
        assert_ne!(
            id(&declared, "items"),
            id(&served, "items"),
            "the extra table shifts the live numbering"
        );
        let guard = guard_catalog(Arc::clone(&declared), Arc::clone(&served))
            .expect("the further table is accepted");
        let names = |catalog: &PgDieselDatabase, ids: Vec<subql::TableId>| -> Vec<String> {
            ids.into_iter()
                .map(|table| {
                    subql::catalog_helpers::table_name::<Pg18>(catalog, table).expect("a table")
                })
                .collect()
        };
        let mapped: Vec<_> = guard.deployment_tables().collect();
        let every: Vec<_> = (0..)
            .zip(declared.tables())
            .map(|(table, _)| table)
            .collect();
        assert_eq!(names(&served, mapped), names(&declared, every));
    }

    /// A live database without core's tables cannot serve the artifact, so
    /// startup refuses and names a missing one.
    #[test]
    fn a_catalog_without_the_core_refuses_startup() {
        let declared = connetto_test_harness::catalog(&crate::schema::engine_ddl(NUMBERED));
        let served = connetto_test_harness::catalog(NUMBERED);
        let refused = guard_catalog(declared, served)
            .err()
            .expect("a database without core's tables is refused");
        assert!(
            matches!(&refused, BuildError::CatalogMismatch { table } if table == "account_events"),
            "{refused}"
        );
    }

    /// The artifact serves a live server of its own major whose database has
    /// its extensions, and startup names what differs otherwise.
    #[test]
    fn another_major_or_a_missing_extension_refuses_startup() {
        let artifact = connetto_test_harness::artifact(connetto_translate::Documents::new(
            NUMBERED,
            "",
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ))
        .expect("the documents translate");
        let served = |ddl: &str, server_major| crate::served::ServedDatabase {
            catalog: PgDieselDatabase::clone(&connetto_test_harness::catalog(ddl)),
            server_major,
        };
        require_same_server(&artifact, &served("", 18)).expect("the step's own server is accepted");
        let refused = require_same_server(&artifact, &served("", 17));
        assert!(
            matches!(
                refused,
                Err(BuildError::ServerMismatch {
                    artifact: 18,
                    live: 17
                })
            ),
            "{refused:?}"
        );
        let refused = require_same_server(&artifact, &served("DROP EXTENSION plpgsql;", 18));
        assert!(
            matches!(
                &refused,
                Err(BuildError::ExtensionMismatch { name, live: None, .. }) if name == "plpgsql"
            ),
            "{refused:?}"
        );
    }

    #[tokio::test]
    async fn an_unset_deployment_refuses_every_ticket() {
        let err = ContentTicketSigner::mint(
            &ContentSigner::None,
            &identified("u-1"),
            [0u8; 32],
            ContentVerb::Read,
            None,
        )
        .await
        .expect_err("no signer is configured");
        assert!(matches!(err, ContentSignerError::NotConfigured));
    }

    /// The password the redaction tests plant in a conninfo.
    const PLANTED: &str = "owner-secret";

    /// A conninfo for `user` carrying `password`, built at run time so the
    /// source holds no literal credential.
    fn conninfo(user: &str, password: &str) -> String {
        format!("postgres://{user}:{password}@127.0.0.1:1/db")
    }

    /// Whatever shape a conninfo has, its password never reaches the pool
    /// error's text, while the target stays named.
    #[test]
    fn a_pool_error_keeps_the_password_to_itself() {
        let source = diesel_async::pooled_connection::PoolError::ConnectionError(
            diesel::result::ConnectionError::BadConnection("refused".to_owned()),
        );
        let err = PoolError {
            url: redact_password(&conninfo("owner", PLANTED)),
            source,
        };
        assert!(
            !err.to_string().contains(PLANTED),
            "the pool error keeps the password to itself: {err}"
        );
        assert!(
            err.to_string().contains("127.0.0.1:1"),
            "but it still names the target: {err}"
        );
    }

    /// A conninfo with no password, or no userinfo at all, is redacted to
    /// itself, and a passworded one keeps its shape.
    #[test]
    fn redaction_leaves_a_passwordless_conninfo_alone() {
        assert_eq!(
            redact_password("postgres://owner@127.0.0.1:1/db"),
            "postgres://owner@127.0.0.1:1/db"
        );
        assert_eq!(
            redact_password("postgres://127.0.0.1:1/db"),
            "postgres://127.0.0.1:1/db"
        );
        assert_eq!(
            redact_password(&conninfo("owner", PLANTED)),
            conninfo("owner", "****")
        );
    }

    /// A password in a key-value conninfo, quoted or not and with backslash
    /// escapes, or in a URL's query string stays out of the redacted text and
    /// the `Debug` line alike.
    #[test]
    fn every_conninfo_form_keeps_its_password_out() {
        for form in [
            format!("host=localhost user=owner password={PLANTED} dbname=db"),
            format!("host=localhost password='{PLANTED} with spaces' dbname=db"),
            format!(r"host=localhost password='prefix\'{PLANTED}' dbname=db"),
            format!(r"host=localhost password='prefix\\\'{PLANTED}' dbname=db"),
            format!(r"host=localhost password=prefix\ {PLANTED} dbname=db"),
            format!("postgres://localhost/db?sslmode=disable&password={PLANTED}"),
            format!("postgresql://owner@localhost/db?password={PLANTED}&sslmode=disable"),
        ] {
            let redacted = redact_password(&form);
            assert!(!redacted.contains(PLANTED), "{form} redacted to {redacted}");
            assert!(
                redacted.contains("localhost"),
                "the target stays named: {redacted}"
            );
            let shown = format!("{:?}", Database::new(form.clone(), form.clone()));
            assert!(
                !shown.contains(PLANTED),
                "the Debug line keeps it out: {shown}"
            );
        }
    }

    /// The settings a deployment hands the builder keep their passwords, key
    /// material and client secrets out of the `Debug` line the builder and its
    /// pieces print, which names a provider the deployment built.
    #[test]
    fn the_builder_pieces_keep_their_secrets_out_of_their_debug_line() {
        let database = Database::new(
            conninfo("owner", PLANTED),
            conninfo("reader", "reader-secret"),
        );
        let keys = TokenKeys::from_pem(b"PRIVATE-PEM-BYTES".to_vec(), b"PUBLIC-PEM-BYTES".to_vec());
        let provider = OidcProvider::Generic(
            OidcProviderConfig::new(
                "dev",
                "dev-client",
                "https://idp.example",
                "https://app.example/callback",
            )
            .with_client_secret(Some("oidc-secret".to_owned())),
        );
        let built = crate::OAuthProvider::new(
            crate::OAuthProviderConfig::github(
                "built-github",
                "github-client",
                "https://app.example/cb",
            )
            .with_client_secret(Some("oauth-secret".to_owned())),
        )
        .expect("build the GitHub provider");
        let settings = ContentSettings {
            base_url: "http://127.0.0.1:8099".to_owned(),
            ttl: Duration::from_secs(60),
            read_ceiling: 1 << 20,
            grace: Duration::ZERO,
            cadence: Duration::from_secs(1),
            quota_identity: 0,
            storage_ceiling: 0,
            bandwidth_ceiling: 0,
            bandwidth_window_days: 30,
            warn_fraction: 0.8,
            ceiling_refresh: Duration::from_secs(10),
            owner_pool_size: 2,
            store: StoreSpec::Fs(std::env::temp_dir()),
            key: vec![191, 208, 187],
        };
        let builder = ServerBuilder::new(
            database,
            connetto_test_harness::artifact(connetto_translate::Documents::new(
                "-- connetto:major 1\nCREATE TABLE t (id INT PRIMARY KEY);",
                "",
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ))
            .expect("the documents translate"),
            keys,
        )
        .oidc_providers(vec![provider])
        .identity_provider(Arc::new(built))
        .content(Some(settings));
        let shown = format!("{builder:?}");
        for secret in [
            "owner-secret",
            "reader-secret",
            "PRIVATE-PEM-BYTES",
            "PUBLIC-PEM-BYTES",
            "oidc-secret",
            "oauth-secret",
            "[191, 208, 187]",
        ] {
            assert!(
                !shown.contains(secret),
                "the Debug line keeps its secrets: {shown}"
            );
        }
        assert!(
            shown.contains("\"built-github\""),
            "the Debug line names the built provider: {shown}"
        );
    }

    /// Credentials ride only the origins `CONNETTO_AUTH_CORS_ORIGINS` lists. A
    /// loopback page is still answered without being listed, and without
    /// credentials, whatever address the listener binds, so under
    /// `SameSite=None` no local page can spend a refresh cookie it was not
    /// listed for. A development page lists its own origin to carry one.
    #[tokio::test]
    async fn the_cors_layer_carries_credentials_only_for_trusted_origins() {
        async fn answer(listed: &[&str], origin: &str) -> axum::response::Response {
            let listed: Vec<String> = listed.iter().map(|&origin| origin.to_owned()).collect();
            let layer = cors_layer(&listed);
            let router = layer.layer(axum::Router::new().route(
                "/auth/refresh",
                axum::routing::post(|| async { StatusCode::NO_CONTENT }),
            ));
            router
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/auth/refresh")
                        .header("origin", origin)
                        .body(Body::empty())
                        .expect("request"),
                )
                .await
                .expect("response")
        }
        fn credentialed(response: &axum::response::Response) -> bool {
            response
                .headers()
                .get("access-control-allow-credentials")
                .is_some_and(|value| value == "true")
        }
        const APP: &str = "https://app.example";
        const DEV: &str = "http://127.0.0.1:5173";

        let trusted = answer(&[APP], APP).await;
        assert_eq!(
            trusted.headers()["access-control-allow-origin"],
            APP,
            "the configured origin is answered"
        );
        assert!(
            credentialed(&trusted),
            "and the answer permits the cookie to ride"
        );

        let unlisted = answer(&[APP], DEV).await;
        assert_eq!(
            unlisted.headers()["access-control-allow-origin"],
            DEV,
            "a loopback page is answered without being configured"
        );
        assert!(
            !credentialed(&unlisted),
            "but its cookie never rides until its origin is listed"
        );

        let listed = answer(&[APP, DEV], DEV).await;
        assert!(
            credentialed(&listed),
            "a development page that lists its origin carries the cookie"
        );

        for hostile in ["https://evil.example", "http://evil.localhost:5173"] {
            let answered = answer(&[APP], hostile).await;
            assert!(
                !answered
                    .headers()
                    .contains_key("access-control-allow-origin"),
                "{hostile} gets no answer, so the browser refuses it the response"
            );
            assert!(!credentialed(&answered), "and no credentials for {hostile}");
        }
    }

    /// The file routes mount on the same router the login endpoints answer
    /// on, under the same CORS layer, so an origin the deployment lists for
    /// logins uploads as well, a loopback page always may, and nothing else
    /// is handed a response.
    #[tokio::test]
    async fn the_file_routes_share_the_login_routes_cors_layer() {
        let file_routes =
            axum::Router::new().route("/files/{id}", axum::routing::get(|| async { "served" }));
        let app = axum::Router::new()
            .merge(file_routes)
            .layer(cors_layer(&["https://app.example".to_owned()]));

        let preflight = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/files/abc")
                    .header("origin", "https://app.example")
                    .header("access-control-request-method", "PUT")
                    .body(Body::empty())
                    .expect("a preflight request"),
            )
            .await
            .expect("the layer answers the preflight");
        assert_eq!(preflight.status(), StatusCode::OK);
        assert_eq!(
            allowed_origin(&preflight).as_deref(),
            Some("https://app.example"),
            "a listed origin may upload"
        );

        let served = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/files/abc")
                    .header("origin", "http://localhost:5173")
                    .body(Body::empty())
                    .expect("a get request"),
            )
            .await
            .expect("the merged router serves the file route");
        assert_eq!(served.status(), StatusCode::OK);
        assert_eq!(
            allowed_origin(&served).as_deref(),
            Some("http://localhost:5173"),
            "a loopback origin is always allowed"
        );

        let refused = app
            .oneshot(
                Request::builder()
                    .uri("/files/abc")
                    .header("origin", "https://elsewhere.example")
                    .body(Body::empty())
                    .expect("a get request"),
            )
            .await
            .expect("the router still serves the body");
        assert!(
            allowed_origin(&refused).is_none(),
            "an unlisted origin must not be handed the response"
        );
    }

    /// The `access-control-allow-origin` header, if the CORS layer granted one.
    fn allowed_origin(response: &axum::http::Response<Body>) -> Option<String> {
        response
            .headers()
            .get("access-control-allow-origin")
            .map(|value| value.to_str().expect("ascii header").to_owned())
    }
}
