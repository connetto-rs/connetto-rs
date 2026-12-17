//! connetto-server: the Subscription Materializer.
//!
//! The materializer is the server-side host that drives `subql` and turns its
//! per-consumer output into per-session wire output. `subql` owns CDC ingestion,
//! matching, event to patchset conversion, inbound apply, and the re-execution
//! state machine. This crate owns sessions, authorization, per-session patchset
//! assembly, the write path, the oplog and catchup, and all retry.
//!
//! * [`builder`] is the one assembly path. [`ServerBuilder`] names the
//!   collaborators a deployment hands over, [`ServerBuilder::build`] returns
//!   the parts (the merged router, the sync routes and the HTTP routes
//!   separately, the change-stream future, and the shutdown handle) and
//!   [`ServerParts::serve`] owns the serving lifecycle, which
//!   [`ServerBuilder::serve`] runs right after the build. The parts serve
//!   through one listener, the sync route at [`SYNC_PATH`] beside the login
//!   endpoints and the file routes.
//! * The assembled server authorizes rows through PostgreSQL.
//! * The production build takes the Postgres auth store and the persisted JWT
//!   keypair. Ephemeral key generation exists only behind the `test-seams`
//!   feature.
//! * The serving lifecycle closes every session when the shutdown signal or a
//!   terminal change-stream outcome arrives, and the library never ends the
//!   process, installs no signal handler and initializes no logging. Those
//!   belong to the program that embeds the [`ServerBuilder`].
//! * [`materializer`] holds the session-agnostic [`Materializer`] core that
//!   wraps one `subql` engine.
//! * the native [`Transport`](connetto_core::traits::Transport) implementations
//!   ([`LoopbackTransport`], [`WebSocketTransport`]) are re-exported from
//!   `connetto-core` behind its `native-transport` feature.
//! * [`session`] holds the [`SessionManager`], the per-session state machine,
//!   and the [`SnapshotSource`] seam.
//! * [`snapshot`] holds the Postgres-backed binary fill of that seam through
//!   `subql::emit::pgbinary_patchset`.
//!
//! See `docs/architecture/10-subscription-materializer.md` for the normative
//! boundary and `docs/architecture/subql.md` for the shipped `subql` surface.
// Proving the change stream's ingest future `Send` walks the select over the
// reconnecting ingest and the clock rereads, which nests deeper than 128.
#![recursion_limit = "256"]

pub mod abuse;
pub mod audit;
pub mod auth;
pub mod authn;
pub mod ban;
pub mod bots;
pub mod builder;
pub mod capability;
mod catalog_shapes;
pub mod counters;
pub mod courier;
#[doc(hidden)]
pub mod db_clock;
pub mod defaults;
pub mod device_cert;
pub mod drift;
pub mod durable;
pub mod epoch;
pub mod fence;
pub mod guard;
mod key_filter;
pub mod kind_grants;
mod manager_builder;
pub mod materializer;
pub mod oplog;
pub mod pk;
pub mod portability;
pub mod preflight;
mod provisional;
pub mod push;
pub mod reexec;
mod registration;
pub mod reserve;
pub mod row_view;
pub mod rules;
pub mod schema;
pub mod session;
pub mod slot;
pub mod snapshot;
pub mod throttle;
pub mod timeline;
pub mod write_target;
pub mod writer_schema;

pub use abuse::{
    AbuseConfig, AbuseConfigError, AbuseLimits, ConnectionLimits, Crossing, Enforcement,
    EnforcementFuture, EnforcementPolicy, PersonLimits, Signal,
};
pub use auth::{Authorization, Watcher, WatcherContext};
pub use ban::{Ban, BanError, BanFuture, BanStore, ConnettoBanSchema, NewBan, pg_ban_store};
pub use capability::{CapabilityIssuer, IssuedCapability, ShareError, ShareLevel};
pub use connetto_core::auth::CapabilityKey;
pub use courier::CourierEntry;
pub use fence::{ReadFence, Unseen, UnseenIds, snapshot_cursor, split_snapshot_cursor};
pub use guard::{BannedSessions, PersonCloseHook, RequestGuard};
pub use push::{
    ApnsAlert, ApnsCredentials, ApnsEnvironment, BindingRun, BindingState, ConnettoPushSchema,
    CredentialError, FcmCredentials, PushConfig, PushStore, PushWaker, VapidCredentials, Wake,
    WnsCredentials, pg_push_store,
};
// Re-exported because `ShareError::NotWritable` names one, so an application
// matching on a refused verb can spell its type.
pub use subql::visibility::WriteOp;
// Re-exported so `connetto_schema!` can name it as
// `$crate::SessionId` in a consumer's crate, which need not depend on
// connetto-core directly.
pub use audit::MintedKey;
pub use authn::http::{
    BROWSER_CLIENT, CLIENT_KIND_HEADER, CookieSameSite, RedirectPolicy, auth_router,
    is_loopback_host,
};
pub use authn::{
    AssuranceRequirement, AuthCodes, AuthConfig, AuthError, AuthHooks, AuthService, AuthStoreError,
    CommittedNotice, ConnettoHandshakeAuthority, DefaultAuthHooks, DeviceEnrolled, DeviceRevoked,
    EndCause, GenericOidcProvider, HookError, HookFuture, IdentityProvider, IssuedAuthCode,
    IssuedSession, LivenessError, LoginRedirect, LoginRequest, OAuthEndpoints, OAuthProvider,
    OAuthProviderConfig, OidcProviderConfig, PendingLogin, PendingLogins, ProviderError,
    ProviderRegistry, RefreshLifetimes, RefreshOutcome, ResolvedIdentity, RetainedProviderToken,
    SessionDescriber, SessionOrigin, SessionRecord, SessionRow, SessionsEnded, SignedIn,
    StoredProviderToken, TokenAuthority, TokenError, TokenPair, VerifiedClaims, VerifiedLogin,
    VerifiedSession, deterministic_uuid,
};
pub use authn::{ConnettoStoreSchema, DbAuthStore};
pub use bots::InstalledApp;
pub use builder::Ended;
pub use builder::{
    BackgroundCompletion, BuildError, ChangeStream, ContentBuildError, ContentSettings,
    ContentSigner, ContentSignerError, PoolError, SHUTDOWN_GRACE, SYNC_PATH, ServeError,
    ServerBuilder, ServerHandle, ServerParts, SessionWrites, SessionsError, SignedInPlace,
};
pub use connetto_core::SessionId;
pub use connetto_core::transport::{
    LoopbackError, LoopbackTransport, WebSocketError, WebSocketTransport, loopback,
};
#[cfg(feature = "content")]
#[doc(hidden)]
pub use connetto_file_server as __files;
#[cfg(feature = "test-seams")]
pub use manager_builder::ManagerBuilder;
#[cfg(feature = "test-seams")]
pub use materializer::MaterializerBuilder;
pub use materializer::{
    CallerMappings, ComputedCapture, ComputedChange, Dispatched, Drained, FoldSeeded, MatchedPatch,
    Materializer, MaterializerError, ReadConnector, Registration, RequestCaller,
    RuntimeVersionColumn, RuntimeWritableCatalog, RuntimeWritableCatalogBuilder, SeedPlan,
    SqliteRegistration, TranslatedQuery,
};
pub use oplog::{
    CatchupDecision, ChangeOp, ChangeRecord, Commits, InMemoryOplog, Oplog, OplogConfig,
    catchup_decision,
};
pub use oplog::{PgOplog, PgOplogError};
pub use preflight::{Artifact, PreflightError};
pub use reexec::{
    ConnettoReadSetup, FailedRead, NoConnector, PgReadConnector, ReadBudget, ReadFailure,
};
pub use reserve::{ReaderGate, ReaderReserve};
#[doc(hidden)]
pub use rosetta_uuid;
pub use row_view::ValuesRow;
pub use schema::ConnettoSchema;
pub use session::{
    FailedAuthorization, NoSigner, PageKey, PageSpec, ReconnectEvent, ReconnectPolicy, ResumePoint,
    SessionConfig, SessionError, SessionManager, SlotResume, SnapshotEstimate, SnapshotPage,
    SnapshotSource, StreamCheck, StreamCheckError, TermSeedRead, subject_set_reach,
};
pub use slot::{SlotError, SlotLag};
pub use snapshot::{PgSnapshotSource, RowSource, SnapshotError, SourceRow};
pub use throttle::{Limit, ReadLimits, ThrottleConfig, Tier, TierLimits};
pub use timeline::{Position, TimelineError, TimelineHistory};
pub use write_target::{PgWriteTarget, pg_write_target};
pub use writer_schema::{SettlePath, SettledOutcome, SettledRow, WriterRow};
