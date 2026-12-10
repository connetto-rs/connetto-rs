//! Axum router, application state, and configuration.
//!
//! The public entry point is [`serve`], which runs preflight and then builds
//! the router.  [`router`] is intentionally private: callers must go through
//! [`serve`] so the server never accepts requests before its deployment
//! artifacts are verified.

use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use axum::{Router, extract::DefaultBodyLimit, routing};
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::bb8::Pool;

use crate::error::ServerError;
use crate::preflight::PreflightError;
use crate::schema::ConnettoFileSchema;
use crate::store::AnyStore;
use crate::ticket::TicketVerifier;
use crate::{preflight, serve as file_serve, upload};

/// Diesel-async bb8 connection pool over Postgres.
pub type DbPool = Pool<AsyncPgConnection>;

/// Two connection pools with different privilege levels.
///
/// `admin` connects as a role that owns the file-server tables (and bypasses
/// their RLS).  `reader` connects as the least-privilege file-server reader
/// role subject to RLS, used only for the needed-hashes query after
/// `set_config` threads the caller identity in.
pub struct AppPools {
    /// Owner/superuser pool for writes, refcount updates, and sweep.
    pub admin: DbPool,
    /// Reader-role pool for RLS-gated needed-hashes queries.
    pub reader: DbPool,
}

/// Application configuration shared across all request handlers.
///
/// Generic over `S: ConnettoFileSchema` so the table names chosen by the
/// deployment flow through every database operation without storing them at
/// runtime.
pub struct Config<S: ConnettoFileSchema> {
    /// Two-pool pair: admin for writes, reader for RLS-gated queries.
    pub pools: AppPools,
    /// Chunk storage backend.
    pub store: AnyStore,
    /// Verifies upload and download tickets.
    pub verifier: TicketVerifier,
    /// Grace window for the GC sweep.
    pub grace: Duration,
    /// The session settings this deployment's policies read the caller from.
    pub caller_settings: crate::caller::CallerSettings,
    /// R87 quotas and deployment ceilings.  Zero ceilings and a zero quota,
    /// the default, leave every request path exactly as R87 found it.
    pub quotas: crate::quotas::QuotaSettings,
    /// The cached deployment totals behind the ceiling checks, refreshed by
    /// the task `serve` spawns whenever any ceiling is configured.
    pub ceilings: crate::quotas::CeilingCache,
    /// Hears every carried upload once its commit is durable (R79 decision
    /// 17), `None` to record nothing.
    pub on_carried: Option<CarriedObserver>,
    /// Answers whether the login session a ticket names is still live, asked
    /// on every ticketed request before any pool connection is taken, so a
    /// logout or a revocation ends the session's tickets at their next
    /// request. A ticket naming no session is never asked about.
    pub sessions: Arc<dyn connetto_core::SessionLiveness>,
    /// Carries the schema type without a runtime value.
    pub _schema: PhantomData<fn() -> S>,
}

impl<S: ConnettoFileSchema> Config<S> {
    /// Verify `token` for `verb` and confirm the login session it names is
    /// still live, the admission every ticketed endpoint runs first.
    ///
    /// A session that ended answers [`ServerError::NotFound`], the answer for
    /// a file the caller may not see, so a refusal says nothing about the
    /// session.
    ///
    /// # Errors
    ///
    /// [`ServerError::Ticket`] for a ticket that does not verify,
    /// [`ServerError::NotFound`] for a session that ended, and
    /// [`ServerError::Liveness`] when the store cannot answer.
    pub(crate) async fn admit(
        &self,
        token: &str,
        verb: crate::ticket::Verb,
    ) -> Result<crate::ticket::TicketPayload, ServerError> {
        let ticket = self.verifier.verify_verb(token, verb)?;
        if let Some(session) = ticket.caller.session()
            && !self.sessions.session_is_live(session).await?
        {
            return Err(ServerError::NotFound);
        }
        Ok(ticket)
    }
}

/// One carried upload whose commit is durable: a device of another account
/// uploaded the file for its owner (R79 decision 17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedCommit {
    /// The committed file.
    pub file_id: [u8; 32],
    /// The account the file was uploaded for, which the manifest records.
    pub owner: rosetta_uuid::Uuid,
    /// The carrier's account.
    pub carrier: rosetta_uuid::Uuid,
    /// The carrier's login session, the one its ticket names.
    pub session: connetto_core::SessionId,
}

/// What a deployment hears each [`CarriedCommit`] through.
pub type CarriedObserver = Arc<dyn Fn(CarriedCommit) + Send + Sync>;

/// Shared state pointer passed to every axum handler.
pub type AppState<S> = Arc<Config<S>>;

/// Runs preflight, then builds and returns an axum [`Router`].
///
/// Preflight verifies every required deployment artifact (own tables, column
/// types, and the two deployment SQL functions) before the router is
/// constructed.  If any artifact is missing or misconfigured, this function
/// returns an error and no router is built.
///
/// Routes:
/// - `POST /files/{id}/intent` — declare a manifest and receive needed hashes
/// - `PUT /chunks/{hash}` — upload one chunk
/// - `POST /files/{id}/commit` — finalize the upload
/// - `GET /files/{id}` — range-aware download under a read ticket
///
/// # Errors
///
/// Returns `PreflightError::Pool` if a connection cannot be acquired from the admin or reader pool.
/// Returns any other `PreflightError` variant if a required deployment artifact is absent or misconfigured.
pub async fn serve<S: ConnettoFileSchema>(config: Config<S>) -> Result<Router, PreflightError> {
    let mut conn = config
        .pools
        .admin
        .get()
        .await
        .map_err(|e| PreflightError::Pool(e.to_string()))?;
    preflight::preflight::<S>(&mut conn).await?;
    drop(conn);
    let mut reader_conn = config
        .pools
        .reader
        .get()
        .await
        .map_err(|e| PreflightError::Pool(e.to_string()))?;
    preflight::preflight_reader::<S>(&mut reader_conn).await?;
    drop(reader_conn);
    if config.quotas.deployment_metered() {
        // Seed the cache before the first request can check it, and refuse
        // to serve when that seed fails: every check against the all-zero
        // default reads unlimited, so a metered deployment that never read
        // its numbers would enforce nothing while claiming to.  The steady
        // overshoot a successful seed allows is bounded by the cadence times
        // the deployment's throughput, which is what the cadence setting
        // documents.
        crate::quotas::refresh_once::<S>(&config.pools.admin, &config.quotas, &config.ceilings)
            .await
            .map_err(PreflightError::CeilingSeed)?;
        let pool = config.pools.admin.clone();
        let settings = config.quotas.clone();
        let cache = config.ceilings.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(settings.refresh);
            ticker.tick().await;
            loop {
                ticker.tick().await;
                if let Err(err) = crate::quotas::refresh_once::<S>(&pool, &settings, &cache).await {
                    tracing::warn!(error = %err, "ceiling refresh failed, last totals stay in force");
                }
            }
        });
    }
    Ok(router(config))
}

/// Builds the axum router without running preflight.
///
/// Private: all external callers must go through [`serve`] to ensure the
/// deployment artifacts are verified before the server accepts requests.
pub(crate) fn router<S: ConnettoFileSchema>(config: Config<S>) -> Router {
    // Largest chunk file-core can emit is MEDIA_PARAMS.max (16 MiB fixed
    // slab).  A 1 KiB margin covers HTTP framing.  Only the PUT route needs a
    // higher limit; all other routes keep axum's 2 MiB default.
    const PUT_CHUNK_LIMIT: usize = connetto_file_core::MEDIA_PARAMS.max as usize + 1024;
    let state: AppState<S> = Arc::new(config);
    Router::new()
        .route(
            "/files/{id}/intent",
            routing::post(upload::post_intent::<S>),
        )
        .route(
            "/chunks/{hash}",
            routing::put(upload::put_chunk::<S>).layer(DefaultBodyLimit::max(PUT_CHUNK_LIMIT)),
        )
        .route(
            "/files/{id}/commit",
            routing::post(upload::post_commit::<S>),
        )
        .route("/files/{id}", routing::get(file_serve::get_file::<S>))
        .with_state(state)
}
