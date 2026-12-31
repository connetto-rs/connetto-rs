//! Sessions and rotating refresh credentials through the core account service.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::SystemTime;

use connetto_core::SessionId;
use connetto_core::auth::AuthContext;
use connetto_schema::authz_login_refresh::LoginRefresh;
use connetto_schema::login_provider_tokens_model::{
    GetLoginProviderTokenAccessToken as _, GetLoginProviderTokenExpiresAt as _,
    GetLoginProviderTokenRefreshToken as _, GetLoginProviderTokenTokenIssuer as _,
    LoginProviderToken,
};
use connetto_schema::login_sessions_model::{
    GetLoginSessionAbsoluteDeadline as _, GetLoginSessionCurrentRefreshHash as _,
    GetLoginSessionIdleDeadline as _, GetLoginSessionRevokedAt as _, GetLoginSessionUserId as _,
    GetLoginSessionVerifiedEmail as _, LoginSession,
};
use diesel::OptionalExtension as _;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncConnection as _, AsyncPgConnection, RunQueryDsl};
use futures_util::TryStreamExt as _;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::hooks::{AuthHooks, CommittedNotice, EndCause, HookError, SessionsEnded, SignedIn};
use super::identity::VerifiedClaims;
use super::provider::{RetainedProviderToken, StoredProviderToken};
use super::schema::{self, SessionRecord, identifier, instant, interval, session_id};
use super::token::RefreshLifetimes;
use crate::ban::{BanError, BanStore, lock_account};
use crate::capability::{ServiceRole, act_as, reset_role};
use crate::schema::ConnettoSchema;

/// The verified provider identity used to resolve an account.
#[derive(Debug, Clone)]
pub struct ResolvedIdentity {
    /// The verified issuer.
    pub issuer: String,
    /// The issuer-local subject.
    pub subject: String,
    /// The verified email address.
    pub email: Option<String>,
    /// The provider's display name.
    pub name: Option<String>,
    /// The authentication methods used.
    pub amr: Vec<String>,
    /// The authentication context class.
    pub acr: Option<String>,
}

impl ResolvedIdentity {
    /// Build the verified claims supplied to the account hook.
    #[must_use]
    pub fn verified_claims(&self) -> VerifiedClaims {
        VerifiedClaims {
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
            email: self.email.clone(),
            name: self.name.clone(),
            amr: self.amr.clone(),
            acr: self.acr.clone(),
        }
    }
}

/// The configured provider that verified a sign-in.
#[derive(Debug, Clone)]
pub struct SessionOrigin {
    /// The configured provider name.
    pub provider: String,
}

/// A new session and its first refresh credential.
#[derive(Debug, Clone)]
pub struct IssuedSession {
    /// The session identifier.
    pub session_id: SessionId,
    /// The account carried by access tokens.
    pub context: AuthContext,
    /// The initial refresh token.
    pub refresh_token: String,
    /// The earlier of the idle and absolute deadlines.
    pub session_expires_at: SystemTime,
    /// The database creation time.
    pub created_at: SystemTime,
}

/// A rotated refresh credential and its account.
#[derive(Debug, Clone)]
pub struct RefreshOutcome {
    /// The refreshed session.
    pub session_id: SessionId,
    /// The account carried by access tokens.
    pub context: AuthContext,
    /// The replacement refresh token.
    pub refresh_token: String,
    /// The earlier of the idle and absolute deadlines.
    pub session_expires_at: SystemTime,
    /// The verified email the session's login kept.
    pub verified_email: Option<String>,
}

/// A refused authentication operation or storage failure.
#[derive(Debug, thiserror::Error)]
pub enum AuthStoreError {
    /// The session is unknown, revoked or malformed.
    #[error("no such session")]
    NotFound,
    /// A session deadline has passed.
    #[error("refresh token expired")]
    Expired,
    /// A rotated-out credential revoked its session.
    #[error("refresh token reuse detected, session revoked")]
    Reuse {
        /// The revoked session.
        session_id: SessionId,
    },
    /// An application hook refused the transaction.
    #[error(transparent)]
    Hook(#[from] HookError),
    /// The account is blocked.
    #[error("the identity is banned")]
    Banned,
    /// The ban list could not be read.
    #[error("the ban list could not be read: {0}")]
    BanList(#[from] BanError),
    /// The backing store failed.
    #[error("auth store backend error: {0}")]
    Backend(String),
}

impl From<diesel::result::Error> for AuthStoreError {
    fn from(error: diesel::result::Error) -> Self {
        backend(error)
    }
}

/// Convert a backend failure to the public error.
fn backend(error: impl core::fmt::Display) -> AuthStoreError {
    AuthStoreError::Backend(error.to_string())
}

/// Generate a fresh refresh secret.
fn new_refresh_secret() -> String {
    format!(
        "{}{}",
        Uuid::new_v4().as_simple(),
        Uuid::new_v4().as_simple()
    )
}

/// Hash a refresh secret for storage.
fn hash_secret(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

/// Compare refresh hashes without a data-dependent early exit.
fn hashes_match(presented: &[u8], stored: &[u8]) -> bool {
    use subtle::ConstantTimeEq as _;
    presented.ct_eq(stored).into()
}

/// Encode a refresh credential for the wire.
fn format_refresh(session: SessionId, secret: &str) -> String {
    format!("{session}.{secret}")
}

/// Decode a wire refresh credential.
pub(crate) fn split_refresh(token: &str) -> Option<(SessionId, &str)> {
    let (identifier, secret) = token.split_once('.')?;
    Some((identifier.parse().ok()?, secret))
}

/// The most characters `login_sessions.verified_email` holds, the bound of
/// `invitations.email`.
const LONGEST_EMAIL: usize = 320;

/// The email a new session keeps, none for one no invitation can name.
fn session_email(email: Option<&str>) -> Option<&str> {
    email.filter(|email| !email.is_empty() && email.chars().count() <= LONGEST_EMAIL)
}

/// Whether a session is live, and the email its login's provider verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Liveness {
    /// Unknown, revoked or past a deadline.
    Ended,
    /// Live, binding the email its login kept.
    Live {
        /// The session's email, `None` when its login gave none.
        verified_email: Option<String>,
    },
}

impl Liveness {
    /// Whether the session is live.
    pub(crate) const fn is_live(&self) -> bool {
        matches!(self, Self::Live { .. })
    }
}

/// The email of `user`'s newest live session, `None` when the user holds no
/// live session or that session's login kept none, read as `account_service`
/// in the caller's transaction.
pub(crate) async fn newest_session_email_in(
    connection: &mut AsyncPgConnection,
    user: &rosetta_uuid::Uuid,
) -> diesel::QueryResult<Option<String>> {
    act_as(connection, ServiceRole::Account).await?;
    // Oldest first, so the newest is the last row.
    let newest = diesel::select(schema::login_sessions_of(*user))
        .load_stream::<schema::SessionRow>(connection)
        .await?
        .try_fold(None, |_, row| std::future::ready(Ok(Some(row))))
        .await?;
    reset_role(connection).await?;
    newest
        .map(schema::model::<connetto_schema::login_sessions::SqlType, LoginSession>)
        .transpose()
        .map(|session| session.and_then(|session| session.verified_email().clone()))
}

/// Judge a stored session against the transaction's database clock.
fn live(session: &LoginSession, now: schema::Instant) -> Result<bool, AuthStoreError> {
    let now = SystemTime::from(now);
    Ok(session.revoked_at().is_none()
        && instant(*session.idle_deadline())? > now
        && instant(*session.absolute_deadline())? > now)
}

/// Read the earlier session deadline.
fn expiry(session: &LoginSession) -> Result<SystemTime, AuthStoreError> {
    Ok(instant(
        *session.idle_deadline().min(session.absolute_deadline()),
    )?)
}

/// The core account store with deployment hooks and push cleanup.
pub struct DbAuthStore<D: ConnettoSchema> {
    pool: Pool<AsyncPgConnection>,
    lifetimes: RefreshLifetimes,
    hooks: Arc<dyn AuthHooks<D>>,
    push: bool,
}

impl<D: ConnettoSchema> DbAuthStore<D> {
    /// Build an account store over its login pool and application hooks.
    #[must_use]
    pub fn new(
        pool: Pool<AsyncPgConnection>,
        lifetimes: RefreshLifetimes,
        hooks: Arc<dyn AuthHooks<D>>,
    ) -> Self {
        Self {
            pool,
            lifetimes,
            hooks,
            push: false,
        }
    }

    /// Enable push-binding cleanup when sessions end.
    #[must_use]
    pub fn with_push(mut self, enabled: bool) -> Self {
        self.push = enabled;
        self
    }

    /// Return the application's transactional hooks.
    #[must_use]
    pub fn hooks(&self) -> &dyn AuthHooks<D> {
        &*self.hooks
    }

    /// Return the pool for operations spanning application tables.
    pub(crate) fn pool(&self) -> &Pool<AsyncPgConnection> {
        &self.pool
    }

    /// Clean up push bindings and notify hooks for sessions already revoked by core.
    pub(crate) async fn ended_in(
        &self,
        connection: &mut AsyncPgConnection,
        user: &rosetta_uuid::Uuid,
        sessions: &[SessionId],
        cause: EndCause,
    ) -> Result<(), AuthStoreError> {
        if sessions.is_empty() {
            return Ok(());
        }
        if self.push {
            <D::Push as crate::push::ConnettoPushSchema>::forget(connection, sessions).await?;
        }
        self.hooks
            .sessions_ended(
                connection,
                &SessionsEnded {
                    user_id: user,
                    sessions,
                    cause,
                },
            )
            .await?;
        Ok(())
    }

    /// Complete a device revocation whose session core already ended.
    pub(crate) async fn device_ended_in(
        &self,
        connection: &mut AsyncPgConnection,
        user: &rosetta_uuid::Uuid,
        session: SessionId,
    ) -> Result<(), AuthStoreError> {
        self.ended_in(connection, user, &[session], EndCause::Revoked)
            .await
    }

    /// Deliver the post-commit notice for ended sessions.
    pub(crate) fn tell_ended(
        &self,
        user: &rosetta_uuid::Uuid,
        sessions: &[SessionId],
        cause: EndCause,
    ) {
        if !sessions.is_empty() {
            self.hooks.committed(CommittedNotice::SessionsEnded {
                user_id: *user,
                sessions: sessions.to_vec(),
                cause,
            });
        }
    }

    /// End an account's sessions inside the caller's transaction.
    pub(crate) async fn end_all_of_in(
        &self,
        connection: &mut AsyncPgConnection,
        user: &rosetta_uuid::Uuid,
        keep: Option<SessionId>,
        cause: EndCause,
    ) -> Result<Vec<SessionId>, AuthStoreError> {
        let live = Self::live_sessions_in(connection, user)
            .await?
            .into_iter()
            .collect::<std::collections::HashSet<_>>();
        act_as(connection, ServiceRole::Account).await?;
        // Core also revokes lapsed sessions, which were never live to end.
        let sessions = diesel::select(schema::revoke_login_sessions(
            *user,
            schema::session_end(cause),
            keep.map(identifier),
        ))
        .load_stream::<rosetta_uuid::Uuid>(connection)
        .await?
        .map_ok(session_id)
        .try_filter(|session| std::future::ready(live.contains(session)))
        .try_collect::<Vec<_>>()
        .await?;
        reset_role(connection).await?;
        self.ended_in(connection, user, &sessions, cause).await?;
        Ok(sessions)
    }

    /// The account's unrevoked and unexpired sessions, read in the caller's
    /// transaction.
    pub(crate) async fn live_sessions_in(
        connection: &mut AsyncPgConnection,
        user: &rosetta_uuid::Uuid,
    ) -> Result<Vec<SessionId>, AuthStoreError> {
        act_as(connection, ServiceRole::Account).await?;
        let live = diesel::select(schema::login_sessions_of(*user))
            .load_stream::<schema::SessionRow>(connection)
            .await?
            .and_then(async |row| {
                schema::model::<connetto_schema::login_sessions::SqlType, LoginSession>(row)
                    .map(|session| session_id(*diesel::Identifiable::id(&session)))
            })
            .try_collect::<Vec<_>>()
            .await?;
        reset_role(connection).await?;
        Ok(live)
    }

    /// Revoke a session and check its owner under the revocation's lock.
    async fn end_in(
        &self,
        connection: &mut AsyncPgConnection,
        session: SessionId,
        owner: Option<&rosetta_uuid::Uuid>,
        cause: EndCause,
    ) -> Result<Option<rosetta_uuid::Uuid>, AuthStoreError> {
        let result = connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                act_as(connection, ServiceRole::Account).await?;
                let changed = diesel::select(schema::revoke_login_session(
                    identifier(session),
                    schema::session_end(cause),
                ))
                .get_result::<bool>(connection)
                .await?;
                let user = if changed {
                    let row = schema::session(connection, session)
                        .await?
                        .ok_or(AuthStoreError::NotFound)?;
                    if owner.is_some_and(|owner| row.user_id() != owner) {
                        return Err(AuthStoreError::NotFound);
                    }
                    Some(*row.user_id())
                } else {
                    None
                };
                reset_role(connection).await?;
                if let Some(user) = &user {
                    self.ended_in(connection, user, &[session], cause).await?;
                }
                Ok(user)
            })
            .await;
        match result {
            Err(AuthStoreError::NotFound) => Ok(None),
            result => result,
        }
    }

    /// End a session only when its locked owner matches the caller.
    pub(crate) async fn end_owned_in(
        &self,
        connection: &mut AsyncPgConnection,
        user: &rosetta_uuid::Uuid,
        session: SessionId,
        cause: EndCause,
    ) -> Result<bool, AuthStoreError> {
        Ok(self
            .end_in(connection, session, Some(user), cause)
            .await?
            .is_some())
    }

    /// End a session inside the caller's transaction.
    pub(crate) async fn revoke_in(
        &self,
        connection: &mut AsyncPgConnection,
        session: SessionId,
        cause: EndCause,
    ) -> Result<Option<rosetta_uuid::Uuid>, AuthStoreError> {
        self.end_in(connection, session, None, cause).await
    }

    /// Read a session record inside the caller's transaction.
    pub(crate) async fn session_record_in(
        connection: &mut AsyncPgConnection,
        session: SessionId,
    ) -> Result<Option<SessionRecord>, AuthStoreError> {
        connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                act_as(connection, ServiceRole::Account).await?;
                let record = schema::session(connection, session)
                    .await?
                    .as_ref()
                    .map(schema::record)
                    .transpose()?;
                reset_role(connection).await?;
                Ok(record)
            })
            .await
    }

    /// Read session liveness and email without extending its lifetime.
    pub(crate) async fn session_liveness_in(
        connection: &mut AsyncPgConnection,
        session: SessionId,
    ) -> Result<Liveness, AuthStoreError> {
        connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                act_as(connection, ServiceRole::Account).await?;
                let row = diesel::select((
                    schema::login_session(identifier(session)),
                    schema::database_now(),
                ))
                .get_result::<(schema::SessionRow, schema::Instant)>(connection)
                .await
                .optional()?;
                let liveness = match row {
                    Some((row, now)) => {
                        let session = schema::model::<
                            connetto_schema::login_sessions::SqlType,
                            LoginSession,
                        >(row)?;
                        if live(&session, now)? {
                            Liveness::Live {
                                verified_email: session.verified_email().clone(),
                            }
                        } else {
                            Liveness::Ended
                        }
                    }
                    None => Liveness::Ended,
                };
                reset_role(connection).await?;
                Ok(liveness)
            })
            .await
    }

    /// Check session liveness while retaining its lock in the caller's transaction.
    pub(crate) async fn locked_session_live_in(
        connection: &mut AsyncPgConnection,
        session: SessionId,
    ) -> Result<bool, AuthStoreError> {
        connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                act_as(connection, ServiceRole::Account).await?;
                let alive = diesel::select(schema::lock_login_session(identifier(session)))
                    .get_result::<bool>(connection)
                    .await?;
                reset_role(connection).await?;
                Ok(alive)
            })
            .await
    }

    /// Create a session and run the sign-in hook in one transaction.
    ///
    /// # Errors
    /// Returns an error when the account, service or application hook refuses the sign-in.
    pub async fn sign_in(
        &self,
        identity: &ResolvedIdentity,
        origin: SessionOrigin,
        retained: Option<&RetainedProviderToken>,
        bans: Option<&dyn BanStore>,
    ) -> Result<(IssuedSession, SessionRecord), AuthStoreError> {
        let claims = identity.verified_claims();
        let secret = new_refresh_secret();
        let current_refresh_hash = hash_secret(&secret);
        let session = SessionId::from_uuid(Uuid::new_v4());
        let mut connection = self.pool.get().await.map_err(backend)?;
        let (record, expires_at) = connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                let user = self.hooks.user_for(connection, &claims).await?;
                lock_account(connection, &user).await?;
                if let Some(bans) = bans
                    && bans
                        .check(connection, &user)
                        .await?
                        .is_some_and(|ban| ban.applies)
                {
                    return Err(AuthStoreError::Banned);
                }
                act_as(connection, ServiceRole::Account).await?;
                diesel::select(schema::create_login_session(
                    identifier(session),
                    user,
                    current_refresh_hash.as_slice(),
                    schema::deadline(
                        schema::database_now(),
                        interval(
                            self.lifetimes
                                .idle_window()
                                .min(self.lifetimes.absolute_ceiling()),
                        )?,
                    ),
                    schema::deadline(
                        schema::database_now(),
                        interval(self.lifetimes.absolute_ceiling())?,
                    ),
                    &origin.provider,
                    &identity.issuer,
                    session_email(identity.email.as_deref()),
                ))
                .execute(connection)
                .await?;
                let row = schema::session(connection, session)
                    .await?
                    .ok_or(AuthStoreError::NotFound)?;
                let record = schema::record(&row)?;
                let expires_at = expiry(&row)?;
                reset_role(connection).await?;
                if let Some(token) = retained {
                    Self::retain(connection, session, token).await?;
                }
                self.hooks
                    .signed_in(
                        connection,
                        &SignedIn {
                            user_id: &record.user_id,
                            claims: &claims,
                            session: &record,
                        },
                    )
                    .await?;
                Ok((record, expires_at))
            })
            .await?;
        Ok((
            IssuedSession {
                session_id: session,
                context: AuthContext {
                    user_id: record.user_id,
                },
                refresh_token: format_refresh(session, &secret),
                session_expires_at: expires_at,
                created_at: record.created_at,
            },
            record,
        ))
    }

    /// Read a session's origin and refresh history.
    ///
    /// # Errors
    /// Returns an error when the core reader fails.
    pub async fn session_record(
        &self,
        session: SessionId,
    ) -> Result<Option<SessionRecord>, AuthStoreError> {
        let mut connection = self.pool.get().await.map_err(backend)?;
        Self::session_record_in(&mut connection, session).await
    }

    /// List an account's live sessions in creation order.
    ///
    /// # Errors
    /// Returns an error when the core reader fails.
    pub async fn sessions_of(
        &self,
        user: &rosetta_uuid::Uuid,
    ) -> Result<Vec<SessionRecord>, AuthStoreError> {
        let mut connection = self.pool.get().await.map_err(backend)?;
        connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                act_as(connection, ServiceRole::Account).await?;
                let records = diesel::select(schema::login_sessions_of(*user))
                    .load_stream::<schema::SessionRow>(connection)
                    .await?
                    .and_then(async |row| {
                        schema::record(&schema::model::<
                            connetto_schema::login_sessions::SqlType,
                            LoginSession,
                        >(row)?)
                    })
                    .try_collect()
                    .await?;
                reset_role(connection).await?;
                Ok(records)
            })
            .await
    }

    /// End a session owned by the account and notify its hooks.
    ///
    /// # Errors
    /// Returns an error when revocation or a hook fails.
    pub async fn end_owned(
        &self,
        user: &rosetta_uuid::Uuid,
        session: SessionId,
        cause: EndCause,
    ) -> Result<bool, AuthStoreError> {
        let mut connection = self.pool.get().await.map_err(backend)?;
        let ended = self
            .end_owned_in(&mut connection, user, session, cause)
            .await?;
        if ended {
            self.tell_ended(user, &[session], cause);
        }
        Ok(ended)
    }

    /// End an account's sessions except the exemption and notify its hooks.
    ///
    /// # Errors
    /// Returns an error when revocation or a hook fails.
    pub async fn end_all_of(
        &self,
        user: &rosetta_uuid::Uuid,
        keep: Option<SessionId>,
        cause: EndCause,
    ) -> Result<Vec<SessionId>, AuthStoreError> {
        let mut connection = self.pool.get().await.map_err(backend)?;
        let ended = connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                self.end_all_of_in(connection, user, keep, cause).await
            })
            .await?;
        self.tell_ended(user, &ended, cause);
        Ok(ended)
    }

    /// Check a session against revocation and database deadlines.
    ///
    /// # Errors
    /// Returns an error when the core reader fails.
    pub async fn session_is_live(&self, session: SessionId) -> Result<bool, AuthStoreError> {
        Ok(self.session_liveness(session).await?.is_live())
    }

    /// Check a session as [`session_is_live`](Self::session_is_live) does,
    /// answering the email a live one binds.
    pub(crate) async fn session_liveness(
        &self,
        session: SessionId,
    ) -> Result<Liveness, AuthStoreError> {
        let mut connection = self.pool.get().await.map_err(backend)?;
        Self::session_liveness_in(&mut connection, session).await
    }

    /// Rotate a refresh credential, committing replay revocation before reporting reuse.
    ///
    /// # Errors
    /// Returns the core refusal mapped to its authentication error or a storage or hook failure.
    pub async fn rotate_refresh(
        &self,
        refresh_token: &str,
    ) -> Result<RefreshOutcome, AuthStoreError> {
        let (session, secret) = split_refresh(refresh_token).ok_or(AuthStoreError::NotFound)?;
        let presented_hash = hash_secret(secret);
        let next_secret = new_refresh_secret();
        let next_hash = hash_secret(&next_secret);
        let mut connection = self.pool.get().await.map_err(backend)?;
        let (outcome, replayed_user) = connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                act_as(connection, ServiceRole::Account).await?;
                let result = diesel::select(schema::refresh_login_session(
                    identifier(session),
                    presented_hash.as_slice(),
                    next_hash.as_slice(),
                    schema::deadline(
                        schema::database_now(),
                        interval(self.lifetimes.idle_window())?,
                    ),
                ))
                .get_result::<LoginRefresh>(connection)
                .await?;
                match result {
                    LoginRefresh::Rotated => {
                        let row = schema::session(connection, session)
                            .await?
                            .ok_or(AuthStoreError::NotFound)?;
                        reset_role(connection).await?;
                        Ok((
                            Ok(RefreshOutcome {
                                session_id: session,
                                context: AuthContext {
                                    user_id: *row.user_id(),
                                },
                                refresh_token: format_refresh(session, &next_secret),
                                session_expires_at: expiry(&row)?,
                                verified_email: row.verified_email().clone(),
                            }),
                            None,
                        ))
                    }
                    LoginRefresh::Replayed => {
                        let row = schema::session(connection, session)
                            .await?
                            .ok_or(AuthStoreError::NotFound)?;
                        let user = *row.user_id();
                        reset_role(connection).await?;
                        self.ended_in(connection, &user, &[session], EndCause::TokenReplayed)
                            .await?;
                        Ok((
                            Err(AuthStoreError::Reuse {
                                session_id: session,
                            }),
                            Some(user),
                        ))
                    }
                    LoginRefresh::Lapsed
                    | LoginRefresh::Blocked
                    | LoginRefresh::Unknown
                    | LoginRefresh::Revoked => {
                        reset_role(connection).await?;
                        let error = match result {
                            LoginRefresh::Lapsed => AuthStoreError::Expired,
                            LoginRefresh::Blocked => AuthStoreError::Banned,
                            _ => AuthStoreError::NotFound,
                        };
                        Ok((Err(error), None))
                    }
                }
            })
            .await?;
        if let Some(user) = replayed_user {
            self.tell_ended(&user, &[session], EndCause::TokenReplayed);
        }
        outcome
    }

    /// Revoke one session and notify its hooks.
    ///
    /// # Errors
    /// Returns an error when revocation or a hook fails.
    pub async fn revoke_session(
        &self,
        session: SessionId,
        cause: EndCause,
    ) -> Result<Option<rosetta_uuid::Uuid>, AuthStoreError> {
        let mut connection = self.pool.get().await.map_err(backend)?;
        let user = self.revoke_in(&mut connection, session, cause).await?;
        if let Some(user) = &user {
            self.tell_ended(user, &[session], cause);
        }
        Ok(user)
    }

    /// Revoke all sessions and erase provider tokens after a database restore.
    ///
    /// # Errors
    /// Returns an error when revocation or a hook fails.
    pub async fn revoke_every_session(&self) -> Result<u64, AuthStoreError> {
        let mut connection = self.pool.get().await.map_err(backend)?;
        let cause = EndCause::DatabaseRestored;
        let accounts = connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                act_as(connection, ServiceRole::Account).await?;
                let accounts = diesel::select(schema::revoke_every_login_session())
                    .load_stream::<(rosetta_uuid::Uuid, rosetta_uuid::Uuid)>(connection)
                    .await?
                    .try_fold(
                        BTreeMap::<_, Vec<_>>::new(),
                        async |mut accounts, (user, session)| {
                            accounts.entry(user).or_default().push(session_id(session));
                            Ok(accounts)
                        },
                    )
                    .await?;
                reset_role(connection).await?;
                if self.push {
                    <D::Push as crate::push::ConnettoPushSchema>::forget_every(connection).await?;
                }
                for (user, sessions) in &accounts {
                    self.hooks
                        .sessions_ended(
                            connection,
                            &SessionsEnded {
                                user_id: user,
                                sessions,
                                cause,
                            },
                        )
                        .await?;
                }
                Ok(accounts)
            })
            .await?;
        let mut total = 0;
        for (user, sessions) in &accounts {
            total += u64::try_from(sessions.len()).map_err(backend)?;
            self.tell_ended(user, sessions, cause);
        }
        Ok(total)
    }

    /// Authenticate a refresh credential for logout without rotating it.
    ///
    /// # Errors
    /// Returns an error when the core reader fails.
    pub async fn session_for_refresh(
        &self,
        refresh_token: &str,
    ) -> Result<Option<SessionId>, AuthStoreError> {
        let Some((session, secret)) = split_refresh(refresh_token) else {
            return Ok(None);
        };
        let hash = hash_secret(secret);
        let mut connection = self.pool.get().await.map_err(backend)?;
        connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                act_as(connection, ServiceRole::Account).await?;
                let found = schema::session(connection, session)
                    .await?
                    .is_some_and(|row| {
                        row.revoked_at().is_none()
                            && hashes_match(&hash, row.current_refresh_hash())
                    });
                reset_role(connection).await?;
                Ok(found.then_some(session))
            })
            .await
    }

    /// Store the provider credentials for a live session.
    ///
    /// # Errors
    /// Returns an error when the core service refuses the credentials.
    pub async fn set_retained_provider_token(
        &self,
        session: SessionId,
        token: &RetainedProviderToken,
    ) -> Result<(), AuthStoreError> {
        let mut connection = self.pool.get().await.map_err(backend)?;
        Self::retain(&mut connection, session, token).await
    }

    /// Store provider credentials in the caller's transaction.
    async fn retain(
        connection: &mut AsyncPgConnection,
        session: SessionId,
        token: &RetainedProviderToken,
    ) -> Result<(), AuthStoreError> {
        connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                act_as(connection, ServiceRole::Account).await?;
                let expires: Option<schema::Instant> = match token.expires_in {
                    Some(duration) => Some(
                        diesel::select(schema::deadline(
                            schema::database_now(),
                            interval(duration)?,
                        ))
                        .get_result(connection)
                        .await?,
                    ),
                    None => None,
                };
                diesel::select(schema::store_provider_tokens(
                    identifier(session),
                    &token.issuer,
                    &token.access_token,
                    token.refresh_token.as_deref(),
                    expires,
                ))
                .execute(connection)
                .await?;
                reset_role(connection).await?;
                Ok(())
            })
            .await
    }

    /// Read stored provider credentials and their database-clock validity.
    ///
    /// # Errors
    /// Returns an error when the core reader fails.
    pub async fn retained_provider_token(
        &self,
        session: SessionId,
    ) -> Result<Option<StoredProviderToken>, AuthStoreError> {
        let mut connection = self.pool.get().await.map_err(backend)?;
        connection
            .transaction::<_, AuthStoreError, _>(async |connection| {
                act_as(connection, ServiceRole::Account).await?;
                let row = diesel::select((
                    schema::provider_tokens(identifier(session)),
                    schema::database_now(),
                ))
                .get_result::<(schema::ProviderRow, schema::Instant)>(connection)
                .await
                .optional()?;
                let token = if let Some((row, now)) = row {
                    let row = schema::model::<
                        connetto_schema::login_provider_tokens::SqlType,
                        LoginProviderToken,
                    >(row)?;
                    let still_valid = if let Some(expires_at) = row.expires_at() {
                        instant(*expires_at)?
                            > SystemTime::from(now) + crate::authn::provider::PROVIDER_TOKEN_MARGIN
                    } else {
                        true
                    };
                    Some(StoredProviderToken {
                        issuer: row.token_issuer().clone(),
                        access_token: row.access_token().clone(),
                        refresh_token: row.refresh_token().clone(),
                        still_valid,
                    })
                } else {
                    None
                };
                reset_role(connection).await?;
                Ok(token)
            })
            .await
    }
}
