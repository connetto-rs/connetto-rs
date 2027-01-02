//! Deployment-owned push bindings, connection-scoped foreground leases, and the
//! senders that wake a bound device.
//!
//! ```sql
//! CREATE TABLE connetto_push_bindings (
//!     session_id UUID PRIMARY KEY,
//!     user_id UUID,
//!     address TEXT NOT NULL UNIQUE,
//!     token TEXT NOT NULL,
//!     alerts BOOLEAN NOT NULL,
//!     anonymous_until TIMESTAMPTZ,
//!     foreground_until TIMESTAMPTZ,
//!     foreground_by UUID,
//!     bound_at TIMESTAMPTZ NOT NULL,
//!     CHECK ((user_id IS NULL) = (anonymous_until IS NOT NULL))
//! );
//! ```

mod credentials;
mod note;
mod sender;
mod text;
mod trigger;

pub use credentials::{
    ApnsAlert, ApnsCredentials, ApnsEnvironment, CredentialError, FcmCredentials, VapidCredentials,
    WnsCredentials,
};
pub use sender::{PushWaker, Wake};
pub use text::{AlertRows, AlertText};
pub(crate) use text::{AlertTexts, TextMaker, Translate};
pub(crate) use trigger::WakeTrigger;

use crate::authn::{
    DbAuthStore,
    schema::{Instant, Statement},
};
use crate::schema::ConnettoSchema;
use connetto_core::{
    SessionId,
    messages::{PushBinding, push::Token},
};
use core::{marker::PhantomData, time::Duration};
use diesel_async::{AsyncConnection, AsyncPgConnection, pooled_connection::bb8::Pool};
use std::sync::Arc;

/// The server's push registration and presence policy, and the provider
/// credentials its senders use.
///
/// A binding of a transport without credentials is stored and never woken.
#[derive(Debug, Clone)]
pub struct PushConfig {
    presence_lease: Duration,
    wake_window: Duration,
    ttl: Duration,
    fcm: Option<FcmCredentials>,
    apns: Option<ApnsCredentials>,
    web_push: Option<VapidCredentials>,
    wns: Option<WnsCredentials>,
}

impl Default for PushConfig {
    fn default() -> Self {
        Self {
            presence_lease: Duration::from_mins(1),
            wake_window: Duration::from_secs(1),
            ttl: Duration::from_hours(24),
            fcm: None,
            apns: None,
            web_push: None,
            wns: None,
        }
    }
}

impl PushConfig {
    /// Sets how long a foreground mark remains valid without renewal.
    ///
    /// # Panics
    ///
    /// Panics when half the lease rounds to zero.
    #[must_use]
    pub fn with_presence_lease(mut self, lease: Duration) -> Self {
        assert!(
            lease.as_nanos() >= 2,
            "presence renewal interval must be positive"
        );
        self.presence_lease = lease;
        self
    }

    /// Returns the foreground lease duration.
    #[must_use]
    pub const fn presence_lease(&self) -> Duration {
        self.presence_lease
    }

    /// Sets how long a session's changes gather into one wake, counted from the
    /// first. A second by default.
    #[must_use]
    pub const fn with_wake_window(mut self, window: Duration) -> Self {
        self.wake_window = window;
        self
    }

    /// Returns how long a session's changes gather into one wake.
    #[must_use]
    pub const fn wake_window(&self) -> Duration {
        self.wake_window
    }

    /// Sets how long a wake lives, both at a provider holding it for an
    /// unreachable device and as a retry on this server. A day by default.
    #[must_use]
    pub const fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = ttl;
        self
    }

    /// Returns how long a wake lives.
    #[must_use]
    pub const fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Wakes FCM bindings through FCM HTTP v1.
    #[must_use]
    pub fn with_fcm(mut self, credentials: FcmCredentials) -> Self {
        self.fcm = Some(credentials);
        self
    }

    /// Wakes APNs bindings.
    #[must_use]
    pub fn with_apns(mut self, credentials: ApnsCredentials) -> Self {
        self.apns = Some(credentials);
        self
    }

    /// Wakes Web Push and `UnifiedPush` bindings.
    #[must_use]
    pub fn with_web_push(mut self, credentials: VapidCredentials) -> Self {
        self.web_push = Some(credentials);
        self
    }

    /// Wakes WNS bindings.
    #[must_use]
    pub fn with_wns(mut self, credentials: WnsCredentials) -> Self {
        self.wns = Some(credentials);
        self
    }
}

/// A binding prepared for the deployment's transaction.
#[derive(Debug)]
pub struct Binding {
    /// The run receiving pushes.
    pub session: SessionId,
    /// The signed-in account, absent on anonymous runs.
    pub user: Option<rosetta_uuid::Uuid>,
    /// The provider's device address.
    pub address: String,
    /// The complete token encoded as `JSON`.
    pub token: String,
    /// Whether visible notifications are permitted.
    pub alerts: bool,
    /// The anonymous resume credential's expiry.
    pub anonymous_until: Option<Instant>,
    /// The connection owning the foreground lease.
    pub foreground: Option<(uuid::Uuid, Duration)>,
}

/// Statements over the deployment's push table, within the caller's transaction.
pub trait ConnettoPushSchema: Send + Sync + 'static {
    /// Tables startup checks when push is enabled.
    const TABLES: &'static [&'static str];
    /// Locks the address, transfers it and replaces the session's binding.
    fn bind(connection: &mut AsyncPgConnection, binding: Binding) -> Statement<'_, ()>;
    /// Sets this connection's foreground lease on an existing binding.
    fn foreground(
        connection: &mut AsyncPgConnection,
        session: SessionId,
        mark: uuid::Uuid,
        lease: Duration,
    ) -> Statement<'_, ()>;
    /// Renews only the lease owned by this connection.
    fn renew(
        connection: &mut AsyncPgConnection,
        session: SessionId,
        mark: uuid::Uuid,
        lease: Duration,
    ) -> Statement<'_, ()>;
    /// Clears only the lease owned by this connection.
    fn clear(
        connection: &mut AsyncPgConnection,
        session: SessionId,
        mark: uuid::Uuid,
    ) -> Statement<'_, ()>;
    /// Deletes the bindings of ended sessions.
    fn forget<'connection>(
        connection: &'connection mut AsyncPgConnection,
        sessions: &'connection [SessionId],
    ) -> Statement<'connection, ()>;
    /// Deletes every binding during global revocation.
    fn forget_every(connection: &mut AsyncPgConnection) -> Statement<'_, ()>;
    /// The session's binding as a wake reads it, by the database's clock.
    fn target(
        connection: &mut AsyncPgConnection,
        session: SessionId,
    ) -> Statement<'_, Option<BindingState>>;
    /// Deletes the session's binding only while it still holds `token`.
    fn drop_token(
        connection: &mut AsyncPgConnection,
        session: SessionId,
        token: String,
    ) -> Statement<'_, ()>;
}

/// A stored binding as a wake reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingState {
    /// The complete token encoded as `JSON`.
    pub token: String,
    /// Whether visible notifications are permitted.
    pub alerts: bool,
    /// The run the binding belongs to.
    pub run: BindingRun,
    /// A connection's foreground lease is still running.
    pub foreground: bool,
}

/// The run a stored binding belongs to, as a wake judges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingRun {
    /// A signed-in run, live while its session row is.
    SignedIn,
    /// An anonymous run whose resume credential has not expired.
    Anonymous,
    /// An anonymous run whose resume credential has expired.
    AnonymousLapsed,
}

/// Whether and where a wake goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WakeTarget {
    /// The run ended or passed a deadline.
    Ended,
    /// A foreground client is receiving.
    Foreground,
    /// The binding takes a wake.
    Live {
        /// The stored token text.
        token: String,
        /// Whether visible notifications are permitted.
        alerts: bool,
    },
}

/// A binding read for a wake.
pub(crate) type TargetFuture<'operation> = core::pin::Pin<
    Box<dyn Future<Output = Result<Option<WakeTarget>, PushError>> + Send + 'operation>,
>;

/// The binding reads and deletions a wake needs, free of deployment generics.
pub(crate) trait WakeStore: Send + Sync {
    /// The session's binding, judged against its session and foreground lease.
    fn target(&self, session: SessionId) -> TargetFuture<'_>;
    /// Deletes the session's binding only while it still holds `token`.
    fn drop_token(&self, session: SessionId, token: String) -> PushFuture<'_>;
}

/// A failed push store operation.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct PushError(pub(crate) String);

impl From<diesel::result::Error> for PushError {
    fn from(error: diesel::result::Error) -> Self {
        Self(error.to_string())
    }
}

/// A push store operation on the owner pool.
pub type PushFuture<'operation> =
    core::pin::Pin<Box<dyn Future<Output = Result<(), PushError>> + Send + 'operation>>;

/// Push operations with deployment generics confined to the factory.
pub trait PushStore: Send + Sync {
    /// Binds under the session lock when the run is signed in.
    fn bind(&self, binding: Binding) -> PushFuture<'_>;
    /// Marks an existing binding as foreground.
    fn foreground(&self, session: SessionId, mark: uuid::Uuid, lease: Duration) -> PushFuture<'_>;
    /// Renews a matching connection's foreground lease.
    fn renew(&self, session: SessionId, mark: uuid::Uuid, lease: Duration) -> PushFuture<'_>;
    /// Clears a matching connection's foreground lease.
    fn clear(&self, session: SessionId, mark: uuid::Uuid) -> PushFuture<'_>;
}

/// Builds the deployment's push store on its owner pool.
#[must_use]
pub fn pg_push_store<D: ConnettoSchema>(pool: Pool<AsyncPgConnection>) -> Arc<dyn PushStore> {
    Arc::new(PgPushStore::<D> {
        pool,
        schema: PhantomData,
    })
}

/// The server's push senders over the deployment's bindings on the owner pool.
///
/// # Errors
///
/// The error of starting the senders' HTTP clients.
pub(crate) fn pg_push_waker<D: ConnettoSchema>(
    config: &PushConfig,
    pool: Pool<AsyncPgConnection>,
) -> Result<PushWaker, reqwest::Error> {
    Ok(PushWaker::new(
        config,
        Arc::new(PgPushStore::<D> {
            pool,
            schema: PhantomData,
        }),
        Arc::new(sender::Reqwest::new()?),
    ))
}

struct PgPushStore<D> {
    pool: Pool<AsyncPgConnection>,
    schema: PhantomData<fn() -> D>,
}

impl<D: ConnettoSchema> PushStore for PgPushStore<D> {
    fn bind(&self, binding: Binding) -> PushFuture<'_> {
        Box::pin(async move {
            let mut connection = self
                .pool
                .get()
                .await
                .map_err(|error| PushError(error.to_string()))?;
            connection
                .transaction::<(), PushError, _>(async move |connection| {
                    if binding.user.is_some()
                        && !DbAuthStore::<D>::locked_session_live_in(connection, binding.session)
                            .await
                            .map_err(|error| PushError(error.to_string()))?
                    {
                        return Ok(());
                    }
                    D::Push::bind(connection, binding).await?;
                    Ok(())
                })
                .await
        })
    }
    fn foreground(&self, session: SessionId, mark: uuid::Uuid, lease: Duration) -> PushFuture<'_> {
        Box::pin(async move {
            let mut connection = self
                .pool
                .get()
                .await
                .map_err(|error| PushError(error.to_string()))?;
            D::Push::foreground(&mut connection, session, mark, lease)
                .await
                .map_err(Into::into)
        })
    }
    fn renew(&self, session: SessionId, mark: uuid::Uuid, lease: Duration) -> PushFuture<'_> {
        Box::pin(async move {
            let mut connection = self
                .pool
                .get()
                .await
                .map_err(|error| PushError(error.to_string()))?;
            D::Push::renew(&mut connection, session, mark, lease)
                .await
                .map_err(Into::into)
        })
    }
    fn clear(&self, session: SessionId, mark: uuid::Uuid) -> PushFuture<'_> {
        Box::pin(async move {
            let mut connection = self
                .pool
                .get()
                .await
                .map_err(|error| PushError(error.to_string()))?;
            D::Push::clear(&mut connection, session, mark)
                .await
                .map_err(Into::into)
        })
    }
}

impl<D: ConnettoSchema> WakeStore for PgPushStore<D> {
    fn target(&self, session: SessionId) -> TargetFuture<'_> {
        Box::pin(async move {
            let mut connection = self
                .pool
                .get()
                .await
                .map_err(|error| PushError(error.to_string()))?;
            let Some(state) = D::Push::target(&mut connection, session).await? else {
                return Ok(None);
            };
            let live = match state.run {
                BindingRun::SignedIn => {
                    DbAuthStore::<D>::session_liveness_in(&mut connection, session)
                        .await
                        .map_err(|error| PushError(error.to_string()))?
                        .is_live()
                }
                BindingRun::Anonymous => true,
                BindingRun::AnonymousLapsed => false,
            };
            Ok(Some(if !live {
                WakeTarget::Ended
            } else if state.foreground {
                WakeTarget::Foreground
            } else {
                WakeTarget::Live {
                    token: state.token,
                    alerts: state.alerts,
                }
            }))
        })
    }
    fn drop_token(&self, session: SessionId, token: String) -> PushFuture<'_> {
        Box::pin(async move {
            let mut connection = self
                .pool
                .get()
                .await
                .map_err(|error| PushError(error.to_string()))?;
            D::Push::drop_token(&mut connection, session, token)
                .await
                .map_err(Into::into)
        })
    }
}

impl Binding {
    /// Encodes the token and extracts its provider address.
    pub(crate) fn new(
        session: SessionId,
        user: Option<rosetta_uuid::Uuid>,
        expiry: std::time::SystemTime,
        binding: PushBinding,
        foreground: Option<(uuid::Uuid, Duration)>,
    ) -> Result<Self, PushError> {
        let token =
            serde_json::to_string(&binding.token).map_err(|error| PushError(error.to_string()))?;
        let address = match binding.token {
            Token::Fcm { token, .. } => token,
            Token::WebPush { endpoint, .. } => endpoint,
            Token::Wns { channel_uri, .. } => channel_uri,
            token @ Token::Apns { .. } => token
                .apns_device_token()
                .expect("APNs token has a device address"),
            _ => return Err(PushError("unsupported push provider".to_owned())),
        };
        Ok(Self {
            session,
            anonymous_until: user.is_none().then(|| expiry.into()),
            user,
            address,
            token,
            alerts: binding.alerts,
            foreground,
        })
    }
}

/// Emits the default deployment push table and its statements.
#[macro_export]
macro_rules! connetto_push_table {
    ( $(,)?) => {
        diesel::table! {
            /// Device bindings keyed by caller run.
            connetto_push_bindings (session_id) {
                /// The owning run.
                session_id -> diesel::sql_types::Uuid,
                /// The signed-in account.
                user_id -> diesel::sql_types::Nullable<$crate::rosetta_uuid::sql_types::Uuid>,
                /// The unique provider address.
                address -> diesel::sql_types::Text,
                /// The complete token as `JSON`.
                token -> diesel::sql_types::Text,
                /// Permission to show notifications.
                alerts -> diesel::sql_types::Bool,
                /// Anonymous credential expiry.
                anonymous_until -> diesel::sql_types::Nullable<diesel::sql_types::Timestamptz>,
                /// Foreground lease deadline.
                foreground_until -> diesel::sql_types::Nullable<diesel::sql_types::Timestamptz>,
                /// Connection owning the lease.
                foreground_by -> diesel::sql_types::Nullable<diesel::sql_types::Uuid>,
                /// Database time of binding.
                bound_at -> diesel::sql_types::Timestamptz,
            }
        }
        /// The default push table's statements.
        #[derive(Debug, Clone, Copy, Default)]
        pub struct ConnettoPush;
        impl $crate::push::ConnettoPushSchema for ConnettoPush {
            const TABLES: &'static [&'static str] = &["connetto_push_bindings"];
            fn bind(
                connection: &mut diesel_async::AsyncPgConnection,
                binding: $crate::push::Binding,
            ) -> $crate::authn::schema::Statement<'_, ()> {
                Box::pin(async move {
                    use connetto_push_bindings as bindings;
                    use diesel::ExpressionMethods as _;
                    use diesel_async::RunQueryDsl as _;
                    // Advisory locks serialize transfers of an address across session rows.
                    diesel::sql_query(
                        "SELECT pg_advisory_xact_lock(hashtextextended($1, 716506555023))",
                    )
                    .bind::<diesel::sql_types::Text, _>(&binding.address)
                    .execute(connection)
                    .await?;
                    diesel::delete(diesel::QueryDsl::filter(
                        diesel::QueryDsl::filter(
                            bindings::table,
                            bindings::address.eq(&binding.address),
                        ),
                        bindings::session_id.ne(binding.session),
                    ))
                    .execute(connection)
                    .await?;
                    let foreground_mark = binding.foreground.map(|(mark, _)| mark);
                    let foreground_seconds =
                        binding.foreground.map(|(_, lease)| lease.as_secs_f64());
                    let deadline = diesel::dsl::sql::<
                        diesel::sql_types::Nullable<diesel::sql_types::Timestamptz>,
                    >("now() + make_interval(secs => ")
                    .bind::<diesel::sql_types::Nullable<diesel::sql_types::Double>, _>(
                        foreground_seconds,
                    )
                    .sql(")");
                    diesel::insert_into(bindings::table)
                        .values((
                            bindings::session_id.eq(binding.session),
                            bindings::user_id.eq(binding.user),
                            bindings::address.eq(binding.address),
                            bindings::token.eq(binding.token),
                            bindings::alerts.eq(binding.alerts),
                            bindings::anonymous_until.eq(binding.anonymous_until),
                            bindings::foreground_until.eq(deadline),
                            bindings::foreground_by.eq(foreground_mark),
                            bindings::bound_at.eq($crate::db_clock::now()),
                        ))
                        .on_conflict(bindings::session_id)
                        .do_update()
                        .set((
                            bindings::user_id.eq(diesel::upsert::excluded(bindings::user_id)),
                            bindings::address.eq(diesel::upsert::excluded(bindings::address)),
                            bindings::token.eq(diesel::upsert::excluded(bindings::token)),
                            bindings::alerts.eq(diesel::upsert::excluded(bindings::alerts)),
                            bindings::anonymous_until
                                .eq(diesel::upsert::excluded(bindings::anonymous_until)),
                            bindings::foreground_until
                                .eq(diesel::upsert::excluded(bindings::foreground_until)),
                            bindings::foreground_by
                                .eq(diesel::upsert::excluded(bindings::foreground_by)),
                            bindings::bound_at.eq(diesel::upsert::excluded(bindings::bound_at)),
                        ))
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            }
            fn foreground(
                connection: &mut diesel_async::AsyncPgConnection,
                session: $crate::SessionId,
                mark: uuid::Uuid,
                lease: core::time::Duration,
            ) -> $crate::authn::schema::Statement<'_, ()> {
                Box::pin(async move {
                    use connetto_push_bindings as bindings;
                    use diesel::ExpressionMethods as _;
                    use diesel_async::RunQueryDsl as _;
                    diesel::update(diesel::QueryDsl::filter(
                        bindings::table,
                        bindings::session_id.eq(session),
                    ))
                    .set((
                        bindings::foreground_until.eq(diesel::dsl::sql::<
                            diesel::sql_types::Nullable<diesel::sql_types::Timestamptz>,
                        >(
                            "now() + make_interval(secs => "
                        )
                        .bind::<diesel::sql_types::Double, _>(lease.as_secs_f64())
                        .sql(")")),
                        bindings::foreground_by.eq(Some(mark)),
                    ))
                    .execute(connection)
                    .await?;
                    Ok(())
                })
            }
            fn renew(
                connection: &mut diesel_async::AsyncPgConnection,
                session: $crate::SessionId,
                mark: uuid::Uuid,
                lease: core::time::Duration,
            ) -> $crate::authn::schema::Statement<'_, ()> {
                Box::pin(async move {
                    use connetto_push_bindings as bindings;
                    use diesel::ExpressionMethods as _;
                    use diesel_async::RunQueryDsl as _;
                    diesel::update(diesel::QueryDsl::filter(
                        diesel::QueryDsl::filter(bindings::table, bindings::session_id.eq(session)),
                        bindings::foreground_by.eq(mark),
                    ))
                    .set(
                        bindings::foreground_until.eq(diesel::dsl::sql::<
                            diesel::sql_types::Nullable<diesel::sql_types::Timestamptz>,
                        >(
                            "now() + make_interval(secs => "
                        )
                        .bind::<diesel::sql_types::Double, _>(lease.as_secs_f64())
                        .sql(")")),
                    )
                    .execute(connection)
                    .await?;
                    Ok(())
                })
            }
            fn clear(
                connection: &mut diesel_async::AsyncPgConnection,
                session: $crate::SessionId,
                mark: uuid::Uuid,
            ) -> $crate::authn::schema::Statement<'_, ()> {
                Box::pin(async move {
                    use connetto_push_bindings as bindings;
                    use diesel::ExpressionMethods as _;
                    use diesel_async::RunQueryDsl as _;
                    diesel::update(diesel::QueryDsl::filter(
                        diesel::QueryDsl::filter(bindings::table, bindings::session_id.eq(session)),
                        bindings::foreground_by.eq(mark),
                    ))
                    .set((
                        bindings::foreground_until.eq(None::<$crate::authn::schema::Instant>),
                        bindings::foreground_by.eq(None::<uuid::Uuid>),
                    ))
                    .execute(connection)
                    .await?;
                    Ok(())
                })
            }
            fn forget<'connection>(
                connection: &'connection mut diesel_async::AsyncPgConnection,
                sessions: &'connection [$crate::SessionId],
            ) -> $crate::authn::schema::Statement<'connection, ()> {
                Box::pin(async move {
                    use connetto_push_bindings as bindings;
                    use diesel::ExpressionMethods as _;
                    use diesel_async::RunQueryDsl as _;
                    diesel::delete(diesel::QueryDsl::filter(
                        bindings::table,
                        bindings::session_id.eq_any(sessions),
                    ))
                    .execute(connection)
                    .await?;
                    Ok(())
                })
            }
            fn forget_every(
                connection: &mut diesel_async::AsyncPgConnection,
            ) -> $crate::authn::schema::Statement<'_, ()> {
                Box::pin(async move {
                    use diesel_async::RunQueryDsl as _;
                    diesel::delete(connetto_push_bindings::table)
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            }
            fn target(
                connection: &mut diesel_async::AsyncPgConnection,
                session: $crate::SessionId,
            ) -> $crate::authn::schema::Statement<'_, Option<$crate::push::BindingState>> {
                Box::pin(async move {
                    use connetto_push_bindings as bindings;
                    use diesel::{ExpressionMethods as _, OptionalExtension as _};
                    use diesel_async::RunQueryDsl as _;
                    let row: Option<(String, bool, bool, bool, bool)> = diesel::QueryDsl::select(
                        diesel::QueryDsl::filter(bindings::table, bindings::session_id.eq(session)),
                        (
                            bindings::token,
                            bindings::alerts,
                            bindings::user_id.is_not_null(),
                            diesel::dsl::sql::<diesel::sql_types::Bool>(
                                "COALESCE(anonymous_until <= now(), false)",
                            ),
                            diesel::dsl::sql::<diesel::sql_types::Bool>(
                                "COALESCE(foreground_until > now(), false)",
                            ),
                        ),
                    )
                    .first(connection)
                    .await
                    .optional()?;
                    Ok(
                        row.map(|(token, alerts, signed_in, anonymous_lapsed, foreground)| {
                            $crate::push::BindingState {
                                token,
                                alerts,
                                run: if signed_in {
                                    $crate::push::BindingRun::SignedIn
                                } else if anonymous_lapsed {
                                    $crate::push::BindingRun::AnonymousLapsed
                                } else {
                                    $crate::push::BindingRun::Anonymous
                                },
                                foreground,
                            }
                        }),
                    )
                })
            }
            fn drop_token(
                connection: &mut diesel_async::AsyncPgConnection,
                session: $crate::SessionId,
                token: String,
            ) -> $crate::authn::schema::Statement<'_, ()> {
                Box::pin(async move {
                    use connetto_push_bindings as bindings;
                    use diesel::ExpressionMethods as _;
                    use diesel_async::RunQueryDsl as _;
                    diesel::delete(diesel::QueryDsl::filter(
                        diesel::QueryDsl::filter(bindings::table, bindings::session_id.eq(session)),
                        bindings::token.eq(token),
                    ))
                    .execute(connection)
                    .await?;
                    Ok(())
                })
            }
        }
    };
}

#[cfg(test)]
mod tests {
    use super::Binding;
    use connetto_core::SessionId;
    use connetto_core::messages::{PushBinding, push::Token};
    use std::time::SystemTime;

    fn address(token: Token) -> String {
        Binding::new(
            SessionId::from_uuid(uuid::Uuid::nil()),
            None,
            SystemTime::UNIX_EPOCH,
            PushBinding {
                token,
                alerts: true,
            },
            None,
        )
        .expect("binding")
        .address
    }

    #[test]
    fn each_provider_binds_under_the_address_its_sender_posts_to() {
        assert_eq!(
            address(Token::Apns {
                device_token: vec![0x00, 0xab, 0xff],
                keys: None,
            }),
            "00abff"
        );
        assert_eq!(
            address(Token::Fcm {
                token: "registration".to_owned(),
                keys: None,
            }),
            "registration"
        );
        assert_eq!(
            address(Token::Wns {
                channel_uri: "https://wns.example/channel".to_owned(),
                expires: SystemTime::UNIX_EPOCH,
                keys: None,
            }),
            "https://wns.example/channel"
        );
        assert_eq!(
            address(Token::WebPush {
                endpoint: "https://push.example/subscription".to_owned(),
                p256dh: [4; 65],
                auth: [0; 16],
                expires: None,
            }),
            "https://push.example/subscription"
        );
    }
}
