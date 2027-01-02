//! Caller-bound share-link issuance.

use core::fmt::Display;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use connetto_core::auth::{
    ActingApp, ContentCaller, DEFAULT_LINK_IDS_SETTING, DEFAULT_USER_SETTING, Principal,
    ShareLinkKey, UnsetSettings,
};
use connetto_core::{ACTING_APP_SETTINGS, KindRoles, SessionId, VERIFIED_EMAIL_SETTING};
use diesel::prelude::*;
use diesel::sql_types::{Bool, Text};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncConnection, AsyncPgConnection, RunQueryDsl};

use crate::authn::token::{AuthConfig, TokenAuthority, TokenError};
use crate::reserve::{ReaderGate, ReaderPermit};
use crate::throttle::Tier;

diesel::define_sql_function! {
    /// Postgres `set_config`, the only way to hand a value to a policy. The
    /// query DSL has no other spelling for a session setting, so it is declared
    /// here as a typed function rather than written as a raw string.
    fn set_config(name: Text, value: Text, is_local: Bool) -> Text;
}

/// Bind the writer and sequence for the transaction.
pub(crate) async fn bind_writer(
    conn: &mut AsyncPgConnection,
    writer: i64,
    seq: i64,
) -> diesel::QueryResult<()> {
    diesel::select((
        set_config(
            crate::writer_schema::WRITER_SETTING,
            writer.to_string(),
            true,
        ),
        set_config(crate::writer_schema::SEQ_SETTING, seq.to_string(), true),
    ))
    .execute(conn)
    .await
    .map(drop)
}

/// Render the caller's identity, acting app, session, links, bot list and
/// verified email.
pub(crate) fn rendered_caller(caller: &Principal) -> ContentCaller {
    ContentCaller::new(
        caller.identity().map(|identity| identity.user_id),
        login_session(caller),
        caller.capabilities().iter().map(|subject| *subject.key()),
        bot_list_for(caller),
    )
    .with_acting_app(caller.acting_app().copied())
    .with_verified_email(caller.verified_email().map(str::to_owned))
}

/// The session of the login the caller came from, a person's or an app's,
/// the one the auth store keeps live, or `None` for a caller holding no login.
///
/// A login's handle is minted and kept by the auth store. A share key's run
/// has a handle minted for it and never stored, so it names none.
pub(crate) fn login_session(caller: &Principal) -> Option<SessionId> {
    caller.logged_in().then(|| caller.session_id())
}

/// The bot list one caller's connections carry in `app.bot_list`, the value
/// every path that runs SQL as a caller and the watcher's request answer
/// both bind, so Postgres and the local gate hold the caller to one list.
///
/// The list's own text for the login that resolved one, the empty list for
/// an app whose login resolved none, and the wildcard for every other
/// caller, read from the caller the one place it lives.
pub(crate) fn bot_list_for(caller: &Principal) -> String {
    caller.bot_list().map_or_else(
        || {
            if caller.acting_app().is_some() {
                String::new()
            } else {
                connetto_core::BOT_LIST_WILDCARD.to_owned()
            }
        },
        connetto_core::bots::BotList::text,
    )
}

/// The bucket a per-caller meter charges: whatever names this caller, else
/// the run's own handle.
///
/// Namespaced by [`ContentCaller::storage_key`], so an identity and a share
/// key that render alike meter separately. A caller holding nothing has no
/// name to carry across runs, so it meters per run rather than sharing one
/// bucket with every other anonymous caller.
///
/// The one keying for every meter. Keying on the identity alone would hand a
/// key-only caller a fresh allowance on every reconnect, because the fallback
/// is per run while the grants it presents are not.
pub(crate) fn meter_key(caller: &Principal, run: impl Display) -> String {
    rendered_caller(caller)
        .storage_key()
        .unwrap_or_else(|| run.to_string())
}

/// How a deployment's policies read the caller: the setting naming the
/// identity, which of the identity and the subjects may be left unset, and
/// the role each kind of caller acts as.
///
/// One value for every path that binds a caller, so the snapshot, the write
/// and the visibility check cannot disagree on any of them. A source reading
/// on the owner pool, past every policy, names no kind roles and stays the
/// role it logged in as.
#[derive(Debug, Clone)]
pub(crate) struct BindingSettings {
    user: Arc<str>,
    unset: UnsetSettings,
    kind_roles: Option<KindRoles>,
}

impl Default for BindingSettings {
    fn default() -> Self {
        Self {
            user: DEFAULT_USER_SETTING.into(),
            unset: UnsetSettings::ALWAYS_BOUND,
            kind_roles: None,
        }
    }
}

impl BindingSettings {
    /// The same settings, reading the identity from `user`.
    pub(crate) fn with_user(mut self, user: Arc<str>) -> Self {
        self.user = user;
        self
    }

    /// The same settings, `unset` naming the ones a caller may leave unset.
    pub(crate) const fn with_unset(mut self, unset: UnsetSettings) -> Self {
        self.unset = unset;
        self
    }

    /// The same settings, each kind acting as the role `kind_roles` names.
    pub(crate) fn with_kind_roles(mut self, kind_roles: KindRoles) -> Self {
        self.kind_roles = Some(kind_roles);
        self
    }
}

/// The caller rendered for one RLS transaction, under the setting names this
/// deployment binds them to and the role its kind acts as.
///
/// Built outside the transaction (the values are owned so the apply future
/// stays `Send`) and applied as its first statement. Every path that runs SQL
/// as a caller goes through this, so the snapshot, the write, and the per-row
/// visibility check cannot answer differently about what the caller holds.
pub(crate) struct CallerBinding {
    caller: ContentCaller,
    settings: BindingSettings,
    bot_list: String,
    /// The caller's kind role, `None` on a source that names no kind roles.
    role: Option<Arc<str>>,
}

/// The value of PostgreSQL's `role` setting that returns a transaction to
/// its login role, which `RESET ROLE` sets.
const NO_ROLE: &str = "none";

impl CallerBinding {
    /// Render `caller` under the deployment's key binding and `settings`.
    pub(crate) fn of(caller: &Principal, settings: &BindingSettings) -> Self {
        Self {
            caller: rendered_caller(caller),
            settings: settings.clone(),
            bot_list: bot_list_for(caller),
            role: settings
                .kind_roles
                .as_ref()
                .map(|roles| roles.shared_role(caller.kind())),
        }
    }

    /// The role the transaction acts as, the login role when the source
    /// names no kind roles.
    fn role(&self) -> &str {
        self.role.as_deref().unwrap_or(NO_ROLE)
    }

    /// The identity and the packed subjects to bind, a half the caller does
    /// not hold taking the value its declaration reads as absent.
    fn values(&self) -> (String, String) {
        let unset = self.settings.unset;
        let user = self
            .caller
            .identity()
            .map_or_else(String::new, ToString::to_string);
        let subjects = self
            .caller
            .link_ids()
            .unwrap_or_else(|| unset.absent_link_ids().to_owned());
        (user, subjects)
    }

    /// Each acting app setting with the value it binds for this caller.
    fn acting_app_values(&self) -> impl Iterator<Item = (&'static str, String)> + use<> {
        ACTING_APP_SETTINGS
            .map(|(setting, _)| setting)
            .into_iter()
            .zip(ActingApp::bindings(self.caller.acting_app()))
    }

    pub(crate) fn request(self) -> subql::rlsish::Request {
        let (user, subjects) = self.values();
        let acting_app = self.acting_app_values();
        subql::rlsish::Request {
            role: self.role().into(),
            settings: [
                (self.settings.user.to_string(), user),
                (DEFAULT_LINK_IDS_SETTING.to_owned(), subjects),
                (
                    VERIFIED_EMAIL_SETTING.to_owned(),
                    self.caller.verified_email_binding().to_owned(),
                ),
                (connetto_core::BOT_LIST_SETTING.to_owned(), self.bot_list),
            ]
            .into_iter()
            .chain(acting_app.map(|(setting, value)| (setting.to_owned(), value)))
            .collect(),
        }
    }

    /// Bind every caller setting and switch to the caller's kind role for
    /// the rest of the transaction, in one statement.
    ///
    /// All the settings are always bound. A half the caller does not hold
    /// takes `''` when the deployment declared it may be unset, and the
    /// absent marker otherwise. The bot list is the one value
    /// [`bot_list_for`] reads for the caller, the verified email the one
    /// [`ContentCaller::verified_email_binding`] answers, `''` for a caller
    /// without one, and the installation and app pairs the ones
    /// [`ActingApp::bindings`] renders. Leaving one unbound would read
    /// as `''` to the next caller on a pooled connection, which a policy not
    /// declared to expect it must never see. The role is set as `SET LOCAL
    /// ROLE` sets it, so PostgreSQL holds every later statement to the kind's
    /// grants and policies until the transaction ends or
    /// [`reset_role`] returns it to the reader.
    pub(crate) async fn apply(&self, conn: &mut AsyncPgConnection) -> diesel::QueryResult<()> {
        let (user, subjects) = self.values();
        let role = self.role();
        let email = self.caller.verified_email_binding();
        let [
            (installation_namespace_setting, _),
            (installation_setting, _),
            (app_namespace_setting, _),
            (app_setting, _),
        ] = ACTING_APP_SETTINGS;
        let [installation_namespace, installation, app_namespace, app] =
            ActingApp::bindings(self.caller.acting_app());
        diesel::select((
            set_config(self.settings.user.to_string(), user, true),
            set_config(DEFAULT_LINK_IDS_SETTING, subjects, true),
            set_config(VERIFIED_EMAIL_SETTING, email, true),
            set_config(
                connetto_core::BOT_LIST_SETTING,
                self.bot_list.as_str(),
                true,
            ),
            set_config(installation_namespace_setting, installation_namespace, true),
            set_config(installation_setting, installation, true),
            set_config(app_namespace_setting, app_namespace, true),
            set_config(app_setting, app, true),
            set_config("role", role, true),
        ))
        .execute(conn)
        .await
        .map(drop)
    }

    /// The same binding as [`apply`](Self::apply), rendered as SQL statement
    /// strings for a path that cannot run typed queries: the re-execution
    /// connector takes its per-transaction setup as plain statements
    /// (`SessionSetup`), so a per-viewer read binds its caller through these
    /// (R85). Values ride as quoted literals with their quotes doubled, the
    /// one escape single-quoted Postgres literals need.
    pub(crate) fn setup_statements(&self) -> Vec<String> {
        fn quoted(value: &str) -> String {
            value.replace('\'', "''")
        }
        let (user, subjects) = self.values();
        let acting_app: Vec<(&str, String)> = self.acting_app_values().collect();
        [
            (&*self.settings.user, user.as_str()),
            (DEFAULT_LINK_IDS_SETTING, subjects.as_str()),
            (VERIFIED_EMAIL_SETTING, self.caller.verified_email_binding()),
            (connetto_core::BOT_LIST_SETTING, self.bot_list.as_str()),
        ]
        .into_iter()
        .chain(
            acting_app
                .iter()
                .map(|(setting, value)| (*setting, value.as_str())),
        )
        .chain([("role", self.role())])
        .map(|(setting, value)| {
            format!(
                "SELECT set_config('{}', '{}', true)",
                quoted(setting),
                quoted(value)
            )
        })
        .collect()
    }

    /// Whether this caller holds anything to be read as.
    pub(crate) fn binds_a_caller(&self) -> bool {
        self.caller.identity().is_some()
            || self.caller.acting_app().is_some()
            || !self.caller.links().is_empty()
    }
}

/// Return the transaction to the reader role it logged in as, the role
/// connetto's bookkeeping is granted to, keeping the caller's settings bound.
pub(crate) async fn reset_role(conn: &mut AsyncPgConnection) -> diesel::QueryResult<()> {
    diesel::select(set_config("role", NO_ROLE, true))
        .execute(conn)
        .await
        .map(drop)
}

/// Bind `user` for the rest of the transaction as the caller core's
/// `authz.caller_id()` reads, or unbind it with `None`.
pub(crate) async fn bind_caller_id(
    conn: &mut AsyncPgConnection,
    user: Option<&rosetta_uuid::Uuid>,
) -> diesel::QueryResult<()> {
    let value = user.map(ToString::to_string).unwrap_or_default();
    diesel::select(set_config(DEFAULT_USER_SETTING, value, true))
        .execute(conn)
        .await
        .map(drop)
}

/// A connetto-schema service role for store transactions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceRole {
    /// `connetto_sync_service`, the writers, settlements, epoch and sync
    /// events.
    Sync,
    /// `connetto_log_service`, the reconnect log.
    Log,
    /// `account_service`, login sessions and provider tokens.
    Account,
    /// `enrolment_service`, device enrolments and certificates.
    Enrolment,
    /// `account_auditor`, account events.
    AccountAuditor,
    /// `abuse_service`, platform user blocks.
    Abuse,
    /// `identity_writer`, provisioning the signed-in account's `users` row.
    IdentityWriter,
    /// `app_registrar`, redeeming a bot's registration code.
    AppRegistrar,
}

impl ServiceRole {
    /// The role's name.
    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Sync => "connetto_sync_service",
            Self::Log => "connetto_log_service",
            Self::Account => "account_service",
            Self::Enrolment => "enrolment_service",
            Self::AccountAuditor => "account_auditor",
            Self::Abuse => "abuse_service",
            Self::IdentityWriter => "identity_writer",
            Self::AppRegistrar => "app_registrar",
        }
    }
}

/// Switch the rest of the transaction to `role`, as `SET LOCAL ROLE` does,
/// keeping whatever settings are bound. The login must hold `role`.
pub(crate) async fn act_as(
    conn: &mut AsyncPgConnection,
    role: ServiceRole,
) -> diesel::QueryResult<()> {
    act_as_named(conn, role.name()).await
}

/// [`act_as`] for a role named by `role`.
pub(crate) async fn act_as_named(
    conn: &mut AsyncPgConnection,
    role: &str,
) -> diesel::QueryResult<()> {
    diesel::select(set_config("role", role, true))
        .execute(conn)
        .await
        .map(drop)
}

/// A signed bearer token for an existing share link.
#[derive(Debug, Clone)]
pub struct IssuedCapability {
    /// The share link certified by the token.
    pub key: ShareLinkKey,
    /// The signed bearer token.
    pub token: String,
    /// The token deadline.
    pub expires_at: SystemTime,
}

/// A share link could not be certified.
#[derive(Debug, thiserror::Error)]
pub enum ShareError {
    /// The link is hidden, absent, revoked or expired.
    #[error("the caller may not use share link {link}")]
    Unauthorized {
        /// The requested link.
        link: ShareLinkKey,
    },
    /// The caller-bound database read failed.
    #[error("reading the share link failed with {0}")]
    Read(String),
    /// The requested lifetime exceeds the configured ceiling.
    #[error("requested lifetime {requested:?} exceeds the ceiling {ceiling:?}")]
    TtlTooLong {
        /// The requested lifetime.
        requested: Duration,
        /// The configured ceiling.
        ceiling: Duration,
    },
    /// Signing failed.
    #[error(transparent)]
    Mint(#[from] TokenError),
    /// The reader reservation could not be acquired.
    #[error("no reader capacity for an unidentified caller, retry after {retry_after:?}")]
    RateLimited {
        /// The retry delay.
        retry_after: Duration,
    },
    /// The mint's account event could not be written, so no token is
    /// handed out.
    #[error("the mint of share link {link} could not be recorded")]
    Unrecorded {
        /// The requested link.
        link: ShareLinkKey,
        /// Why the event could not be written.
        #[source]
        source: crate::audit::AuditWriteError,
    },
}

/// A caller-visible, unrevoked and unexpired link.
pub(crate) struct LiveShareLink {
    pub(crate) expires_at: Option<SystemTime>,
}

/// Read a link under the caller's role and settings.
pub(crate) async fn read_live_share_link(
    pool: &Pool<AsyncPgConnection>,
    caller: &Principal,
    link: ShareLinkKey,
    settings: &BindingSettings,
) -> Result<Option<LiveShareLink>, ShareError> {
    use connetto_schema::share_links;
    let mut binding = CallerBinding::of(caller, settings);
    if binding.role.is_none() {
        binding.role = Some(KindRoles::defaults().shared_role(caller.kind()));
    }
    let mut connection = pool
        .get()
        .await
        .map_err(|error| ShareError::Read(error.to_string()))?;
    connection
        .transaction::<_, diesel::result::Error, _>(async move |connection| {
            binding.apply(connection).await?;
            let row = share_links::table
                .filter(share_links::namespace_id.eq(link.namespace_id))
                .filter(share_links::id.eq(link.id))
                .select((share_links::expires_at, share_links::revoked_at))
                .first::<(
                    Option<rosetta_utc::TimestampUTC>,
                    Option<rosetta_utc::TimestampUTC>,
                )>(connection)
                .await
                .optional()?;
            let Some((expires_at, revoked_at)) = row else {
                return Ok(None);
            };
            let expires_at = expires_at
                .map(|timestamp| {
                    SystemTime::try_from(*timestamp).map_err(|error| {
                        diesel::result::Error::DeserializationError(Box::new(error))
                    })
                })
                .transpose()?;
            if revoked_at.is_some()
                || expires_at.is_some_and(|deadline| deadline <= SystemTime::now())
            {
                return Ok(None);
            }
            Ok(Some(LiveShareLink { expires_at }))
        })
        .await
        .map_err(|error| ShareError::Read(error.to_string()))
}

/// Limit a token's lifetime to the live link's deadline.
fn capability_lifetime(
    issued_at: SystemTime,
    requested: Duration,
    expires_at: Option<SystemTime>,
) -> Option<Duration> {
    match expires_at {
        Some(deadline) => deadline
            .duration_since(issued_at)
            .ok()
            .filter(|remaining| !remaining.is_zero())
            .map(|remaining| requested.min(remaining)),
        None => Some(requested),
    }
}

/// Certifies existing share links after a caller-bound liveness read.
pub struct CapabilityIssuer {
    authority: Arc<TokenAuthority>,
    pool: Pool<AsyncPgConnection>,
    binding: BindingSettings,
    ttl: Duration,
    max_ttl: Duration,
    audit: Pool<AsyncPgConnection>,
    reader: Option<ReaderGate>,
}

impl CapabilityIssuer {
    /// Build an issuer over the caller-capable reader pool, recording each
    /// mint on the `audit` pool, whose login acts as `account_auditor`.
    #[must_use]
    pub fn new(
        authority: Arc<TokenAuthority>,
        pool: Pool<AsyncPgConnection>,
        config: &AuthConfig,
        audit: Pool<AsyncPgConnection>,
    ) -> Self {
        Self {
            authority,
            pool,
            binding: BindingSettings::default().with_kind_roles(KindRoles::defaults().clone()),
            ttl: config.capability_ttl(),
            max_ttl: config.capability_max_ttl(),
            audit,
            reader: None,
        }
    }

    /// Set the roles used for caller-bound reads.
    #[must_use]
    pub fn with_kind_roles(mut self, roles: KindRoles) -> Self {
        self.binding = self.binding.with_kind_roles(roles);
        self
    }

    /// Set the caller identity setting.
    #[must_use]
    pub fn with_user_setting(mut self, setting: impl Into<Arc<str>>) -> Self {
        self.binding = self.binding.with_user(setting.into());
        self
    }

    /// Set the representation of absent caller settings.
    #[must_use]
    pub fn with_unset_settings(mut self, unset: UnsetSettings) -> Self {
        self.binding = self.binding.with_unset(unset);
        self
    }

    /// Reserve reader capacity during issuance.
    #[must_use]
    pub fn with_reader_gate(mut self, gate: ReaderGate) -> Self {
        self.reader = Some(gate);
        self
    }

    /// Sign a caller-visible live link, capped by its deadline, and record
    /// the mint before answering the token.
    ///
    /// # Errors
    ///
    /// Returns [`ShareError`] for denied reads, invalid lifetimes, signing
    /// failures or a mint that could not be recorded.
    pub async fn issue(
        &self,
        caller: &Principal,
        link: ShareLinkKey,
        ttl: Option<Duration>,
    ) -> Result<IssuedCapability, ShareError> {
        let ttl = match ttl {
            Some(requested) if requested > self.max_ttl => {
                return Err(ShareError::TtlTooLong {
                    requested,
                    ceiling: self.max_ttl,
                });
            }
            Some(requested) => requested,
            None => self.ttl,
        };
        let _reader_permit = match &self.reader {
            Some(gate) => gate
                .acquire(Tier::of(caller))
                .await
                .map_err(|retry_after| ShareError::RateLimited { retry_after })?,
            None => ReaderPermit::none(),
        };
        let live = read_live_share_link(&self.pool, caller, link, &self.binding)
            .await?
            .ok_or(ShareError::Unauthorized { link })?;
        let issued_at = SystemTime::now();
        let ttl = capability_lifetime(issued_at, ttl, live.expires_at)
            .ok_or(ShareError::Unauthorized { link })?;
        let token = self.authority.mint_capability(link, issued_at, ttl)?;
        crate::audit::AccountEventStore::record(
            &self.audit,
            &crate::audit::AuthEvent::capability_minted(
                caller.session_id(),
                caller.identity().map(|context| context.user_id),
                link,
            ),
        )
        .await
        .map_err(|source| ShareError::Unrecorded { link, source })?;
        Ok(IssuedCapability {
            key: link,
            token,
            expires_at: issued_at + ttl,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use connetto_core::auth::CapabilitySubject;

    #[test]
    fn issuance_deadline_is_capped_by_the_link() {
        let issued_at = SystemTime::UNIX_EPOCH + Duration::from_secs(100);
        let link_deadline = issued_at + Duration::from_secs(10);
        assert_eq!(
            capability_lifetime(issued_at, Duration::from_secs(60), Some(link_deadline)),
            Some(Duration::from_secs(10))
        );
        assert_eq!(
            capability_lifetime(issued_at, Duration::from_secs(5), Some(link_deadline)),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            capability_lifetime(issued_at, Duration::from_secs(5), None),
            Some(Duration::from_secs(5))
        );
        assert_eq!(
            capability_lifetime(issued_at, Duration::from_secs(5), Some(issued_at)),
            None
        );
    }

    #[test]
    fn held_links_bind_namespaced_json() {
        let link = ShareLinkKey {
            namespace_id: "00000000-0000-0000-0000-000000000001".parse().unwrap(),
            id: "00000000-0000-0000-0000-000000000002".parse().unwrap(),
        };
        let mut caller = Principal::unidentified(SessionId::from_uuid(uuid::Uuid::nil()));
        caller
            .accept(connetto_core::auth::Subject::Capability(
                CapabilitySubject::new(link),
            ))
            .unwrap();
        let request = CallerBinding::of(&caller, &BindingSettings::default()).request();
        let values = serde_json::from_str::<serde_json::Value>(
            request.settings.get(DEFAULT_LINK_IDS_SETTING).unwrap(),
        )
        .unwrap();
        assert_eq!(values, serde_json::json!([link]));
    }

    #[test]
    fn a_meter_bucket_follows_the_caller_across_runs() {
        use connetto_core::SessionId;
        use connetto_core::auth::{AuthContext, Subject, VerifiedSession};

        fn handle(byte: u8) -> SessionId {
            SessionId::from_uuid(uuid::Uuid::from_bytes([byte; 16]))
        }

        fn key_only(run: u8) -> Principal {
            let mut principal = Principal::unidentified(handle(run));
            principal
                .accept(Subject::Capability(CapabilitySubject::new(ShareLinkKey {
                    namespace_id: "00000000-0000-0000-0000-000000000001".parse().unwrap(),
                    id: "00000000-0000-0000-0000-000000000002".parse().unwrap(),
                })))
                .expect("a capability never conflicts");
            principal
        }

        let first = key_only(1);
        let second = key_only(2);
        assert_eq!(
            meter_key(&first, first.session_id()),
            meter_key(&second, second.session_id()),
            "the same key holder meters in one bucket across two runs"
        );

        let nothing_held: Principal = Principal::unidentified(handle(3));
        let other_run: Principal = Principal::unidentified(handle(4));
        assert_ne!(
            meter_key(&nothing_held, nothing_held.session_id()),
            meter_key(&other_run, other_run.session_id()),
            "a caller holding nothing meters per run rather than sharing one bucket"
        );

        let mut identified: Principal = Principal::unidentified(handle(5));
        identified
            .accept(Subject::Identity(VerifiedSession {
                context: Some(AuthContext::new(connetto_test_harness::ids::user("key:k1"))),
                acting_app: None,
                session_id: handle(5),
                bot_list: None,
                verified_email: None,
            }))
            .expect("one identity is accepted");
        assert_ne!(
            meter_key(&identified, identified.session_id()),
            meter_key(&first, first.session_id()),
            "an identity spelled like the key meters apart from the key holder"
        );
    }

    /// The binding reads the wildcard for a person, the list's own text for
    /// an app whose login resolved one, and the empty list for an app whose
    /// login resolved none, and binds the app's pairs.
    #[test]
    fn the_binding_reads_the_list_and_the_pairs_from_the_caller() {
        use connetto_core::SessionId;
        use connetto_core::auth::{NamespacedId, Subject, VerifiedSession};
        use connetto_core::bots::{BotList, Verb};

        fn handle(byte: u8) -> SessionId {
            SessionId::from_uuid(uuid::Uuid::from_bytes([byte; 16]))
        }

        let person: Principal = Principal::unidentified(handle(1));
        assert_eq!(
            bot_list_for(&person),
            connetto_core::BOT_LIST_WILDCARD,
            "a caller holding no list carries the wildcard"
        );

        let pair = |name: &str| NamespacedId {
            namespace_id: connetto_test_harness::ids::user("namespace"),
            id: connetto_test_harness::ids::user(name),
        };
        let app = |byte: u8, acting_app: ActingApp, bot_list: Option<BotList>| {
            let mut app: Principal = Principal::unidentified(handle(byte));
            app.accept(Subject::Identity(VerifiedSession {
                context: None,
                acting_app: Some(acting_app),
                session_id: handle(byte),
                bot_list,
                verified_email: None,
            }))
            .expect("one login is accepted");
            app
        };

        let installation = app(
            2,
            ActingApp::new(pair("app"), Some(pair("installation"))),
            Some(
                BotList::new([("t".to_owned(), Verb::Read), ("t".to_owned(), Verb::Insert)])
                    .expect("a list reading what it writes"),
            ),
        );
        assert_eq!(
            bot_list_for(&installation),
            "t:read,t:insert",
            "a caller holding a list carries its own text"
        );
        let statements =
            CallerBinding::of(&installation, &BindingSettings::default()).setup_statements();
        for (setting, value) in [
            (
                connetto_core::INSTALLATION_NAMESPACE_SETTING,
                pair("installation").namespace_id,
            ),
            (connetto_core::INSTALLATION_SETTING, pair("installation").id),
            (
                connetto_core::APP_NAMESPACE_SETTING,
                pair("app").namespace_id,
            ),
            (connetto_core::APP_SETTING, pair("app").id),
        ] {
            let bound = format!("SELECT set_config('{setting}', '{value}', true)");
            assert!(statements.contains(&bound), "{bound} in {statements:?}");
        }

        let unlisted = app(3, ActingApp::new(pair("app"), None), None);
        assert_eq!(
            bot_list_for(&unlisted),
            "",
            "an app whose login resolved no list carries the empty list"
        );
    }

    /// A caller holding nothing binds `''` for the user and for subjects the
    /// deployment declared may be unset, and the absent marker otherwise.
    #[test]
    fn an_absent_half_binds_as_its_declaration_reads_it() {
        let anonymous: Principal =
            Principal::unidentified(SessionId::from_uuid(uuid::Uuid::from_bytes([7; 16])));
        let marker = "[]";
        let bound = |unset: UnsetSettings| {
            CallerBinding::of(&anonymous, &BindingSettings::default().with_unset(unset))
                .setup_statements()
        };
        let statement =
            |setting: &str, value: &str| format!("SELECT set_config('{setting}', '{value}', true)");
        for (unset, subjects) in [
            (UnsetSettings::ALWAYS_BOUND, marker),
            (UnsetSettings::ALWAYS_BOUND.with_link_ids(), ""),
        ] {
            assert_eq!(
                bound(unset),
                [
                    statement(DEFAULT_USER_SETTING, ""),
                    statement(DEFAULT_LINK_IDS_SETTING, subjects),
                    statement(VERIFIED_EMAIL_SETTING, ""),
                    statement(
                        connetto_core::BOT_LIST_SETTING,
                        connetto_core::BOT_LIST_WILDCARD
                    ),
                    statement(connetto_core::INSTALLATION_NAMESPACE_SETTING, ""),
                    statement(connetto_core::INSTALLATION_SETTING, ""),
                    statement(connetto_core::APP_NAMESPACE_SETTING, ""),
                    statement(connetto_core::APP_SETTING, ""),
                    statement("role", NO_ROLE),
                ],
                "{unset:?}"
            );
        }
    }

    /// A signed-in caller's verified email is bound alike by the watcher's
    /// request and by the statements the re-execution path runs, the
    /// provider's text unchanged, and a login without one binds `''`.
    #[test]
    fn the_binding_carries_the_verified_email() {
        use connetto_core::auth::{AuthContext, Subject, VerifiedSession};

        let session = SessionId::from_uuid(uuid::Uuid::from_bytes([8; 16]));
        let signed_in = |verified_email: Option<&str>| {
            let mut caller = Principal::unidentified(session);
            caller
                .accept(Subject::Identity(VerifiedSession {
                    context: Some(AuthContext::new(connetto_test_harness::ids::user("ada"))),
                    acting_app: None,
                    session_id: session,
                    bot_list: None,
                    verified_email: verified_email.map(str::to_owned),
                }))
                .expect("one identity is accepted");
            caller
        };
        for (email, bound) in [(Some("Ada@Example.com"), "Ada@Example.com"), (None, "")] {
            let caller = signed_in(email);
            let binding = CallerBinding::of(&caller, &BindingSettings::default());
            let statement =
                format!("SELECT set_config('{VERIFIED_EMAIL_SETTING}', '{bound}', true)");
            assert!(binding.setup_statements().contains(&statement), "{email:?}");
            assert_eq!(
                binding
                    .request()
                    .settings
                    .get(VERIFIED_EMAIL_SETTING)
                    .map(String::as_str),
                Some(bound),
                "{email:?}"
            );
            assert_eq!(
                rendered_caller(&caller).verified_email_binding(),
                bound,
                "a content ticket carries the same email, {email:?}"
            );
        }
    }

    /// Only a signed-in user binds an email. Every other kind binds `''`
    /// even when handed one, so no bot, app or delegated agent reads as the
    /// user it acts near.
    #[test]
    fn a_kind_other_than_authenticated_binds_no_email() {
        use connetto_core::CallerKind;
        use connetto_core::auth::verified_email_binding;

        for kind in CallerKind::ALL {
            let expected = if kind == CallerKind::Authenticated {
                "ada@example.com"
            } else {
                ""
            };
            assert_eq!(
                verified_email_binding(kind, Some("ada@example.com")),
                expected,
                "{kind}"
            );
            assert_eq!(verified_email_binding(kind, None), "", "{kind}");
        }
    }

    /// A caller is bound as its kind's role, anonymous until a login
    /// resolves, and a source without kind roles stays the role it logged in
    /// as.
    #[test]
    fn the_binding_acts_as_the_callers_kind_role() {
        use connetto_core::CallerKind;
        use connetto_core::auth::{AuthContext, Subject, VerifiedSession};

        let session = SessionId::from_uuid(uuid::Uuid::from_bytes([9; 16]));
        let anonymous: Principal = Principal::unidentified(session);
        let mut signed_in: Principal = Principal::unidentified(session);
        signed_in
            .accept(Subject::Identity(VerifiedSession {
                context: Some(AuthContext::new(connetto_test_harness::ids::user("alice"))),
                acting_app: None,
                session_id: session,
                bot_list: None,
                verified_email: None,
            }))
            .expect("one identity is accepted");
        let renamed = KindRoles::defaults()
            .clone()
            .with_role(CallerKind::Authenticated, "app_signed_in");
        let role = |caller: &Principal, settings: &BindingSettings| {
            CallerBinding::of(caller, settings)
                .setup_statements()
                .last()
                .cloned()
                .expect("the role is bound last")
        };
        let kinds = BindingSettings::default().with_kind_roles(renamed);
        assert_eq!(
            role(&anonymous, &kinds),
            "SELECT set_config('role', 'anon', true)"
        );
        assert_eq!(
            role(&signed_in, &kinds),
            "SELECT set_config('role', 'app_signed_in', true)"
        );
        assert_eq!(
            role(&signed_in, &BindingSettings::default()),
            "SELECT set_config('role', 'none', true)",
            "an owner-pool source binds no kind"
        );
    }
}
