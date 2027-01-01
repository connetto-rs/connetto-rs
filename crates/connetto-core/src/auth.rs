//! The caller: identity, capability, and the principal a check receives.
//!
//! A handshake carries zero or more grants. Each is checked on its own and
//! resolves to a [`Subject`] or is refused, and what survives is folded into a
//! [`Principal`]. A principal may carry an identity, or capabilities, or both,
//! or neither, and those four arrival cases are the whole space. Permission
//! checks go through the authorization model rather than through anything here.
//! See `docs/architecture/12-identity-session-capability.md`.

use core::fmt::Display;

use serde::{Deserialize, Serialize};

use crate::SessionId;

/// The setting an application's policies read the caller's identity from,
/// unless it names another.
pub const DEFAULT_USER_SETTING: &str = "app.user_id";

/// The setting holding the caller's presented share links.
pub const DEFAULT_LINK_IDS_SETTING: &str = "app.link_ids";

/// The value a binding gives a half of the caller it does not hold.
///
/// Postgres cannot express absence on a pooled connection: once a custom
/// setting has been bound on a session, even transaction-locally, even by a
/// transaction that rolled back, `current_setting(.., true)` answers `''` for
/// the rest of that session and neither `RESET` nor `DISCARD ALL` takes the
/// placeholder away. So a half left unbound reads as a blank identity to the
/// next caller the pool hands that connection to, which is the one thing
/// chapter 08 forbids.
///
/// Binding this instead makes absence mean the same thing on a fresh and a
/// reused connection. It is minted once per process and no row can carry it,
/// so an owner comparison against it is false rather than accidentally true.
pub fn absent_marker() -> &'static str {
    static MARKER: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        use std::hash::{BuildHasher, Hasher, RandomState};
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u8(0);
        format!("connetto:absent:{:016x}", hasher.finish())
    });
    &MARKER
}

/// Controls whether a caller may leave its link binding unset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct UnsetSettings {
    link_ids: bool,
}

impl UnsetSettings {
    /// Binds an empty array when the caller holds no links.
    pub const ALWAYS_BOUND: Self = Self { link_ids: false };

    /// Allows callers to leave the link binding unset.
    #[must_use]
    pub const fn with_link_ids(self) -> Self {
        Self { link_ids: true }
    }

    /// Whether a request may leave the user setting unset.
    #[must_use]
    pub const fn user_may_be_unset(&self) -> bool {
        true
    }

    /// Reports whether a request may leave its link binding unset.
    #[must_use]
    pub const fn link_ids_may_be_unset(&self) -> bool {
        self.link_ids
    }

    /// The value the user setting takes for a caller holding no identity.
    #[must_use]
    pub fn absent_user(&self) -> &'static str {
        ""
    }

    /// Binds an empty link set for a caller holding no links.
    #[must_use]
    pub fn absent_link_ids(&self) -> &'static str {
        if self.link_ids { "" } else { "[]" }
    }
}

/// The kind of caller a request comes from, each of which acts as its own
/// database role (R108).
///
/// The kinds are flat, so no kind implies another, and a policy for every
/// caller names no role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum CallerKind {
    /// A caller holding no login, reading what share keys and public rows open.
    Anon,
    /// A signed-in user.
    Authenticated,
    /// A bot installation acting as itself.
    BotInstallation,
    /// An app acting as itself.
    Bot,
    /// An agent acting for a user under a consent.
    Delegated,
}

impl CallerKind {
    /// Every kind, in the order a bundle and its version list them.
    pub const ALL: [Self; 5] = [
        Self::Anon,
        Self::Authenticated,
        Self::BotInstallation,
        Self::Bot,
        Self::Delegated,
    ];

    /// The role a deployment that renames nothing creates for this kind.
    #[must_use]
    pub const fn default_role(self) -> &'static str {
        match self {
            Self::Anon => "anon",
            Self::Authenticated => "authenticated",
            Self::BotInstallation => "bot_installation",
            Self::Bot => "bot",
            Self::Delegated => "delegated",
        }
    }

    /// The kind's position in [`ALL`](Self::ALL).
    #[must_use]
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The kind of a caller that is `identified` as a person and acts
    /// through `acting_app`.
    ///
    /// A person acting through an app acts for the person, so it is
    /// delegated. An app with no person behind it acts for its installation
    /// when it names one and as itself otherwise.
    #[must_use]
    pub const fn of(identified: bool, acting_app: Option<&ActingApp>) -> Self {
        match (identified, acting_app) {
            (true, Some(_)) => Self::Delegated,
            (true, None) => Self::Authenticated,
            (false, Some(app)) if app.installation.is_some() => Self::BotInstallation,
            (false, Some(_)) => Self::Bot,
            (false, None) => Self::Anon,
        }
    }
}

/// A row of connetto-schema's namespaced tables, named by its namespace and
/// its id.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NamespacedId {
    /// The namespace holding the row.
    pub namespace_id: rosetta_uuid::Uuid,
    /// The row's id within its namespace.
    pub id: rosetta_uuid::Uuid,
}

impl Display for NamespacedId {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{}/{}", self.namespace_id, self.id)
    }
}

/// The app a caller acts through, and the installation it acts for when it
/// acts for one, each as connetto-schema's `apps` and `app_installations`
/// name it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ActingApp {
    app: NamespacedId,
    installation: Option<NamespacedId>,
}

impl ActingApp {
    /// Name the app and the installation it acts for, if any.
    #[must_use]
    pub const fn new(app: NamespacedId, installation: Option<NamespacedId>) -> Self {
        Self { app, installation }
    }

    /// The app.
    #[must_use]
    pub const fn app(&self) -> NamespacedId {
        self.app
    }

    /// The installation the app acts for, `None` for an app acting as
    /// itself.
    #[must_use]
    pub const fn installation(&self) -> Option<NamespacedId> {
        self.installation
    }

    /// The four values the acting settings hold, in the order of
    /// [`crate::schema::ACTING_APP_SETTINGS`], `None` for a half `acting_app`
    /// does not hold.
    #[must_use]
    pub fn values(acting_app: Option<&Self>) -> [Option<rosetta_uuid::Uuid>; 4] {
        let app = acting_app.map(Self::app);
        let installation = acting_app.and_then(Self::installation);
        [
            installation.map(|pair| pair.namespace_id),
            installation.map(|pair| pair.id),
            app.map(|pair| pair.namespace_id),
            app.map(|pair| pair.id),
        ]
    }

    /// The four values the acting settings bind, [`Self::values`] rendered,
    /// `''` for a half `acting_app` does not hold.
    #[must_use]
    pub fn bindings(acting_app: Option<&Self>) -> [String; 4] {
        Self::values(acting_app).map(|value| value.map(|id| id.to_string()).unwrap_or_default())
    }

    /// The key an app caller owns rows and meters under, its installation
    /// when it acts for one and its app otherwise.
    #[must_use]
    pub fn storage_key(&self) -> String {
        self.installation.map_or_else(
            || format!("app:{}", self.app),
            |installation| format!("installation:{installation}"),
        )
    }
}

/// The value [`crate::schema::VERIFIED_EMAIL_SETTING`] binds for a caller of
/// `kind` whose login kept `email`, `''` for any kind other than a signed-in
/// user and for a login that kept none.
#[must_use]
pub fn verified_email_binding(kind: CallerKind, email: Option<&str>) -> &str {
    match kind {
        CallerKind::Authenticated => email.unwrap_or_default(),
        CallerKind::Anon
        | CallerKind::BotInstallation
        | CallerKind::Bot
        | CallerKind::Delegated => "",
    }
}

/// The kind by the name its default role carries.
impl core::fmt::Display for CallerKind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.default_role())
    }
}

/// The database role each [`CallerKind`] acts as.
///
/// A deployment that shares a role name with another API on the same
/// database, such as Supabase's own `anon`, renames connetto's kinds, since
/// that API's grants would otherwise reach connetto's callers.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KindRoles {
    roles: [std::sync::Arc<str>; 5],
}

impl Default for KindRoles {
    fn default() -> Self {
        Self {
            roles: CallerKind::ALL.map(|kind| kind.default_role().into()),
        }
    }
}

impl KindRoles {
    /// The roles of a deployment that renames nothing, shared by every
    /// borrower.
    #[must_use]
    pub fn defaults() -> &'static Self {
        static DEFAULTS: std::sync::LazyLock<KindRoles> =
            std::sync::LazyLock::new(KindRoles::default);
        &DEFAULTS
    }

    /// The same roles, `kind` acting as `role`.
    #[must_use]
    pub fn with_role(mut self, kind: CallerKind, role: impl Into<std::sync::Arc<str>>) -> Self {
        self.roles[kind.index()] = role.into();
        self
    }

    /// The role `kind` acts as.
    #[must_use]
    pub fn role(&self, kind: CallerKind) -> &str {
        &self.roles[kind.index()]
    }

    /// The role `kind` acts as, shared rather than copied.
    #[must_use]
    pub fn shared_role(&self, kind: CallerKind) -> std::sync::Arc<str> {
        std::sync::Arc::clone(&self.roles[kind.index()])
    }

    /// Every kind with the role it acts as, in [`CallerKind::ALL`] order.
    pub fn iter(&self) -> impl Iterator<Item = (CallerKind, &str)> {
        CallerKind::ALL
            .into_iter()
            .map(|kind| (kind, self.role(kind)))
    }
}

/// Session-scoped identity: a user id and nothing else.
///
/// Tenant and role belong in the authorization model rather than on the
/// session, so neither is carried here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthContext {
    /// Stable user identifier resolved at handshake time.
    pub user_id: rosetta_uuid::Uuid,
}

impl AuthContext {
    /// Build an [`AuthContext`] from a user id.
    pub fn new(user_id: impl Into<rosetta_uuid::Uuid>) -> Self {
        Self {
            user_id: user_id.into(),
        }
    }
}

/// A checked login grant: the person it names, the app it acts through, the
/// auth store's handle for the run it belongs to, and the bot list the login
/// bound when it resolved one.
///
/// A person's login names the person alone, an app's login names the app
/// alone, and a login acting for a person through an app names both, which
/// [`CallerKind::of`] reads as the caller's kind.
///
/// The session id is connetto-owned (minted at login, carried in the signed
/// token's `sid` claim), never the client-fabricated `client_id`, so it
/// survives a worker restart or a fresh transport on the same session.
///
/// The bot list rides the login because it is the one grant that resolves
/// session settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedSession {
    /// The person the session carries, `None` for an app acting with no
    /// person behind it.
    pub context: Option<AuthContext>,
    /// The app the session acts through, `None` for a person's own login.
    pub acting_app: Option<ActingApp>,
    /// The connetto-minted session id, keyed on by the durable watermark.
    pub session_id: crate::SessionId,
    /// The bot list the login bound, when it resolved one.
    pub bot_list: Option<crate::bots::BotList>,
    /// The email the login's provider verified, `None` when it gave none.
    pub verified_email: Option<String>,
}

/// The share link a capability grant names.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CapabilitySubject(ShareLinkKey);

impl CapabilitySubject {
    /// Name a capability subject.
    pub const fn new(key: ShareLinkKey) -> Self {
        Self(key)
    }

    /// The key the authorization model relates permissions to.
    pub const fn key(&self) -> &ShareLinkKey {
        &self.0
    }

    /// Take the key out.
    pub fn into_key(self) -> ShareLinkKey {
        self.0
    }
}

impl core::fmt::Display for CapabilitySubject {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.fmt(f)
    }
}

/// What one checked grant resolved to.
///
/// Both kinds are connetto-signed tokens differing only in the kind of subject
/// they name, which is why one checker reads either and no order of checks is
/// load-bearing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// A login grant, naming a person and the run the auth store opened.
    Identity(VerifiedSession),
    /// A capability grant, naming a subject that is not a person.
    Capability(CapabilitySubject),
}

/// The caller an authorization check receives.
///
/// The handle is not optional. An authenticated run uses the auth store's, and
/// a run with no identity uses one connetto minted at the handshake, so resume,
/// the per-subscription cursor, the exactly-once watermark and the connection
/// registry key on the same thing in all four arrival cases.
///
/// An identity is present or it is not, and capabilities are held zero or many
/// times, so the four cases are the entire space and there is no fifth state to
/// leave unused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    session_id: SessionId,
    identity: Option<AuthContext>,
    acting_app: Option<ActingApp>,
    capabilities: Vec<CapabilitySubject>,
    bot_list: Option<crate::bots::BotList>,
    verified_email: Option<String>,
}

impl Principal {
    /// A caller carrying no identity, on the handle connetto minted for it.
    ///
    /// Capabilities are folded in afterwards with [`accept`](Self::accept), so
    /// this is the starting point for every handshake and an identity that
    /// resolves replaces the minted handle with the auth store's.
    #[must_use]
    pub const fn unidentified(session_id: SessionId) -> Self {
        Self {
            session_id,
            identity: None,
            acting_app: None,
            capabilities: Vec::new(),
            bot_list: None,
            verified_email: None,
        }
    }

    /// Fold one checked grant in.
    ///
    /// A capability joins the set. An identity takes the handle with it,
    /// because an identified run is keyed by the store's session rather than by
    /// a minted one. A second identity is refused and both are dropped: a run
    /// has one identity, and keeping whichever arrived first would make the
    /// order of checks decide the caller.
    ///
    /// # Errors
    ///
    /// Returns `AmbiguousIdentity` when a second `Subject::Identity` is offered because a run permits only one identity.
    pub fn accept(&mut self, subject: Subject) -> Result<(), AmbiguousIdentity> {
        match subject {
            Subject::Capability(subject) => {
                self.capabilities.push(subject);
                Ok(())
            }
            Subject::Identity(session) if !self.logged_in() => {
                self.identity = session.context;
                self.acting_app = session.acting_app;
                self.session_id = session.session_id;
                self.bot_list = session.bot_list;
                self.verified_email = session.verified_email;
                Ok(())
            }
            Subject::Identity(_) => {
                self.identity = None;
                self.acting_app = None;
                self.bot_list = None;
                self.verified_email = None;
                Err(AmbiguousIdentity)
            }
        }
    }

    /// A copy keeping the session, identity, and bot list, with the
    /// capability set replaced by `capabilities`, deduplicated by rendering in
    /// first-seen order, since a policy compares the rendering.
    #[must_use]
    pub fn with_capabilities(
        &self,
        capabilities: impl IntoIterator<Item = CapabilitySubject>,
    ) -> Self {
        let mut held: Vec<CapabilitySubject> = Vec::new();
        for capability in capabilities {
            if !held.contains(&capability) {
                held.push(capability);
            }
        }
        Self {
            session_id: self.session_id,
            identity: self.identity.clone(),
            acting_app: self.acting_app,
            capabilities: held,
            bot_list: self.bot_list.clone(),
            verified_email: self.verified_email.clone(),
        }
    }

    /// Take the capability set out, consuming the caller.
    #[must_use]
    pub fn into_capabilities(self) -> Vec<CapabilitySubject> {
        self.capabilities
    }
    /// The durable handle for this run, minted or from the auth store.
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session_id
    }

    /// The identity, when a login grant resolved.
    #[must_use]
    pub const fn identity(&self) -> Option<&AuthContext> {
        self.identity.as_ref()
    }

    /// The kind this caller acts as, as [`CallerKind::of`] reads its person
    /// and its app.
    #[must_use]
    pub const fn kind(&self) -> CallerKind {
        CallerKind::of(self.identity.is_some(), self.acting_app.as_ref())
    }

    /// The identity of a person acting for themselves, the one a device, its
    /// enrolment and the courier belong to, `None` for a caller acting
    /// through an app.
    #[must_use]
    pub const fn own_identity(&self) -> Option<&AuthContext> {
        match self.acting_app {
            None => self.identity.as_ref(),
            Some(_) => None,
        }
    }

    /// Whether a login resolved on this run, a person's or an app's.
    #[must_use]
    pub const fn logged_in(&self) -> bool {
        self.identity.is_some() || self.acting_app.is_some()
    }

    /// The app the caller acts through, when its login named one.
    #[must_use]
    pub const fn acting_app(&self) -> Option<&ActingApp> {
        self.acting_app.as_ref()
    }

    /// The bot list a login bound on this run, when one resolved it.
    #[must_use]
    pub fn bot_list(&self) -> Option<&crate::bots::BotList> {
        self.bot_list.as_ref()
    }

    /// The email the login's provider verified, when a login resolved one.
    #[must_use]
    pub fn verified_email(&self) -> Option<&str> {
        self.verified_email.as_deref()
    }

    /// The subjects whose capability grants resolved, in no meaningful order.
    #[must_use]
    pub fn capabilities(&self) -> &[CapabilitySubject] {
        &self.capabilities
    }
}

/// What a write ticket carries when its caller uploads another account's
/// file (R79 decision 17): the account the manifest is recorded for. The carry
/// is audited under the session the ticket's [`ContentCaller`] names, which a
/// carry always has, since only a login may carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentCarry {
    /// The account the deployment's `connetto_file_owner` answered for the
    /// file, which the manifest records as its uploader.
    pub owner: rosetta_uuid::Uuid,
}

impl ContentCarry {
    /// The key the carried upload is recorded and metered under, the owner's
    /// own, as [`ContentCaller::storage_key`] renders an identity.
    #[must_use]
    pub fn storage_key(&self) -> String {
        identity_key(&self.owner)
    }
}

/// The key an identity owns rows and meters under.
fn identity_key(identity: &rosetta_uuid::Uuid) -> String {
    format!("user:{identity}")
}

/// The caller bound when a content ticket was minted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentCaller {
    identity: Option<rosetta_uuid::Uuid>,
    acting_app: Option<ActingApp>,
    session: Option<SessionId>,
    links: Vec<ShareLinkKey>,
    bot_list: String,
    verified_email: Option<String>,
}

impl ContentCaller {
    /// Name every value.
    ///
    /// `session` is the session of the login the identity came from, `None`
    /// for a caller holding no login. `bot_list` is the value the caller's
    /// connection binds into [`crate::schema::BOT_LIST_SETTING`], the wildcard
    /// for a caller holding no login, so the ticket and the connection hold
    /// the caller to one list.
    #[must_use]
    pub fn new(
        identity: Option<rosetta_uuid::Uuid>,
        session: Option<SessionId>,
        links: impl IntoIterator<Item = ShareLinkKey>,
        bot_list: String,
    ) -> Self {
        Self {
            identity,
            acting_app: None,
            session,
            links: {
                let mut links: Vec<ShareLinkKey> = links.into_iter().collect();
                links.sort_unstable();
                links.dedup();
                links
            },
            bot_list,
            verified_email: None,
        }
    }

    /// The same caller, its login having kept `verified_email`.
    #[must_use]
    pub fn with_verified_email(mut self, verified_email: Option<String>) -> Self {
        self.verified_email = verified_email;
        self
    }

    /// The same caller, acting through `acting_app`.
    #[must_use]
    pub const fn with_acting_app(mut self, acting_app: Option<ActingApp>) -> Self {
        self.acting_app = acting_app;
        self
    }

    /// The app the caller acts through, when its login named one.
    #[must_use]
    pub const fn acting_app(&self) -> Option<&ActingApp> {
        self.acting_app.as_ref()
    }

    /// The value the caller's connection binds into
    /// [`crate::schema::VERIFIED_EMAIL_SETTING`], as
    /// [`verified_email_binding`] answers it for the caller's kind.
    #[must_use]
    pub fn verified_email_binding(&self) -> &str {
        verified_email_binding(self.kind(), self.verified_email.as_deref())
    }

    /// The identity, when a login grant resolved.
    #[must_use]
    pub fn identity(&self) -> Option<&rosetta_uuid::Uuid> {
        self.identity.as_ref()
    }

    /// The kind this caller acts as, as [`CallerKind::of`] reads its person
    /// and its app.
    #[must_use]
    pub const fn kind(&self) -> CallerKind {
        CallerKind::of(self.identity.is_some(), self.acting_app.as_ref())
    }

    /// The login's session, `None` for a caller holding no login.
    #[must_use]
    pub const fn session(&self) -> Option<SessionId> {
        self.session
    }

    /// Returns the sorted, distinct share links held by the caller.
    #[must_use]
    pub fn links(&self) -> &[ShareLinkKey] {
        &self.links
    }

    /// The bot list the caller's connection binds into
    /// [`crate::schema::BOT_LIST_SETTING`], the wildcard for a caller holding
    /// no login.
    #[must_use]
    pub fn bot_list(&self) -> &str {
        &self.bot_list
    }

    /// Encodes the held links for caller binding.
    ///
    /// # Panics
    ///
    /// Panics if serialization of a share link fails.
    #[must_use]
    pub fn link_ids(&self) -> Option<String> {
        (!self.links.is_empty())
            .then(|| serde_json::to_string(&self.links).expect("share links serialize"))
    }

    /// Identifies the caller for storage and metering.
    ///
    /// # Panics
    ///
    /// Panics if serialization of a share link fails.
    #[must_use]
    pub fn storage_key(&self) -> Option<String> {
        self.identity()
            .map(identity_key)
            .or_else(|| self.acting_app.as_ref().map(ActingApp::storage_key))
            .or_else(|| self.link_ids().map(|links| format!("keys:{links}")))
    }
}

impl Default for ContentCaller {
    fn default() -> Self {
        Self {
            identity: None,
            acting_app: None,
            session: None,
            links: Vec::new(),
            bot_list: crate::BOT_LIST_WILDCARD.to_owned(),
            verified_email: None,
        }
    }
}

/// A share link identified within its namespace.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct ShareLinkKey {
    /// The namespace containing the link.
    pub namespace_id: rosetta_uuid::Uuid,
    /// The link's identifier within its namespace.
    pub id: rosetta_uuid::Uuid,
}

impl Display for ShareLinkKey {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{}/{}", self.namespace_id, self.id)
    }
}

impl ShareLinkKey {
    /// Encodes the held links for caller binding.
    ///
    /// # Panics
    ///
    /// Panics if serialization of a share link fails.
    #[must_use]
    pub fn link_ids(keys: &[CapabilitySubject]) -> Option<String> {
        let mut links: Vec<Self> = keys.iter().map(|subject| *subject.key()).collect();
        links.sort_unstable();
        links.dedup();
        (!links.is_empty()).then(|| serde_json::to_string(&links).expect("share links serialize"))
    }
}
/// More than one login grant resolved on one handshake.
///
/// The identity is dropped rather than picked, so the caller proceeds
/// unidentified and the outcome does not depend on which grant was checked
/// first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AmbiguousIdentity;

impl core::fmt::Display for AmbiguousIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("more than one login grant resolved")
    }
}

impl std::error::Error for AmbiguousIdentity {}

#[cfg(test)]
mod tests {
    use super::*;

    fn user(name: &str) -> rosetta_uuid::Uuid {
        uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes()).into()
    }

    fn link(name: &str) -> ShareLinkKey {
        ShareLinkKey {
            namespace_id: user("namespace"),
            id: user(name),
        }
    }

    fn handle(byte: u8) -> SessionId {
        SessionId::from_uuid(uuid::Uuid::from_bytes([byte; 16]))
    }

    fn login(byte: u8, name: &str) -> Subject {
        Subject::Identity(VerifiedSession {
            context: Some(AuthContext::new(user(name))),
            acting_app: None,
            session_id: handle(byte),
            bot_list: None,
            verified_email: None,
        })
    }

    #[test]
    fn share_links_round_trip_and_bind_as_distinct_objects() {
        let first = link("first");
        let second = link("second");
        assert_eq!(
            serde_json::from_str::<ShareLinkKey>(&serde_json::to_string(&first).unwrap()).unwrap(),
            first
        );
        let keys = [
            CapabilitySubject::new(second),
            CapabilitySubject::new(first),
            CapabilitySubject::new(second),
        ];
        let encoded = ShareLinkKey::link_ids(&keys).unwrap();
        let decoded: Vec<ShareLinkKey> = serde_json::from_str(&encoded).unwrap();
        let mut expected = vec![first, second];
        expected.sort_unstable();
        assert_eq!(decoded, expected);
        let caller = ContentCaller::new(
            None,
            None,
            keys.iter().map(|subject| *subject.key()),
            crate::BOT_LIST_WILDCARD.to_owned(),
        );
        assert_eq!(caller.link_ids(), Some(encoded));
        assert_eq!(ContentCaller::default().link_ids(), None);
    }

    #[test]
    fn nothing_resolved_keeps_the_minted_handle() {
        let principal: Principal = Principal::unidentified(handle(1));
        assert_eq!(principal.session_id(), handle(1));
        assert!(principal.identity().is_none());
        assert_eq!(principal.capabilities(), []);
    }

    #[test]
    fn a_capability_alone_leaves_the_caller_unidentified() {
        let mut principal: Principal = Principal::unidentified(handle(1));
        principal
            .accept(Subject::Capability(CapabilitySubject::new(link("abc"))))
            .unwrap();
        assert_eq!(principal.session_id(), handle(1));
        assert!(principal.identity().is_none());
        assert_eq!(principal.capabilities().len(), 1);
    }

    #[test]
    fn an_identity_takes_the_handle_with_it() {
        let mut principal: Principal = Principal::unidentified(handle(1));
        principal.accept(login(2, "alice")).unwrap();
        assert_eq!(principal.session_id(), handle(2));
        assert_eq!(principal.identity().unwrap().user_id, user("alice"));
    }

    #[test]
    fn identity_and_capability_arrive_together() {
        let mut principal: Principal = Principal::unidentified(handle(1));
        principal
            .accept(Subject::Capability(CapabilitySubject::new(link("abc"))))
            .unwrap();
        principal.accept(login(2, "alice")).unwrap();
        assert_eq!(principal.session_id(), handle(2));
        assert_eq!(principal.identity().unwrap().user_id, user("alice"));
        assert_eq!(principal.capabilities().len(), 1);
    }

    /// A replaced capability set keeps the handle, identity, and bot list,
    /// and drops repeats in first-seen order.
    #[test]
    fn with_capabilities_replaces_the_set_and_keeps_the_caller() {
        use crate::bots::{BotList, Verb};

        let mut principal: Principal = Principal::unidentified(handle(1));
        principal
            .accept(Subject::Identity(VerifiedSession {
                context: Some(AuthContext::new(user("bot-a"))),
                acting_app: None,
                session_id: handle(2),
                bot_list: Some(BotList::new([("t".to_owned(), Verb::Read)]).unwrap()),
                verified_email: None,
            }))
            .unwrap();
        principal
            .accept(Subject::Capability(CapabilitySubject::new(link("old"))))
            .unwrap();

        let replaced = principal.with_capabilities([
            CapabilitySubject::new(link("one")),
            CapabilitySubject::new(link("two")),
            CapabilitySubject::new(link("one")),
        ]);

        assert_eq!(replaced.session_id(), handle(2));
        assert_eq!(replaced.identity().unwrap().user_id, user("bot-a"));
        assert_eq!(
            replaced.bot_list().unwrap().entries(),
            &[("t".to_owned(), Verb::Read)]
        );
        assert_eq!(
            replaced.capabilities(),
            &[
                CapabilitySubject::new(link("one")),
                CapabilitySubject::new(link("two")),
            ]
        );
        assert_eq!(principal.capabilities().len(), 1, "the caller is unchanged");
    }

    #[test]
    fn two_logins_drop_the_identity_whichever_arrived_first() {
        let mut first: Principal = Principal::unidentified(handle(1));
        first.accept(login(2, "alice")).unwrap();
        assert!(first.accept(login(3, "bob")).is_err());

        let mut second: Principal = Principal::unidentified(handle(1));
        second.accept(login(3, "bob")).unwrap();
        assert!(second.accept(login(2, "alice")).is_err());

        assert!(first.identity().is_none());
        assert!(second.identity().is_none());
    }

    /// A login that resolves a bot list binds it to the caller, and a person's
    /// login resolves none.
    #[test]
    fn a_login_binds_the_bot_list_it_resolves() {
        use crate::bots::{BotList, Verb};

        let mut principal: Principal = Principal::unidentified(handle(1));
        principal
            .accept(Subject::Identity(VerifiedSession {
                context: Some(AuthContext::new(user("bot-a"))),
                acting_app: None,
                session_id: handle(2),
                bot_list: Some(
                    BotList::new([("t".to_owned(), Verb::Read), ("t".to_owned(), Verb::Insert)])
                        .unwrap(),
                ),
                verified_email: None,
            }))
            .unwrap();
        assert_eq!(
            principal.bot_list().unwrap().entries(),
            &[("t".to_owned(), Verb::Read), ("t".to_owned(), Verb::Insert),],
            "the list the login resolved is what the caller carries"
        );

        let mut person: Principal = Principal::unidentified(handle(3));
        person.accept(login(4, "alice")).unwrap();
        assert!(person.bot_list().is_none());

        // A second identity drops the list with it.
        let mut ambiguous: Principal = Principal::unidentified(handle(5));
        ambiguous
            .accept(Subject::Identity(VerifiedSession {
                context: Some(AuthContext::new(user("bot-a"))),
                acting_app: None,
                session_id: handle(6),
                bot_list: Some(BotList::new([("t".to_owned(), Verb::Read)]).unwrap()),
                verified_email: None,
            }))
            .unwrap();
        assert!(ambiguous.accept(login(7, "bob")).is_err());
        assert!(ambiguous.bot_list().is_none());
    }
}
