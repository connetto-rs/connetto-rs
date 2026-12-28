//! Schema identity shared between client and server.
//!
//! Two values identify a schema. The [`Major`] is the application schema
//! major its source declares, the number a handshake is routed and refused
//! by and the number a replica and its device-private tier record. The
//! [`SchemaVersion`] is a content hash of the whole build artifact, which
//! catches the same major built from a different schema.
//!
//! A [`SchemaVersion`] always holds a real content hash. The absence of a
//! declared version is modeled out of band, as `Option<SchemaVersion>` on the
//! config and ack boundaries, never as an empty hash. There is deliberately no
//! `Default`: a fabricated empty hash is not a hash, and an in-band sentinel is
//! exactly what let a stale-check bug slip through. Staleness is checked only
//! when both sides declare a version (both `Some`).
//!
//! The one build artifact a schema produces is the [`SchemaBundle`]: the two
//! Postgres source documents, the translated replica DDL they produce under
//! connetto's fixed translation options, the policy table pairs, the policy
//! views, and an optional translated local tier. Its `version()` hashes the
//! whole bundle, so a client and its server that translate the same sources
//! with the same pg2sqlite agree bit-for-bit, and a different pg2sqlite
//! revision, which emits a different replica DDL for the same sources, reads
//! as an outdated build. Its `major()` is read from the schema source, so it
//! cannot drift from the document it describes.
//!
//! [`HandshakeAck`]: crate::messages::HandshakeAck

use core::fmt;
use core::num::NonZeroU32;
use std::sync::Arc;

pub use pg2sqlite_runtime::HelperFunction;
use serde::{Deserialize, Serialize};

use crate::auth::{KindRoles, UnsetSettings};

mod record;

/// The replica's local name for `current_setting('app.user_id')`, which the
/// identity arm of every deployment policy compares against.
pub const CALLER_FUNCTION: &str = "current_app_user";

/// The replica's local name for `current_setting('app.subjects')`, which the
/// membership arm of a policy searches.
///
/// A caller holding no key answers NULL, and the translated search is NULL
/// with it, so that arm admits nothing rather than everything.
pub const SUBJECTS_FUNCTION: &str = "current_app_subjects";
/// The session setting connetto binds on every caller's connection with the
/// bot's effective list, its `table:verb` entries joined by
/// [`BOT_LIST_SEPARATOR`], which the generated cap policy of every synced
/// table compares.
pub const BOT_LIST_SETTING: &str = "app.bot_list";

/// The replica's local name for `current_setting('app.bot_list')`, which the
/// generated cap policy of every synced table searches.
///
/// A connection carrying no list answers `NULL`-like nothing to the search,
/// so it fails closed and sees or writes nothing, which is why every
/// person's connection carries [`BOT_LIST_WILDCARD`] instead.
pub const BOT_LIST_FUNCTION: &str = "current_bot_list";

/// The separator a bot list packs its `table:verb` entries with.
pub const BOT_LIST_SEPARATOR: char = ',';

/// The setting naming the namespace of the installation a request acts for,
/// a `uuid` set together with [`INSTALLATION_SETTING`].
pub const INSTALLATION_NAMESPACE_SETTING: &str = "app.installation_namespace_id";

/// The setting naming the installation a request acts for, a `uuid`.
pub const INSTALLATION_SETTING: &str = "app.installation_id";

/// The setting naming the namespace of the app a request acts as, a `uuid`
/// set together with [`APP_SETTING`].
pub const APP_NAMESPACE_SETTING: &str = "app.app_namespace_id";

/// The setting naming the app a request acts as, a `uuid`.
pub const APP_SETTING: &str = "app.app_id";

/// The setting holding the share links a request presents, a JSON array of
/// objects keyed by `namespace_id` and `id`, both `uuid`.
pub const LINK_IDS_SETTING: &str = "app.link_ids";

/// The setting holding the caller's verified email, text.
pub const VERIFIED_EMAIL_SETTING: &str = "app.verified_email";

/// The session settings connetto-schema's policies read that connetto
/// declares and binds on no request, each beside the replica function that
/// answers it with `NULL`, so a deployment on connetto-schema translates and
/// reads each as unset on the server and on every replica.
pub const UNBOUND_SETTINGS: [(&str, &str); 6] = [
    (
        INSTALLATION_NAMESPACE_SETTING,
        "current_installation_namespace_id",
    ),
    (INSTALLATION_SETTING, "current_installation_id"),
    (APP_NAMESPACE_SETTING, "current_app_namespace_id"),
    (APP_SETTING, "current_app_id"),
    (LINK_IDS_SETTING, "current_link_ids"),
    (VERIFIED_EMAIL_SETTING, "current_verified_email"),
];

/// The comment a schema source declares its major with, alone on its line
/// and followed by the number, as in `-- connetto:major 3`.
pub const MAJOR_DIRECTIVE: &str = "-- connetto:major";

/// An application schema major, the number every incompatible schema change
/// increments. Majors start at 1.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Major(NonZeroU32);

impl Major {
    /// The major `value`, or `None` for 0, which no schema declares.
    #[must_use]
    pub const fn new(value: u32) -> Option<Self> {
        match NonZeroU32::new(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// The number.
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }

    /// The major `source` declares through [`MAJOR_DIRECTIVE`].
    ///
    /// # Errors
    ///
    /// [`MajorError::Missing`] when no line carries the directive,
    /// [`MajorError::Repeated`] when more than one does, and
    /// [`MajorError::Invalid`] when its value is not a number from 1 up.
    pub fn declared_in(source: &str) -> Result<Self, MajorError> {
        let mut values = source
            .lines()
            .filter_map(|line| line.trim().strip_prefix(MAJOR_DIRECTIVE));
        let value = values.next().ok_or(MajorError::Missing)?;
        if values.next().is_some() {
            return Err(MajorError::Repeated);
        }
        let value = value.trim();
        value
            .parse::<u32>()
            .ok()
            .and_then(Self::new)
            .ok_or_else(|| MajorError::Invalid(value.to_owned()))
    }
}

impl fmt::Display for Major {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Debug for Major {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Major({})", self.0)
    }
}

/// Why a schema source does not declare a usable major.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MajorError {
    /// No line carries [`MAJOR_DIRECTIVE`].
    #[error("the schema source declares no major, add a `{MAJOR_DIRECTIVE} N` line")]
    Missing,
    /// More than one line carries it.
    #[error("the schema source declares its major more than once")]
    Repeated,
    /// The value is not a number from 1 up.
    #[error("the schema source declares major {0:?}, which is not a number from 1 up")]
    Invalid(String),
}

/// The list entry every person's connection carries, which every generated
/// cap policy admits, so a person is held to its own rules alone.
pub const BOT_LIST_WILDCARD: &str = "*";

/// The name the translated DDL calls for a client-authored UUID primary key,
/// which the application registers on every replica connection it opens.
pub const UUID_FUNCTION: &str = "uuidv4";

/// The function a translated `jsonb` value passes through, answering the text
/// PostgreSQL prints for it.
pub const JSONB_FUNCTION: &str = "connetto_jsonb";

/// The function a translated `->>` or `#>>` calls, answering the text it
/// extracts as PostgreSQL does.
pub const JSONB_TEXT_FUNCTION: &str = "connetto_jsonb_text";

/// The collation a translated `jsonb` column declares, ordering documents as
/// `jsonb`'s btree operator class does.
pub const JSONB_COLLATION: &str = "connetto_jsonb";

/// pg2sqlite's `jsonb` functions and collation under [`JSONB_FUNCTION`],
/// [`JSONB_TEXT_FUNCTION`] and [`JSONB_COLLATION`], the set the translation
/// names and every replica connection registers.
#[cfg(feature = "sqlite-functions")]
#[must_use]
pub fn jsonb_functions() -> pg2sqlite_runtime::JsonbFunctions {
    pg2sqlite_runtime::JsonbFunctions::new(JSONB_FUNCTION, JSONB_TEXT_FUNCTION, JSONB_COLLATION)
}

/// The SQLite function a translated `lower` calls, folding as the server does.
pub const LOWER_FUNCTION: &str = "connetto_lower";

/// The SQLite function a translated `upper` calls, folding as the server does.
pub const UPPER_FUNCTION: &str = "connetto_upper";

/// pg2sqlite's case folds under [`LOWER_FUNCTION`] and [`UPPER_FUNCTION`],
/// which the translation names and every replica connection registers.
#[cfg(feature = "sqlite-functions")]
#[must_use]
pub fn case_fold_functions() -> pg2sqlite_runtime::CaseFoldFunctions {
    pg2sqlite_runtime::CaseFoldFunctions::new(LOWER_FUNCTION, UPPER_FUNCTION)
}

/// The SQLite function a translated `~` and `!~` call, matching as the server
/// does.
pub const REGEX_FUNCTION: &str = "connetto_regex_match";

/// pg2sqlite's regular expression match under [`REGEX_FUNCTION`], which the
/// translation names and every replica connection registers.
#[cfg(feature = "sqlite-functions")]
#[must_use]
pub fn regex_functions() -> pg2sqlite_runtime::RegexFunctions {
    pg2sqlite_runtime::RegexFunctions::new(REGEX_FUNCTION)
}

/// The SQLite function of the role a replica connection acts as. A statement
/// a policy or a grant gates fails where it is not a role of the deployment.
pub const ACTING_ROLE_FUNCTION: &str = "connetto_acting_role";

/// Registers [`ACTING_ROLE_FUNCTION`] on `conn` answering `role`, in place of
/// the role it answered before, or nothing for a replica translated for no
/// role.
///
/// # Errors
///
/// SQLite's refusal of the registration.
#[cfg(feature = "sqlite-functions")]
pub fn register_acting_role(
    conn: &mut diesel::sqlite::SqliteConnection,
    role: Option<&str>,
) -> diesel::QueryResult<()> {
    use diesel::sqlite::SqliteFunctionBehavior;

    let Some(role) = role.map(str::to_owned) else {
        return Ok(());
    };
    conn.register_noarg_sql_function::<diesel::sql_types::Text, _, _>(
        ACTING_ROLE_FUNCTION,
        SqliteFunctionBehavior::DETERMINISTIC | SqliteFunctionBehavior::INNOCUOUS,
        move || role.clone(),
    )
}

/// Registers on `conn` the [`jsonb_functions`], the [`case_fold_functions`]
/// and the [`regex_functions`], which a translated replica's DDL may call
/// before any row exists, and `role` as [`register_acting_role`] does.
///
/// # Errors
///
/// SQLite's refusal of a registration.
#[cfg(feature = "sqlite-functions")]
pub fn register_replica_functions(
    conn: &mut diesel::sqlite::SqliteConnection,
    role: Option<&str>,
) -> diesel::QueryResult<()> {
    jsonb_functions()
        .register(conn)
        .and_then(|()| case_fold_functions().register(conn))
        .and_then(|()| regex_functions().register(conn))
        .and_then(|()| register_acting_role(conn, role))
}

/// The table the RLS translation's monitoring triggers write violations to.
pub const AUDIT_TABLE: &str = "rls_audit";

/// The SQLite function connetto registers on every replica connection and
/// holds true only while applying its own writes, lifting the translation's
/// row-level security for them as PostgreSQL lifts it for the table owner.
pub const WRITE_EXEMPTION_FUNCTION: &str = "connetto_write_exempt";

/// The SQLite function connetto registers on every replica connection and
/// holds true only while applying rows the server already judged, so no
/// translated trigger fires and no check the replica holds as a trigger
/// judges them again, as a PostgreSQL subscriber applies replicated rows.
pub const DELIVERY_FUNCTION: &str = "connetto_delivering";

/// The SQLite function every replica connection registers and the
/// translated triggers call as `name(1)` before and `name(-1)` after each run
/// of writes the server derives itself, so the replica keeps those rows out of
/// its upload (R118 decision 8).
pub const DERIVED_WRITE_FUNCTION: &str = "connetto_derived_write";

/// The domain tag every bundle hash starts with, so a bundle hash can never
/// collide with a [`schema_hash`] of the same bytes.
const BUNDLE_DOMAIN_TAG: &str = "connetto-schema-bundle-v2\0";

/// The one build artifact a schema produces, held identically by the server
/// (derived at boot from its Postgres sources) and by an application build
/// (translated at build time from the same sources).
///
/// It holds the two Postgres source documents, an optional translated local
/// tier, and the [`ReplicaCopy`] a caller of every
/// [`CallerKind`](crate::auth::CallerKind) opens, whose statements ask
/// [`ACTING_ROLE_FUNCTION`] for the role the caller acts as.
/// The local tier is a separate database, attached under its own schema on a
/// replica, so it is not part of the synced shape the version covers and
/// changing it does not change the version.
///
/// The version is always the hash of these contents, computed by
/// [`version`](SchemaBundle::version), and there is no other way to obtain
/// the version of a bundle. A bundle cannot be given a version, so the DDL an
/// application applies and the version it presents cannot drift apart. The
/// [`major`](SchemaBundle::major) is read from the schema source the same
/// way, so it sits inside the version too.
#[derive(Clone)]
pub struct SchemaBundle {
    schema_source: String,
    policies_source: String,
    local_tier_ddl: Option<String>,
    local_tier_deferred_checks: Option<DeferredChecks>,
    replica: Arc<ReplicaCopy>,
    major: Major,
    tier_history: TierHistory,
    unset_settings: UnsetSettings,
    kind_roles: Option<KindRoles>,
}

/// How a transaction judges the firings the deferred constraint triggers of
/// one database queued, which it does last before its `COMMIT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeferredChecks {
    pending: String,
    statements: String,
}

impl DeferredChecks {
    /// The checks `statements` run, needed only while the query `pending`
    /// answers a row.
    #[must_use]
    pub fn new(pending: impl Into<String>, statements: impl Into<String>) -> Self {
        Self {
            pending: pending.into(),
            statements: statements.into(),
        }
    }

    /// The query answering a row while a check is queued.
    #[must_use]
    pub fn pending(&self) -> &str {
        &self.pending
    }

    /// The statements running every queued check, which fail with the message
    /// of the first one violated.
    #[must_use]
    pub fn statements(&self) -> &str {
        &self.statements
    }
}

/// What a caller's replica holds: the translated replica DDL, the source
/// tables, the policy table pairs the translation split, the policy views it
/// emitted, the columns it added, the tables a device stores once for every
/// account with the shared store's layout, the connection program, the
/// deferred checks a writing transaction runs before its commit, and the
/// helpers the DDL calls.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplicaCopy {
    replica_ddl: String,
    tables: Vec<String>,
    policy_tables: Vec<(String, String)>,
    policy_views: Vec<String>,
    markers: Vec<String>,
    shared_tables: Vec<String>,
    shared_layout: Option<SharedLayout>,
    connection_ddl: String,
    deferred_checks: Option<DeferredChecks>,
    #[serde(with = "record::helper_functions")]
    helper_functions: Vec<HelperFunction<String>>,
    helper_tables: Vec<(String, String)>,
    function_args: usize,
    insert_columns: Vec<(String, String, Vec<String>)>,
}

/// The generated structural step of one local-tier boundary, from the major
/// it starts at to the next (R31).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierBoundary {
    from: Major,
    sql: String,
}

impl TierBoundary {
    /// The step from `from` to the next major, as the SQL the build generated.
    #[must_use]
    pub fn new(from: Major, sql: impl Into<String>) -> Self {
        Self {
            from,
            sql: sql.into(),
        }
    }

    /// The major the step starts at.
    #[must_use]
    pub const fn from(&self) -> Major {
        self.from
    }

    /// The generated SQL, run against the tier alone.
    #[must_use]
    pub fn sql(&self) -> &str {
        &self.sql
    }
}

/// What a build knows about its local tier's past (R31): the oldest major it
/// exported, the first major whose export had a tier, and the generated step
/// of every boundary from the oldest up to the build's own major.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TierHistory {
    oldest: Major,
    first_with_tier: Option<Major>,
    boundaries: Vec<TierBoundary>,
}

impl TierHistory {
    /// A history starting at `oldest`, whose first tier appeared at
    /// `first_with_tier`, with `boundaries` in ascending order.
    #[must_use]
    pub const fn new(
        oldest: Major,
        first_with_tier: Option<Major>,
        boundaries: Vec<TierBoundary>,
    ) -> Self {
        Self {
            oldest,
            first_with_tier,
            boundaries,
        }
    }

    /// The oldest major a tier can be migrated from.
    #[must_use]
    pub const fn oldest(&self) -> Major {
        self.oldest
    }

    /// The first major whose build had a tier, `None` while none has.
    #[must_use]
    pub const fn first_with_tier(&self) -> Option<Major> {
        self.first_with_tier
    }

    /// The generated steps, oldest boundary first.
    #[must_use]
    pub fn boundaries(&self) -> &[TierBoundary] {
        &self.boundaries
    }

    /// Check that the boundaries run one by one from the oldest major to
    /// `build`, and that the first tier is no later than `build`.
    fn check_reaches(&self, build: Major) -> Result<(), TierHistoryError> {
        let mut next = self.oldest.get();
        for boundary in &self.boundaries {
            if boundary.from.get() != next {
                return Err(TierHistoryError::Gap {
                    expected: next,
                    found: boundary.from,
                });
            }
            next += 1;
        }
        if next != build.get() {
            return Err(TierHistoryError::Short {
                reached: next,
                build,
            });
        }
        match self.first_with_tier {
            Some(first) if first < self.oldest || first > build => {
                Err(TierHistoryError::FirstTierOutside { first, build })
            }
            _ => Ok(()),
        }
    }
}

/// Why a tier history does not fit the bundle it was given to.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TierHistoryError {
    /// A boundary is missing between two others.
    #[error("the tier history jumps to major {found}, expected a boundary from {expected}")]
    Gap {
        /// The major the next boundary had to start at.
        expected: u32,
        /// The major it started at.
        found: Major,
    },
    /// The boundaries stop short of the build's major, or run past it.
    #[error("the tier history reaches major {reached}, the build is major {build}")]
    Short {
        /// The major the last boundary reaches.
        reached: u32,
        /// The major the build is at.
        build: Major,
    },
    /// The first major with a tier lies outside the history.
    #[error(
        "the tier history says the tier first appeared at major {first}, outside the history up to {build}"
    )]
    FirstTierOutside {
        /// The first major with a tier.
        first: Major,
        /// The major the build is at.
        build: Major,
    },
}

impl SchemaBundle {
    /// Build a bundle from its contents, in the one place the contents are
    /// authoritative, the build step that translated them or a test.
    ///
    /// `local_tier_ddl` is the translated local tier, when the build has one.
    ///
    /// # Errors
    ///
    /// The [`MajorError`] when `schema_source` does not declare its major
    /// through [`MAJOR_DIRECTIVE`].
    pub fn new<S, P, L>(
        schema_source: S,
        policies_source: P,
        replica: impl Into<Arc<ReplicaCopy>>,
        local_tier_ddl: Option<L>,
    ) -> Result<Self, MajorError>
    where
        S: Into<String>,
        P: Into<String>,
        L: Into<String>,
    {
        let schema_source = schema_source.into();
        let major = Major::declared_in(&schema_source)?;
        let local_tier_ddl: Option<String> = local_tier_ddl.map(Into::into);
        Ok(Self {
            schema_source,
            policies_source: policies_source.into(),
            tier_history: TierHistory::new(
                major,
                local_tier_ddl.is_some().then_some(major),
                Vec::new(),
            ),
            local_tier_ddl,
            local_tier_deferred_checks: None,
            replica: replica.into(),
            major,
            unset_settings: UnsetSettings::ALWAYS_BOUND,
            kind_roles: None,
        })
    }

    /// The replica a caller of any kind opens.
    #[must_use]
    pub fn replica(&self) -> &ReplicaCopy {
        &self.replica
    }

    /// The application schema major the schema source declares.
    #[must_use]
    pub const fn major(&self) -> Major {
        self.major
    }

    /// Return a copy of this bundle with its translated local tier, for the
    /// build step that translates the synced tier and the local tier as two
    /// separate reference universes. The version is unaffected, since the
    /// local tier is not part of the synced shape it covers. A bundle given a
    /// tier and no history records its own major as the first with a tier.
    #[must_use]
    pub fn with_local_tier(mut self, local_tier_ddl: impl Into<String>) -> Self {
        self.local_tier_ddl = Some(local_tier_ddl.into());
        if self.tier_history.first_with_tier.is_none() {
            self.tier_history.first_with_tier = Some(self.major);
        }
        self
    }

    /// Return a copy of this bundle declaring which caller settings a request
    /// may leave unset, the declaration the build translated under. The
    /// client binds an unheld half from it, so it is part of the version.
    #[must_use]
    pub const fn with_unset_settings(mut self, unset_settings: UnsetSettings) -> Self {
        self.unset_settings = unset_settings;
        self
    }

    /// Which caller settings a request may leave unset.
    #[must_use]
    pub const fn unset_settings(&self) -> UnsetSettings {
        self.unset_settings
    }

    /// Return a copy of this bundle naming the role each kind acts as, the
    /// roles its replica records statement refusals for. A client loads the
    /// refusals of its own kind's role when it opens the replica.
    #[must_use]
    pub fn with_kind_roles(mut self, kind_roles: KindRoles) -> Self {
        self.kind_roles = Some(kind_roles);
        self
    }

    /// The role each kind acts as, `None` for a bundle whose replica records
    /// no statement refusals.
    #[must_use]
    pub const fn kind_roles(&self) -> Option<&KindRoles> {
        self.kind_roles.as_ref()
    }

    /// Return a copy of this bundle carrying the local tier's history, the
    /// generated structural step of every boundary from the oldest exported
    /// major up to this bundle's (R31).
    ///
    /// # Errors
    ///
    /// [`TierHistoryError`] when the boundaries are not consecutive from the
    /// history's oldest major to this bundle's, or when the history names a
    /// first major with a tier that this bundle, which has a tier, cannot
    /// have reached.
    pub fn with_tier_history(mut self, history: TierHistory) -> Result<Self, TierHistoryError> {
        history.check_reaches(self.major)?;
        self.tier_history = history;
        Ok(self)
    }

    /// The local tier's history this build carries.
    #[must_use]
    pub const fn tier_history(&self) -> &TierHistory {
        &self.tier_history
    }

    /// The Postgres schema source document, as this bundle holds it.
    #[must_use]
    pub fn schema_source(&self) -> &str {
        &self.schema_source
    }

    /// Return a copy of this bundle whose local tier runs `checks` before
    /// each commit of a transaction writing it, named as the tier names them
    /// when it is the only database.
    #[must_use]
    pub fn with_local_tier_deferred_checks(mut self, checks: Option<DeferredChecks>) -> Self {
        self.local_tier_deferred_checks = checks;
        self
    }

    /// The Postgres policy source document, as this bundle holds it.
    #[must_use]
    pub fn policies_source(&self) -> &str {
        &self.policies_source
    }

    /// The translated local tier, when the build has one. It is not part of
    /// the synced shape the version covers.
    #[must_use]
    pub fn local_tier_ddl(&self) -> Option<&str> {
        self.local_tier_ddl.as_deref()
    }

    /// The checks a transaction writing the local tier runs before its
    /// commit, named as the tier names them when it is the only database,
    /// `None` when the tier declares no deferred constraint trigger.
    #[must_use]
    pub const fn local_tier_deferred_checks(&self) -> Option<&DeferredChecks> {
        self.local_tier_deferred_checks.as_ref()
    }

    /// The schema version this bundle presents at handshake.
    ///
    /// SHA-256 over the domain tag, then each field length-prefixed with its
    /// byte length as a big-endian `u64` and followed by its bytes, in a
    /// fixed order:
    ///
    /// 1. the schema source, with CRLF normalized to LF,
    /// 2. the policies source, normalized the same way,
    /// 3. the replica DDL normalized the same way, its policy pairs,
    ///    lowercased and sorted, each as logical then physical, joined with
    ///    NULs, and its policy views, lowercased and sorted, joined with NULs,
    /// 4. [`CALLER_FUNCTION`],
    /// 5. [`SUBJECTS_FUNCTION`],
    /// 6. the user setting's declaration, `0` always bound, `1` may be unset,
    ///    `uuid` may be unset and a `uuid` when set,
    /// 7. whether the subjects setting may be unset, `1` or `0`,
    /// 8. when the bundle names them, the role of each kind in
    ///    [`CallerKind::ALL`](crate::auth::CallerKind::ALL) order.
    ///
    /// The length prefixes are what keep the encoding unambiguous under
    /// concatenation, so one field gaining the text another lost cannot keep
    /// the hash put. Line endings are normalized so a CRLF vs LF checkout
    /// difference does not force a spurious reload. Nothing else is, so any
    /// real edit changes the hash. The pair and view names are lowercased the
    /// same way the client's policy map holds them, so a document rewritten
    /// in case alone reads as the same schema.
    #[must_use]
    pub fn version(&self) -> SchemaVersion {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(BUNDLE_DOMAIN_TAG.as_bytes());
        for source in [&self.schema_source, &self.policies_source] {
            field_into(&mut hasher, &source.replace("\r\n", "\n"));
        }
        field_into(&mut hasher, &self.replica.replica_ddl.replace("\r\n", "\n"));
        field_into(&mut hasher, &pairs_field(&self.replica.policy_tables));
        field_into(&mut hasher, &views_field(&self.replica.policy_views));
        for field in [
            CALLER_FUNCTION,
            SUBJECTS_FUNCTION,
            "uuid",
            presence_field(self.unset_settings.subjects_may_be_unset()),
        ] {
            field_into(&mut hasher, field);
        }
        for (_, role) in self.kind_roles.iter().flat_map(KindRoles::iter) {
            field_into(&mut hasher, role);
        }
        SchemaVersion::from_hash(hasher.finalize().to_vec())
    }
}

impl fmt::Debug for SchemaBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchemaBundle")
            .field("major", &self.major)
            .field("version", &self.version())
            .finish_non_exhaustive()
    }
}

impl ReplicaCopy {
    /// Build a replica from its translated DDL, the
    /// `(logical, physical)` pairs the translation split and every view it
    /// emitted. Order of the pairs and views does not matter, the hash sorts
    /// them.
    pub fn new<D, T, TL, TP, V, VN>(replica_ddl: D, policy_tables: T, policy_views: V) -> Self
    where
        D: Into<String>,
        T: IntoIterator<Item = (TL, TP)>,
        TL: Into<String>,
        TP: Into<String>,
        V: IntoIterator<Item = VN>,
        VN: Into<String>,
    {
        Self {
            replica_ddl: replica_ddl.into(),
            tables: Vec::new(),
            policy_tables: policy_tables
                .into_iter()
                .map(|(logical, physical)| (logical.into(), physical.into()))
                .collect(),
            policy_views: policy_views.into_iter().map(Into::into).collect(),
            markers: Vec::new(),
            shared_tables: Vec::new(),
            shared_layout: None,
            connection_ddl: String::new(),
            deferred_checks: None,
            helper_functions: Vec::new(),
            helper_tables: Vec::new(),
            function_args: 0,
            insert_columns: Vec::new(),
        }
    }

    /// The same copy naming, as `(role, table, columns)`, the columns a role
    /// may `INSERT` into a source table, for each role and table where that
    /// is not every column. The version is unaffected, since the replica DDL
    /// it hashes already holds the privileges.
    #[must_use]
    pub fn with_insert_columns<R, T, C>(
        mut self,
        entries: impl IntoIterator<Item = (R, T, C)>,
    ) -> Self
    where
        R: Into<String>,
        T: Into<String>,
        C: IntoIterator,
        C::Item: Into<String>,
    {
        self.insert_columns = entries
            .into_iter()
            .map(|(role, table, columns)| {
                (
                    role.into(),
                    table.into(),
                    columns.into_iter().map(Into::into).collect(),
                )
            })
            .collect();
        self.insert_columns
            .sort_unstable_by(|left, right| (&left.0, &left.1).cmp(&(&right.0, &right.1)));
        self
    }

    /// Per source table, the columns `role` may `INSERT` into. A table
    /// absent here admits an insert into every column.
    pub fn insert_columns<'copy>(
        &'copy self,
        role: &'copy str,
    ) -> impl Iterator<Item = (&'copy str, &'copy [String])> {
        self.insert_columns
            .iter()
            .filter(move |(held, _, _)| held == role)
            .map(|(_, table, columns)| (table.as_str(), columns.as_slice()))
    }

    /// Every `(role, table, columns)` entry [`insert_columns`](Self::insert_columns)
    /// answers from, sorted by role and table.
    #[must_use]
    pub fn insert_column_entries(&self) -> &[(String, String, Vec<String>)] {
        &self.insert_columns
    }

    /// The same copy naming the columns the translation adds to its tables,
    /// each once. The version is unaffected, since the replica DDL it hashes
    /// already declares them.
    #[must_use]
    pub fn with_markers(mut self, markers: impl IntoIterator<Item = String>) -> Self {
        self.markers = markers.into_iter().collect();
        self.markers.sort_unstable();
        self.markers.dedup();
        self
    }

    /// The columns the translation adds to its tables beside the ones the
    /// source declares, which SQLite fills and no upload carries.
    #[must_use]
    pub fn markers(&self) -> &[String] {
        &self.markers
    }

    /// The same copy naming every source table it carries. The version is
    /// unaffected, since the replica DDL it hashes already declares them.
    #[must_use]
    pub fn with_tables<T: Into<String>>(mut self, tables: impl IntoIterator<Item = T>) -> Self {
        self.tables = tables.into_iter().map(Into::into).collect();
        self
    }

    /// The same copy naming the tables a device stores once for every
    /// account. The version is unaffected, since where a device stores a
    /// table changes nothing on the wire.
    #[must_use]
    pub fn with_shared_tables<T: Into<String>>(
        mut self,
        tables: impl IntoIterator<Item = T>,
    ) -> Self {
        self.shared_tables = tables.into_iter().map(Into::into).collect();
        self
    }

    /// The same copy carrying the shared store's translated layout, for a
    /// build that stores a table once for every account. The version is
    /// unaffected, since the layout is a device-side artifact, not part of
    /// the synced shape it covers.
    #[must_use]
    pub fn with_shared_layout(mut self, layout: SharedLayout) -> Self {
        self.shared_layout = Some(layout);
        self
    }

    /// The same copy carrying its connection program, the statements a
    /// connection to an existing replica runs to recreate its `TEMP`
    /// objects. The version is unaffected, since the first initialization
    /// the replica DDL hashes already covers it.
    #[must_use]
    pub fn with_connection_ddl(mut self, ddl: impl Into<String>) -> Self {
        self.connection_ddl = ddl.into();
        self
    }

    /// The same copy carrying the deferred checks a transaction writing the
    /// replica runs before its `COMMIT`. The version is unaffected, since the
    /// replica DDL it hashes declares their triggers.
    #[must_use]
    pub fn with_deferred_checks(mut self, checks: Option<DeferredChecks>) -> Self {
        self.deferred_checks = checks;
        self
    }

    /// The same copy also carrying `functions`, helpers its DDL calls as
    /// table-valued functions, each name kept once. The version is
    /// unaffected, since each name hashes its function and the DDL calls it
    /// by that name.
    #[must_use]
    pub fn with_helper_functions(
        mut self,
        functions: impl IntoIterator<Item = HelperFunction<String>>,
    ) -> Self {
        for function in functions {
            if !self
                .helper_functions
                .iter()
                .any(|held| held.name == function.name)
            {
                self.helper_functions.push(function);
            }
        }
        self
    }

    /// The translation's helper tables as `(schema, name)` pairs.
    #[must_use]
    pub fn with_helper_tables(
        mut self,
        tables: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        self.helper_tables = tables.into_iter().collect();
        self
    }

    /// The translation's helper tables as `(schema, name)` pairs.
    #[must_use]
    pub fn helper_tables(&self) -> &[(String, String)] {
        &self.helper_tables
    }

    /// The translated replica DDL, the SQLite document a client applies when
    /// it opens a fresh replica.
    #[must_use]
    pub fn replica_ddl(&self) -> &str {
        &self.replica_ddl
    }

    /// The `(logical, physical)` pairs the translation split, the map a
    /// client rewrites its wire names through at its sync boundaries.
    #[must_use]
    pub fn policy_tables(&self) -> &[(String, String)] {
        &self.policy_tables
    }

    /// Every view the translation emitted, which the replica's own catalogue
    /// is checked against at open.
    #[must_use]
    pub fn policy_views(&self) -> &[String] {
        &self.policy_views
    }

    /// The tables a device stores once for every account, as the build
    /// validated them.
    #[must_use]
    pub fn shared_tables(&self) -> &[String] {
        &self.shared_tables
    }

    /// Every source table this copy carries, by its source name.
    #[must_use]
    pub fn tables(&self) -> &[String] {
        &self.tables
    }

    /// The shared store's translated layout, when the build shares a table.
    /// It is not part of the synced shape the version covers.
    #[must_use]
    pub const fn shared_layout(&self) -> Option<&SharedLayout> {
        self.shared_layout.as_ref()
    }

    /// The connection program, the statements a connection to an existing
    /// replica runs to recreate its `TEMP` objects. Empty when the build has
    /// none. It is not part of the synced shape the version covers.
    #[must_use]
    pub fn connection_ddl(&self) -> &str {
        &self.connection_ddl
    }

    /// The deferred checks a transaction writing the replica runs before its
    /// `COMMIT`, `None` when the build declares no deferred constraint
    /// trigger.
    #[must_use]
    pub const fn deferred_checks(&self) -> Option<&DeferredChecks> {
        self.deferred_checks.as_ref()
    }

    /// The most arguments any function call in this copy's statements
    /// passes, which a replica connection must admit to run them.
    #[must_use]
    pub const fn function_args(&self) -> usize {
        self.function_args
    }

    /// The same copy admitting function calls of `args` arguments, beside
    /// the widest it already admits. The version is unaffected, since the
    /// statements it hashes already make those calls.
    #[must_use]
    pub fn with_function_args(mut self, args: usize) -> Self {
        self.function_args = self.function_args.max(args);
        self
    }

    /// The helpers every replica connection registers before it runs any of
    /// this copy's DDL.
    #[must_use]
    pub fn helper_functions(&self) -> &[HelperFunction<String>] {
        &self.helper_functions
    }
}

/// The manifest names used to route a shared table's provisional writes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedOverlay {
    logical: String,
    physical: String,
    overlay: String,
    shared_write: String,
}

impl SharedOverlay {
    /// Retain the translator's table names without normalization.
    #[must_use]
    pub fn new(
        logical: impl Into<String>,
        physical: impl Into<String>,
        overlay: impl Into<String>,
        shared_write: impl Into<String>,
    ) -> Self {
        Self {
            logical: logical.into(),
            physical: physical.into(),
            overlay: overlay.into(),
            shared_write: shared_write.into(),
        }
    }

    /// The logical table read by the application.
    #[must_use]
    pub fn logical(&self) -> &str {
        &self.logical
    }

    /// The backing table in the attached shared store.
    #[must_use]
    pub fn physical(&self) -> &str {
        &self.physical
    }

    /// The provisional table in the identity's main database.
    #[must_use]
    pub fn overlay(&self) -> &str {
        &self.overlay
    }

    /// The temporary key table selecting shared rows for peer writes.
    #[must_use]
    pub fn shared_write(&self) -> &str {
        &self.shared_write
    }
}

/// The shared store's translated layout: the four SQL programs a device runs to
/// open a replica whose shared tables live in a separate database file, one for
/// each freshness situation of the main and shared files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedLayout {
    fresh_both: String,
    fresh_main: String,
    fresh_shared: String,
    reopen: String,
    overlays: Vec<SharedOverlay>,
    helper_tables: Vec<(String, String)>,
}

impl SharedLayout {
    /// Build a layout from its four programs, in the order both files fresh,
    /// main fresh only, shared fresh only, and connection reopen.
    #[must_use]
    pub fn new(
        fresh_both: impl Into<String>,
        fresh_main: impl Into<String>,
        fresh_shared: impl Into<String>,
        reopen: impl Into<String>,
    ) -> Self {
        Self {
            fresh_both: fresh_both.into(),
            fresh_main: fresh_main.into(),
            fresh_shared: fresh_shared.into(),
            reopen: reopen.into(),
            overlays: Vec::new(),
            helper_tables: Vec::new(),
        }
    }

    /// Attach the translator's shared overlay manifest.
    #[must_use]
    pub fn with_overlays(mut self, overlays: impl IntoIterator<Item = SharedOverlay>) -> Self {
        self.overlays = overlays.into_iter().collect();
        self
    }

    /// The shared tables whose provisional writes live in private overlays.
    #[must_use]
    pub fn overlays(&self) -> &[SharedOverlay] {
        &self.overlays
    }

    /// The translation's helper tables as `(schema, name)` pairs.
    #[must_use]
    pub fn with_helper_tables(
        mut self,
        tables: impl IntoIterator<Item = (String, String)>,
    ) -> Self {
        self.helper_tables = tables.into_iter().collect();
        self
    }

    /// The translation's helper tables as `(schema, name)` pairs.
    #[must_use]
    pub fn helper_tables(&self) -> &[(String, String)] {
        &self.helper_tables
    }

    /// The program a device runs to open its replica, given whether each file
    /// is freshly created.
    #[must_use]
    pub fn sql(&self, fresh_main: bool, fresh_shared: bool) -> &str {
        match (fresh_main, fresh_shared) {
            (true, true) => &self.fresh_both,
            (true, false) => &self.fresh_main,
            (false, true) => &self.fresh_shared,
            (false, false) => &self.reopen,
        }
    }
}

/// Hash one length-prefixed field into `hasher`, its byte length as a
/// big-endian `u64` and then its bytes.
fn field_into(hasher: &mut sha2::Sha256, field: &str) {
    use sha2::Digest;
    let len: u64 = field
        .len()
        .try_into()
        .expect("a schema document longer than u64::MAX bytes does not fit in any address space");
    hasher.update(len.to_be_bytes());
    hasher.update(field.as_bytes());
}

/// A setting's declared presence as one hash field.
const fn presence_field(may_be_unset: bool) -> &'static str {
    if may_be_unset { "1" } else { "0" }
}

/// The policy pairs as one hash field, lowercased, sorted, logical then
/// physical per pair, and NUL-joined.
fn pairs_field(pairs: &[(String, String)]) -> String {
    let mut lowered: Vec<(String, String)> = pairs
        .iter()
        .map(|(logical, physical)| (logical.to_lowercase(), physical.to_lowercase()))
        .collect();
    lowered.sort_unstable();
    lowered
        .iter()
        .flat_map(|(logical, physical)| [logical.as_str(), physical.as_str()])
        .collect::<Vec<_>>()
        .join("\u{0}")
}

/// The policy views as one hash field, lowercased, sorted and NUL-joined.
fn views_field(views: &[String]) -> String {
    let mut lowered: Vec<String> = views.iter().map(|view| view.to_lowercase()).collect();
    lowered.sort_unstable();
    lowered.join("\u{0}")
}

/// Content hash identifying a schema, the authoritative equality signal shared
/// between client and server. Two schemas are interchangeable iff their hashes
/// match. It renders as a short hex prefix for humans, since the hash itself is
/// the identity. Absence of a version is `Option::None` at the boundaries, not
/// a value of this type.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SchemaVersion(#[serde(with = "serde_bytes")] Vec<u8>);

impl SchemaVersion {
    /// Build a schema version from a precomputed content hash.
    pub fn from_hash(hash: impl Into<Vec<u8>>) -> Self {
        Self(hash.into())
    }

    /// The content hash bytes.
    #[inline]
    pub fn hash(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for SchemaVersion {
    /// A short hex prefix, enough to identify a build in a log or error.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.0.is_empty() {
            return f.write_str("none");
        }
        for byte in self.0.iter().take(6) {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

impl fmt::Debug for SchemaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SchemaVersion({self})")
    }
}

/// Deterministic content hash of a schema source document, shared by the server
/// (over its Postgres DDL) and an app build (over the same source), so two
/// builds of one schema agree bit-for-bit. Line endings are normalized so a
/// CRLF vs LF checkout difference does not force a spurious reload. Nothing else
/// is normalized, so any real edit changes the hash.
#[must_use]
pub fn schema_hash(source: &str) -> Vec<u8> {
    use sha2::{Digest, Sha256};
    let normalized = source.replace("\r\n", "\n");
    Sha256::digest(normalized.as_bytes()).to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::CallerKind;

    #[test]
    fn the_major_is_read_from_its_directive_line() {
        let source = "CREATE TABLE a (id INT);\n  -- connetto:major 3  \nCREATE TABLE b (id INT);";
        assert_eq!(Major::declared_in(source).map(Major::get), Ok(3));
    }

    #[test]
    fn a_source_without_the_directive_declares_no_major() {
        assert_eq!(
            Major::declared_in("CREATE TABLE a (id INT); -- a comment"),
            Err(MajorError::Missing)
        );
    }

    fn major(value: u32) -> Major {
        Major::new(value).expect("a test major is from 1 up")
    }

    fn at_major(value: u32) -> SchemaBundle {
        SchemaBundle::new(
            format!("{MAJOR_DIRECTIVE} {value}"),
            "",
            ReplicaCopy::new("", NO_TABLES.iter().copied(), NO_VIEWS.iter().copied()),
            Some("CREATE TABLE notes (id INTEGER PRIMARY KEY)"),
        )
        .expect("the source declares its major")
    }

    #[test]
    fn a_tier_history_must_run_one_boundary_at_a_time_up_to_the_build() {
        let boundary = |from| TierBoundary::new(major(from), "");
        let whole = TierHistory::new(major(1), Some(major(1)), vec![boundary(1), boundary(2)]);
        assert!(at_major(3).with_tier_history(whole).is_ok());

        let gap = TierHistory::new(major(1), Some(major(1)), vec![boundary(1), boundary(3)]);
        assert_eq!(
            at_major(4).with_tier_history(gap).err(),
            Some(TierHistoryError::Gap {
                expected: 2,
                found: major(3)
            })
        );

        let short = TierHistory::new(major(1), Some(major(1)), vec![boundary(1)]);
        assert_eq!(
            at_major(3).with_tier_history(short).err(),
            Some(TierHistoryError::Short {
                reached: 2,
                build: major(3)
            })
        );

        let late = TierHistory::new(major(1), Some(major(4)), vec![boundary(1), boundary(2)]);
        assert_eq!(
            at_major(3).with_tier_history(late).err(),
            Some(TierHistoryError::FirstTierOutside {
                first: major(4),
                build: major(3)
            })
        );
    }

    #[test]
    fn a_bundle_with_a_tier_and_no_history_starts_its_history_at_its_own_major() {
        let history = at_major(5).tier_history().clone();
        assert_eq!(
            history,
            TierHistory::new(major(5), Some(major(5)), Vec::new())
        );
    }

    #[test]
    fn the_directive_may_appear_once() {
        assert_eq!(
            Major::declared_in("-- connetto:major 1\n-- connetto:major 1"),
            Err(MajorError::Repeated)
        );
    }

    #[test]
    fn zero_and_non_numbers_are_refused() {
        for value in ["0", "-1", "two", ""] {
            assert_eq!(
                Major::declared_in(&format!("-- connetto:major {value}")),
                Err(MajorError::Invalid(value.to_owned())),
                "{value:?}"
            );
        }
    }

    /// `source` with the major directive every bundle requires, major 1.
    fn majored(source: &str) -> String {
        format!("{MAJOR_DIRECTIVE} 1\n{source}")
    }

    const REFERENCE_DDL: &str =
        "CREATE TABLE orders_rls (id INTEGER); CREATE VIEW orders AS SELECT * FROM orders_rls;";

    /// The replica of known contents the reference bundle holds.
    fn reference_copy() -> ReplicaCopy {
        ReplicaCopy::new(
            REFERENCE_DDL,
            [("orders", "orders_rls")],
            ["orders", "orders_rls_violations"],
        )
    }

    /// A major 1 bundle of `schema` and `policies` holding `copy`.
    fn bundle(schema: &str, policies: &str, copy: ReplicaCopy) -> SchemaBundle {
        SchemaBundle::new(majored(schema), policies, copy, None::<&str>)
            .expect("the source declares major 1")
    }

    /// One bundle of known contents, the reference every case below varies.
    fn reference() -> SchemaBundle {
        reference_holding(reference_copy())
    }

    /// The reference bundle holding `copy`.
    fn reference_holding(copy: ReplicaCopy) -> SchemaBundle {
        bundle(
            "CREATE TABLE orders (id INT);",
            "CREATE POLICY orders_p ON orders USING (true);",
            copy,
        )
    }

    /// A helper the replica and the shared store both call is registered once,
    /// and carrying helpers leaves the version alone because each name already
    /// hashes its function.
    #[test]
    fn a_helper_named_twice_is_carried_once_outside_the_version() {
        let helper = |body: &str| HelperFunction {
            name: "is_public_1a2b".to_owned(),
            parameters: vec!["p_id".to_owned()],
            columns: vec!["value".to_owned()],
            body: body.to_owned(),
        };
        let copy = reference_copy()
            .with_helper_functions([helper("SELECT 1")])
            .with_helper_functions([helper("SELECT 2")]);
        assert_eq!(copy.helper_functions(), [helper("SELECT 1")]);
        assert_eq!(reference_holding(copy).version(), reference().version());
    }

    #[test]
    fn every_field_of_the_bundle_changes_the_version() {
        let base = reference().version();
        let policies = "CREATE POLICY orders_p ON orders USING (true);";
        let varied = [
            bundle(
                "CREATE TABLE orders (id INT, extra INT);",
                policies,
                reference_copy(),
            )
            .version(),
            bundle(
                "CREATE TABLE orders (id INT);",
                "CREATE POLICY orders_p ON orders USING (id > 0);",
                reference_copy(),
            )
            .version(),
            reference_holding(ReplicaCopy::new(
                "CREATE TABLE orders_rls (id INTEGER NOT NULL); CREATE VIEW orders AS SELECT * FROM orders_rls;",
                [("orders", "orders_rls")],
                ["orders", "orders_rls_violations"],
            ))
            .version(),
            reference_holding(ReplicaCopy::new(
                REFERENCE_DDL,
                [("orders", "orders_split")],
                ["orders", "orders_rls_violations"],
            ))
            .version(),
            reference_holding(ReplicaCopy::new(
                REFERENCE_DDL,
                [("orders", "orders_rls")],
                ["orders"],
            ))
            .version(),
            reference()
                .with_unset_settings(UnsetSettings::ALWAYS_BOUND.with_subjects())
                .version(),
        ];
        assert_ne!(base, varied[0], "the schema source is part of the version");
        assert_ne!(
            base, varied[1],
            "the policies source is part of the version"
        );
        assert_ne!(base, varied[2], "the replica DDL is part of the version");
        assert_ne!(base, varied[3], "the policy pairs are part of the version");
        assert_ne!(base, varied[4], "the policy views are part of the version");
        assert_ne!(
            base, varied[5],
            "whether the subjects setting may be unset is part of the version"
        );
    }

    /// Two kinds swapping their roles is a different deployment, since each
    /// caller would act as the other.
    #[test]
    fn which_role_a_kind_acts_as_is_part_of_the_version() {
        let acting = |anon: &str, authenticated: &str| {
            reference()
                .with_kind_roles(
                    KindRoles::default()
                        .with_role(CallerKind::Anon, anon)
                        .with_role(CallerKind::Authenticated, authenticated),
                )
                .version()
        };
        assert_ne!(acting("guest", "member"), acting("member", "guest"));
        assert_ne!(acting("anon", "authenticated"), reference().version());
    }

    #[test]
    fn the_local_tier_does_not_change_the_version() {
        let without = reference();
        let with = without
            .clone()
            .with_local_tier("CREATE TABLE notes (id INTEGER);");
        assert_eq!(
            without.version(),
            with.version(),
            "the local tier is a separate database and is not part of the synced shape"
        );
    }

    /// A bundle that already records a first tier keeps it when the build
    /// gives it the tier again.
    #[test]
    fn a_bundle_that_already_has_a_first_tier_keeps_it_when_given_the_tier() {
        let history = TierHistory::new(
            major(1),
            Some(major(2)),
            vec![
                TierBoundary::new(major(1), ""),
                TierBoundary::new(major(2), ""),
            ],
        );
        let bundle = at_major(3)
            .with_tier_history(history)
            .expect("the history reaches the build")
            .with_local_tier("another translation of the tier");
        assert_eq!(
            bundle.tier_history().first_with_tier(),
            Some(major(2)),
            "the first tier it already recorded stays"
        );
    }

    #[test]
    fn the_shared_tables_do_not_change_the_version() {
        let without = reference();
        let with = reference_holding(reference_copy().with_shared_tables(["orders"]));
        assert_eq!(
            without.version(),
            with.version(),
            "a server that names no shared table must accept the client that does"
        );
    }

    #[test]
    fn pair_and_view_order_does_not_change_the_version() {
        let base = bundle(
            "CREATE TABLE orders (id INT);",
            "CREATE POLICY orders_p ON orders USING (true);",
            ReplicaCopy::new(
                "CREATE TABLE orders_rls (id INTEGER);",
                [("orders", "orders_rls"), ("notes", "notes_rls")],
                ["notes", "orders", "orders_rls_violations"],
            ),
        )
        .version();
        let reordered = bundle(
            "CREATE TABLE orders (id INT);",
            "CREATE POLICY orders_p ON orders USING (true);",
            ReplicaCopy::new(
                "CREATE TABLE orders_rls (id INTEGER);",
                [("notes", "notes_rls"), ("orders", "orders_rls")],
                ["orders_rls_violations", "orders", "notes"],
            ),
        );
        assert_eq!(base, reordered.version(), "the hash sorts both lists");
    }

    #[test]
    fn pair_names_are_case_insensitive() {
        let base = reference().version();
        let recased = bundle(
            "CREATE TABLE orders (id INT);",
            "CREATE POLICY orders_p ON orders USING (true);",
            ReplicaCopy::new(
                REFERENCE_DDL,
                [("ORDERS", "ORDERS_RLS")],
                ["ORDERS", "ORDERS_RLS_VIOLATIONS"],
            ),
        );
        assert_eq!(
            base,
            recased.version(),
            "Postgres folds unquoted identifier case"
        );
    }

    const NO_TABLES: &[(&str, &str)] = &[];
    const NO_VIEWS: &[&str] = &[];

    /// A copy of `ddl` with no split tables and no views.
    fn bare(ddl: &str) -> ReplicaCopy {
        ReplicaCopy::new(ddl, NO_TABLES.iter().copied(), NO_VIEWS.iter().copied())
    }

    #[test]
    fn two_field_splits_of_one_concatenation_differ() {
        // One byte string, split between two fields at different points. A
        // scheme that hashed the concatenation would read the two bundles as
        // equal. The length prefixes make the split part of the identity.
        let left = bundle("AB", "", bare("DDL")).version();
        let right = bundle("A", "B", bare("DDL")).version();
        assert_ne!(left, right, "the split at the field boundary is hashed");

        let left = bundle("A\nB", "C", bare("DDL")).version();
        let right = bundle("A", "B\nC", bare("DDL")).version();
        assert_ne!(left, right, "so is a split across a newline");
    }

    /// SHA-256 of the domain tag plus each field, big-endian `u64`
    /// length-prefixed, computed here without the crate's own field helpers
    /// so the test pins the encoding rather than restating it.
    fn manual_digest(fields: &[&str]) -> Vec<u8> {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(b"connetto-schema-bundle-v2\0");
        for field in fields {
            let len = u64::try_from(field.len()).expect("the test fields fit a u64 length prefix");
            hasher.update(len.to_be_bytes());
            hasher.update(field.as_bytes());
        }
        hasher.finalize().to_vec()
    }

    #[test]
    fn the_version_is_the_documented_digest() {
        let schema = majored("CREATE TABLE orders (id INT);");
        let mut fields = vec![
            schema.as_str(),
            "CREATE POLICY orders_p ON orders USING (true);",
            REFERENCE_DDL,
            "orders\u{0}orders_rls",
            "orders\u{0}orders_rls_violations",
            CALLER_FUNCTION,
            SUBJECTS_FUNCTION,
            "uuid",
            "0",
        ];
        assert_eq!(reference().version().hash(), &manual_digest(&fields)[..]);

        let roles = KindRoles::default();
        fields.extend(CallerKind::ALL.map(|kind| roles.role(kind)));
        assert_eq!(
            reference().with_kind_roles(roles.clone()).version().hash(),
            &manual_digest(&fields)[..]
        );
    }

    #[test]
    fn crlf_and_lf_sources_hash_equal() {
        let lf = bundle("A\nB\nC", "D\nE", bare("F\nG")).version();
        let crlf = bundle("A\r\nB\r\nC", "D\r\nE", bare("F\r\nG")).version();
        assert_eq!(lf, crlf);
    }

    /// The four lifecycle programs of one shared store layout, each distinct so
    /// a selection that picks the wrong program reads wrong.
    fn layout() -> SharedLayout {
        SharedLayout::new("both", "main", "shared", "reopen")
    }

    #[test]
    fn shared_overlay_names_are_preserved_without_changing_the_version() {
        assert_eq!(layout().overlays(), []);
        let layout = layout().with_overlays([SharedOverlay::new(
            "Quoted Name",
            "Quoted Name_shared",
            "Quoted Name_overlay",
            "Quoted Name_shared_write",
        )]);
        assert_eq!(layout.overlays().len(), 1);
        assert_eq!(layout.overlays()[0].logical(), "Quoted Name");
        assert_eq!(layout.overlays()[0].physical(), "Quoted Name_shared");
        assert_eq!(layout.overlays()[0].overlay(), "Quoted Name_overlay");
        assert_eq!(
            layout.overlays()[0].shared_write(),
            "Quoted Name_shared_write"
        );
        assert_eq!(
            reference_holding(reference_copy().with_shared_layout(layout)).version(),
            reference().version()
        );
    }

    /// A shared layout and a connection program are device-side artifacts, not
    /// part of the synced shape, so neither changes the version.
    #[test]
    fn the_shared_layout_and_connection_program_do_not_change_the_version() {
        let base = reference().version();
        let with = |copy: ReplicaCopy| reference_holding(copy).version();
        assert_eq!(
            base,
            with(reference_copy().with_shared_layout(layout())),
            "the shared layout alone changes nothing on the wire"
        );
        assert_eq!(
            base,
            with(reference_copy().with_connection_ddl("CREATE TEMP VIEW reader AS SELECT 1;")),
            "the connection program alone changes nothing on the wire"
        );
        assert_eq!(
            base,
            with(
                reference_copy()
                    .with_shared_layout(layout())
                    .with_connection_ddl("CREATE TEMP VIEW reader AS SELECT 1;")
            ),
            "a device that shares a table must present the same schema as one that does not"
        );
    }

    /// `sql` hands back the program named by the two file-freshness flags, and
    /// no other.
    #[test]
    fn sql_selects_the_program_for_each_freshness_pair() {
        let layout = layout();
        assert_eq!(layout.sql(true, true), "both");
        assert_eq!(layout.sql(true, false), "main");
        assert_eq!(layout.sql(false, true), "shared");
        assert_eq!(layout.sql(false, false), "reopen");
    }

    /// A copy built without a shared store has no layout and no connection
    /// program, so a device that never shares reads `None` and the empty
    /// program.
    #[test]
    fn a_fresh_copy_has_no_shared_layout_and_no_connection_program() {
        let base = reference_copy();
        assert!(base.shared_layout().is_none());
        assert_eq!(base.connection_ddl(), "");
    }

    /// Debug names the number, so a logged bundle shows its major.
    #[test]
    fn a_major_debugs_named_and_so_does_the_bundle() {
        let major = Major::new(3).expect("three is a major");
        assert_eq!(format!("{major:?}"), "Major(3)");
        assert!(
            format!("{:?}", reference()).contains("Major(1)"),
            "the bundle debug names its major"
        );
    }

    /// The bundle reads the major first, so a source without the directive is
    /// refused before any policy is read.
    #[test]
    fn a_bundle_source_without_the_directive_is_refused() {
        assert!(matches!(
            SchemaBundle::new(
                "CREATE TABLE orders (id INT);",
                "",
                reference_copy(),
                None::<&str>,
            ),
            Err(MajorError::Missing)
        ));
    }
}
