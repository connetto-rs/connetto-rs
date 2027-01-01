//! The bot registry on connetto-schema's core tables (R91).
//!
//! An admin creates the app row and a registration code for it. The bot
//! redeems the code through core's `authz.redeem_registration_code` as
//! `app_registrar`, which sets or replaces the app's key and publishes its
//! list as the next version when it differs, and connetto records what moved
//! through `authz.record_account_event` as `account_auditor`, in the same
//! transaction. [`ConnettoBotSchema`] names one function per core call, and
//! [`PgBotRegistry`] composes them.

use std::collections::HashSet;
use std::marker::PhantomData;
use std::pin::Pin;

use connetto_core::auth::NamespacedId;
use connetto_schema::authz_account_operation::AccountOperation;
pub use connetto_schema::authz_key_registration::KeyRegistration;
use connetto_schema::authz_list_verb::ListVerb;
use diesel::QueryResult;
use diesel::pg::sql_state;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncConnection as _, AsyncPgConnection};

use crate::capability::{ServiceRole, act_as};

/// One statement of a [`ConnettoBotSchema`], run on a borrowed connection.
pub type Statement<'c, T> = Pin<Box<dyn Future<Output = QueryResult<T>> + Send + 'c>>;

/// One of the four verbs a list entry declares, named once in the core so a
/// session's list and the registry's rows name the same verb.
pub use connetto_core::bots::Verb;

/// One entry of a bot's list, a table, one of its verbs and whether an
/// installation must accept its table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListEntry {
    /// The table the entry names.
    pub table: String,
    /// The verb the entry declares on it.
    pub verb: Verb,
    /// Whether an installation takes the table at all, so its entries join
    /// the effective list only when the installation accepts it.
    pub optional: bool,
}

/// A stored row of one list version, as [`ConnettoBotSchema::list_rows`]
/// reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListRow {
    /// The table the entry names.
    pub table: String,
    /// The verb the entry declares on it.
    pub verb: Verb,
    /// Whether the entry's table is optional for an installation.
    pub optional: bool,
}

/// An installation as stored, the app it runs and the list version its admin
/// accepted, with the optional table names it took.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installation {
    /// The app the installation runs.
    pub app: NamespacedId,
    /// The list version the admin accepted.
    pub accepted_version: i64,
    /// The optional tables it accepted.
    pub optional_tables: Vec<String>,
}

/// One installation of an organization a person administers, with the app it
/// runs, as ending their sessions lists it so they can remove one they did
/// not make (R105 decision 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledApp {
    /// The installation, the row the person deletes to remove it.
    pub installation: NamespacedId,
    /// The app it runs.
    pub app: NamespacedId,
    /// The app's name.
    pub app_name: String,
}

/// What a registration settled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Registered {
    /// The app the code named.
    pub app: NamespacedId,
    /// What happened to its key.
    pub key: KeyRegistration,
    /// The list version the registration published, `None` when the
    /// presented list matched the latest one.
    pub published_version: Option<i64>,
}

impl Registered {
    /// The account events the registration records, `bot_registered` for a
    /// first key, `bot_key_rotated` for a replaced one, and
    /// `bot_list_registered` for a later list version.
    fn events(self) -> impl Iterator<Item = AccountOperation> {
        let key = match self.key {
            KeyRegistration::Registered => Some(AccountOperation::BotRegistered),
            KeyRegistration::Rotated => Some(AccountOperation::BotKeyRotated),
            KeyRegistration::Unchanged => None,
        };
        let list = (self.key != KeyRegistration::Registered && self.published_version.is_some())
            .then_some(AccountOperation::BotListRegistered);
        key.into_iter().chain(list)
    }
}

/// What the registry could not do, the undisclosing refusal apart from the
/// database failing to answer.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    /// A code core does not redeem, or an installation the registry does not
    /// know.
    #[error("refused")]
    Refused,
    /// The owner pool could not hand out a connection.
    #[error("the registry pool is unreachable")]
    Pool(#[source] diesel_async::pooled_connection::bb8::RunError),
    /// A statement the registry runs failed.
    #[error("the registry statement failed")]
    Query(#[from] diesel::result::Error),
}

/// The bot registry, one core call per function.
///
/// Every function runs on the connection it is handed, inside the
/// transaction the registry opened, and decides nothing.
pub trait ConnettoBotSchema: Send + Sync + 'static {
    /// The tables this member reads and writes, by name, which startup
    /// requires to exist, since every connection can register a bot (R98
    /// decision 5).
    const TABLES: &'static [&'static str];

    /// Redeem the code `secret` names with `public_key` and `list`, as the
    /// role the registry switched to.
    fn redeem<'c>(
        conn: &'c mut AsyncPgConnection,
        secret: &'c [u8],
        public_key: [u8; 32],
        list: &'c [ListEntry],
    ) -> Statement<'c, Registered>;

    /// Record `operation` about `app`, as the role the registry switched to.
    fn record_event(
        conn: &mut AsyncPgConnection,
        operation: AccountOperation,
        app: NamespacedId,
    ) -> Statement<'_, ()>;

    /// The installation `installation` names, its app, accepted version and
    /// the optional table names it accepted, absent when the pair names no
    /// installation.
    fn installation<'c>(
        conn: &'c mut AsyncPgConnection,
        installation: &'c NamespacedId,
    ) -> Statement<'c, Option<Installation>>;

    /// The list rows of `app` at `version`, by table and verb.
    fn list_rows(
        conn: &mut AsyncPgConnection,
        app: NamespacedId,
        version: i64,
    ) -> Statement<'_, Vec<ListRow>>;

    /// Every installation of an organization the bound person administers,
    /// with the app each runs, read under the person's binding.
    fn installations_of(conn: &mut AsyncPgConnection) -> Statement<'_, Vec<InstalledApp>>;
}

/// The core tables [`CoreBots`] reads and writes.
const CORE_TABLES: &[&str] = &[
    "apps",
    "app_registration_codes",
    "app_list_versions",
    "app_list_entries",
    "app_installations",
    "installation_optional_tables",
    "app_blocks",
];

/// The verb a core `authz.list_verb` names, `None` for `propose`, which no
/// connetto list declares.
const fn verb_of(verb: ListVerb) -> Option<Verb> {
    match verb {
        ListVerb::Read => Some(Verb::Read),
        ListVerb::Insert => Some(Verb::Insert),
        ListVerb::Update => Some(Verb::Update),
        ListVerb::Delete => Some(Verb::Delete),
        ListVerb::Propose => None,
    }
}

/// One row core's redeem answers.
#[derive(diesel::QueryableByName)]
struct RedeemedRow {
    #[diesel(sql_type = rosetta_uuid::diesel_impls::Uuid)]
    app_namespace_id: rosetta_uuid::Uuid,
    #[diesel(sql_type = rosetta_uuid::diesel_impls::Uuid)]
    app_id: rosetta_uuid::Uuid,
    #[diesel(sql_type = connetto_schema::authz_key_registration::sql_types::KeyRegistration)]
    key_registration: KeyRegistration,
    #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::BigInt>)]
    published_version: Option<i64>,
}

/// One installation [`CoreBots::installations_of`] reads, with its app's name.
#[derive(diesel::QueryableByName)]
struct InstalledRow {
    #[diesel(sql_type = rosetta_uuid::diesel_impls::Uuid)]
    namespace_id: rosetta_uuid::Uuid,
    #[diesel(sql_type = rosetta_uuid::diesel_impls::Uuid)]
    id: rosetta_uuid::Uuid,
    #[diesel(sql_type = rosetta_uuid::diesel_impls::Uuid)]
    app_namespace_id: rosetta_uuid::Uuid,
    #[diesel(sql_type = rosetta_uuid::diesel_impls::Uuid)]
    app_id: rosetta_uuid::Uuid,
    #[diesel(sql_type = diesel::sql_types::Text)]
    app_name: String,
}

/// The bot registry on connetto-schema's core tables, the default member.
#[derive(Debug, Clone, Copy, Default)]
pub struct CoreBots;

impl ConnettoBotSchema for CoreBots {
    const TABLES: &'static [&'static str] = CORE_TABLES;

    fn redeem<'c>(
        conn: &'c mut AsyncPgConnection,
        secret: &'c [u8],
        public_key: [u8; 32],
        list: &'c [ListEntry],
    ) -> Statement<'c, Registered> {
        Box::pin(async move {
            use diesel::sql_types::{Bytea, Jsonb};
            use diesel_async::RunQueryDsl as _;
            let entries = serde_json::Value::Array(
                list.iter()
                    .map(|entry| {
                        serde_json::json!({
                            "table_name": entry.table,
                            "verb": entry.verb.as_str(),
                            "optional": entry.optional,
                        })
                    })
                    .collect(),
            );
            let row: RedeemedRow = diesel::sql_query(
                "SELECT app_namespace_id, app_id, key_registration, published_version \
                 FROM authz.redeem_registration_code($1, $2, $3)",
            )
            .bind::<Bytea, _>(secret)
            .bind::<Bytea, _>(public_key.as_slice())
            .bind::<Jsonb, _>(entries)
            .get_result(conn)
            .await?;
            Ok(Registered {
                app: NamespacedId {
                    namespace_id: row.app_namespace_id,
                    id: row.app_id,
                },
                key: row.key_registration,
                published_version: row.published_version,
            })
        })
    }

    fn record_event(
        conn: &mut AsyncPgConnection,
        operation: AccountOperation,
        app: NamespacedId,
    ) -> Statement<'_, ()> {
        Box::pin(crate::audit::AccountEventStore::insert_app_event(
            conn, operation, app,
        ))
    }

    fn installation<'c>(
        conn: &'c mut AsyncPgConnection,
        installation: &'c NamespacedId,
    ) -> Statement<'c, Option<Installation>> {
        Box::pin(async move {
            use connetto_schema::{app_installations, installation_optional_tables};
            use diesel::{ExpressionMethods as _, OptionalExtension as _, QueryDsl as _};
            use diesel_async::RunQueryDsl as _;
            let Some((namespace_id, id, accepted_version)) = app_installations::table
                .filter(app_installations::namespace_id.eq(installation.namespace_id))
                .filter(app_installations::id.eq(installation.id))
                .select((
                    app_installations::app_namespace_id,
                    app_installations::app_id,
                    app_installations::accepted_version,
                ))
                .first::<(rosetta_uuid::Uuid, rosetta_uuid::Uuid, i64)>(conn)
                .await
                .optional()?
            else {
                return Ok(None);
            };
            let optional_tables = installation_optional_tables::table
                .filter(
                    installation_optional_tables::installation_namespace_id
                        .eq(installation.namespace_id),
                )
                .filter(installation_optional_tables::installation_id.eq(installation.id))
                .order_by(installation_optional_tables::table_name)
                .select(installation_optional_tables::table_name)
                .load(conn)
                .await?;
            Ok(Some(Installation {
                app: NamespacedId { namespace_id, id },
                accepted_version,
                optional_tables,
            }))
        })
    }

    fn list_rows(
        conn: &mut AsyncPgConnection,
        app: NamespacedId,
        version: i64,
    ) -> Statement<'_, Vec<ListRow>> {
        Box::pin(async move {
            use connetto_schema::app_list_entries;
            use diesel::{ExpressionMethods as _, QueryDsl as _};
            use diesel_async::RunQueryDsl as _;
            let rows: Vec<(String, ListVerb, bool)> = app_list_entries::table
                .filter(app_list_entries::app_namespace_id.eq(app.namespace_id))
                .filter(app_list_entries::app_id.eq(app.id))
                .filter(app_list_entries::version.eq(version))
                .order_by((app_list_entries::table_name, app_list_entries::verb))
                .select((
                    app_list_entries::table_name,
                    app_list_entries::verb,
                    app_list_entries::optional,
                ))
                .load(conn)
                .await?;
            Ok(rows
                .into_iter()
                .filter_map(|(table, verb, optional)| {
                    verb_of(verb).map(|verb| ListRow {
                        table,
                        verb,
                        optional,
                    })
                })
                .collect())
        })
    }

    fn installations_of(conn: &mut AsyncPgConnection) -> Statement<'_, Vec<InstalledApp>> {
        Box::pin(async move {
            use diesel_async::RunQueryDsl as _;
            // Members read their organizations' installations too, so the
            // administered ones are named here.
            let rows: Vec<InstalledRow> = diesel::sql_query(
                "SELECT installation.namespace_id, installation.id, installation.app_namespace_id, \
                 installation.app_id, app.name AS app_name \
                 FROM app_installations installation \
                 JOIN apps app ON (app.namespace_id, app.id) \
                   = (installation.app_namespace_id, installation.app_id) \
                 WHERE (installation.organization_namespace_id, installation.organization_id) \
                   IN (SELECT * FROM authz.organizations_with('admin')) \
                 ORDER BY installation.namespace_id, installation.id",
            )
            .load(conn)
            .await?;
            Ok(rows
                .into_iter()
                .map(|row| InstalledApp {
                    installation: NamespacedId {
                        namespace_id: row.namespace_id,
                        id: row.id,
                    },
                    app: NamespacedId {
                        namespace_id: row.app_namespace_id,
                        id: row.app_id,
                    },
                    app_name: row.app_name,
                })
                .collect())
        })
    }
}

/// The bot registry over the deployment's `Bots` member, on the owner pool.
///
/// [`Bots`]: crate::schema::ConnettoSchema::Bots
#[must_use]
pub fn pg_bot_registry<D>(pool: Pool<AsyncPgConnection>) -> PgBotRegistry<D::Bots>
where
    D: crate::schema::ConnettoSchema,
{
    PgBotRegistry::new(pool)
}

/// The Postgres bot registry, generic over the deployment's member.
pub struct PgBotRegistry<S> {
    pool: Pool<AsyncPgConnection>,
    schema: PhantomData<fn() -> S>,
}

/// Whether `error` is core refusing a redemption, an unknown, expired or
/// blocked code or a key or list it does not take, which the session answers
/// with the undisclosing refusal.
fn refused_by_core(error: &diesel::result::Error) -> bool {
    let diesel::result::Error::DatabaseError(_, info) = error else {
        return false;
    };
    matches!(
        info.sqlstate(),
        Some(sql_state::INVALID_AUTHORIZATION_SPECIFICATION | sql_state::CHECK_VIOLATION)
    )
}

impl<S: ConnettoBotSchema> PgBotRegistry<S> {
    /// The registry over the deployment's member.
    #[must_use]
    pub fn new(pool: Pool<AsyncPgConnection>) -> Self {
        Self {
            pool,
            schema: PhantomData,
        }
    }

    /// Redeem the code `secret` names in one transaction, as `app_registrar`,
    /// and record what moved as `account_auditor`. Core sets or replaces the
    /// app's key, publishes `list` as the next version when it differs from
    /// the latest one, and deletes the code. Every refusal core raises is the
    /// one undisclosing refusal, and nothing moves.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Refused`] when core refuses the redemption,
    /// [`RegistryError::Pool`] when no connection was available, and
    /// [`RegistryError::Query`] when a statement failed.
    pub async fn register(
        &self,
        secret: &[u8],
        public_key: [u8; 32],
        list: &[ListEntry],
    ) -> Result<Registered, RegistryError> {
        let mut conn = self.pool.get().await.map_err(RegistryError::Pool)?;
        conn.transaction::<_, RegistryError, _>(async move |conn| {
            act_as(conn, ServiceRole::AppRegistrar).await?;
            let registered = match S::redeem(conn, secret, public_key, list).await {
                Ok(registered) => registered,
                Err(error) if refused_by_core(&error) => return Err(RegistryError::Refused),
                Err(error) => return Err(error.into()),
            };
            act_as(conn, ServiceRole::AccountAuditor).await?;
            for operation in registered.events() {
                S::record_event(conn, operation, registered.app).await?;
            }
            Ok(registered)
        })
        .await
    }

    /// The accepted version's required entries plus the optional entries
    /// whose table the installation accepted, by table and verb.
    ///
    /// # Errors
    ///
    /// [`RegistryError::Refused`] when the pair names no installation,
    /// [`RegistryError::Pool`] when no connection was available, and
    /// [`RegistryError::Query`] when a statement failed.
    pub async fn effective_list(
        &self,
        installation: &NamespacedId,
    ) -> Result<Vec<(String, Verb)>, RegistryError> {
        let mut conn = self.pool.get().await.map_err(RegistryError::Pool)?;
        let installation = S::installation(&mut conn, installation)
            .await?
            .ok_or(RegistryError::Refused)?;
        let accepted: HashSet<&str> = installation
            .optional_tables
            .iter()
            .map(String::as_str)
            .collect();
        Ok(
            S::list_rows(&mut conn, installation.app, installation.accepted_version)
                .await?
                .into_iter()
                .filter(|row| !row.optional || accepted.contains(row.table.as_str()))
                .map(|row| (row.table, row.verb))
                .collect(),
        )
    }
}

/// Generate the deployment's bot registry member, the core one.
#[doc(hidden)]
#[macro_export]
macro_rules! connetto_bots_tables {
    () => {
        connetto_core::connetto_registry_tables!(pg);

        /// Apply before accepting bot registrations.
        pub const BOTS_DDL: &str = connetto_core::bots::REGISTRY_DDL_UUID;

        /// The default bot registry member, on connetto-schema's core tables.
        pub type ConnettoBots = $crate::bots::CoreBots;
    };
}
