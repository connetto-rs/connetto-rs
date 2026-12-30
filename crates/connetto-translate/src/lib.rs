//! The schema build step connetto ships.
//!
//! [`translate`] runs pg2sqlite over a deployment's two Postgres source
//! documents with connetto's fixed options and returns the
//! [`connetto_core::SchemaBundle`] they produce. [`emit`] is the same step
//! from a build script. It reads the source files, translates the synced
//! tier and an optional local tier, validates both against a throwaway
//! SQLite database, and writes the one file an application `include!`s to
//! obtain its bundle.
//!
//! The server runs the same step at boot over its own sources, so a client
//! and its server agree on the version iff the pg2sqlite that built each of
//! them emitted the same replica DDL for the same sources.
//!
//! A build that carries a local tier passes [`TierSource`] to [`emit`],
//! which pairs the tier's source document with the directory its history
//! lives in. That directory holds one export per exported major, the file
//! `<N>.sql`, the local tier of major `N` translated the way the build
//! translates it, beside the optional `<N>.boundary.toml` that declares
//! the drops and renames the boundary into major `N` allows. The
//! declaration file holds `dropped_tables`, a top-level array of table
//! names, `dropped_columns`, a map from a table to the columns it drops,
//! `renamed_tables`, a map from an old table name to its new one, and
//! `renamed_columns`, a map from a table name at major `N - 1` to a map
//! from each old column to its new name. [`emit`] only reads that
//! directory and fails the build when the directory is missing, when its
//! current major holds no export, when that export is stale, or when its
//! majors hold a gap.
//!
//! [`export_tier`] writes that current export instead. It translates the
//! tier over the major the schema source declares and writes that major's
//! `<N>.sql` alone, so it never rewrites the exports of the majors below
//! the current one. In `check` mode it writes nothing and fails instead when
//! the current export is missing or stale, the gate a CI run adds to keep a
//! history fresh.

use core::ops::ControlFlow;
use std::collections::BTreeSet;
use std::path::Path;

use connetto_core::auth::CapabilityKey;
/// The declaration of which caller settings may be unset, which build
/// scripts pass to `emit`, re-exported beside [`Documents`].
pub use connetto_core::auth::UnsetSettings;
use connetto_core::schema::ACTING_ROLE_FUNCTION;
use connetto_core::sql::quote_ident;
use connetto_core::{
    APP_NAMESPACE_SETTING, APP_SETTING, BOT_LIST_FUNCTION, BOT_LIST_SEPARATOR, BOT_LIST_SETTING,
    BOT_LIST_WILDCARD, CALLER_FUNCTION, DELIVERY_FUNCTION, DERIVED_WRITE_FUNCTION, DeferredChecks,
    HelperFunction, INSTALLATION_NAMESPACE_SETTING, INSTALLATION_SETTING, LINK_IDS_SETTING,
    ReplicaCopy, SUBJECTS_FUNCTION, SchemaBundle, SharedLayout, SharedOverlay, UNBOUND_SETTINGS,
    UUID_FUNCTION, VERIFIED_EMAIL_SETTING, WRITE_EXEMPTION_FUNCTION,
};
/// The caller kinds and the roles they act as, which build scripts pass to
/// `emit` through [`Documents`], re-exported beside it.
pub use connetto_core::{CallerKind, KindRoles};
use diesel::connection::SimpleConnection;
use diesel::{Connection, SqliteConnection};
use pg2sqlite::manifest::{TableManifestEntry, WrapperKind};
use pg2sqlite::prelude::{
    ArrayRepresentation, Pg2Sqlite, Pg2SqliteOptions, SessionVariableMapping, TranslationWarning,
    UuidRepresentation,
};
use pg2sqlite::script::{FreshFiles, Script};
use sql_traits::errors::DeploymentError;
use sql_traits::prelude::{Deployment, RowField, SessionSetting, SetPacking, SettingValue};
use sqlparser::ast::{
    AlterTable, AlterTableOperation, CreateTable, CreateView, DataType, Expr, FunctionArguments,
    ObjectName, ObjectNamePart, ObjectType, Statement,
};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use thiserror::Error;
mod acknowledge;
mod artifact;
mod boundary;
#[cfg(feature = "postgres")]
mod server;

pub use acknowledge::{Acknowledgements, Unacknowledged, WarningPlace};
pub use artifact::{Artifact, ArtifactError, InstalledExtension};
#[cfg(feature = "postgres")]
pub use server::{ServerStep, StepReport, export_tier_on_server};

diesel::table! {
    /// SQLite's own catalogue, read to list the views a translation built.
    #[sql_name = "sqlite_master"]
    sqlite_catalog (name) {
        /// The object kind: `table`, `view`, `index` or `trigger`.
        #[sql_name = "type"]
        kind -> diesel::sql_types::Text,
        /// The object name.
        name -> diesel::sql_types::Text,
    }
}

/// A failure to translate a deployment's sources or to write its bundle.
#[derive(Debug, Error)]
pub enum SchemaError {
    /// A source file could not be read, or the emitted file could not be written.
    #[error("reading a source document or writing the emitted bundle: {0}")]
    Io(#[from] std::io::Error),
    /// A source document does not parse, or the translation fails.
    #[error("the Postgres sources do not translate: {0}")]
    Translate(String),
    /// The deployment description the translators read cannot be built.
    #[error("the deployment description does not hold: {0}")]
    Deployment(#[from] DeploymentError),
    /// SQLite refuses the translated DDL of the named tier.
    #[error("SQLite refuses the translated {tier} DDL: {detail}")]
    Sqlite {
        /// Which tier's DDL was refused.
        tier: &'static str,
        /// What SQLite reported.
        detail: String,
    },
    /// The step ran outside a cargo build script.
    #[error("OUT_DIR is unset, so the bundle cannot be written from here")]
    MissingOutDir,
    /// The build has a tier but its history directory is not there.
    #[error("the tier history directory {dir} is missing, the build needs its exports", dir = .dir.display())]
    MissingHistoryDir {
        /// The directory the exports live in.
        dir: std::path::PathBuf,
    },
    /// The tier history holds no export for the build's own major.
    #[error("the tier history holds no export for major {major}, write it with `connetto_translate::export_tier` into {dir}", dir = .dir.display())]
    MissingExport {
        /// The major the export is missing for.
        major: u32,
        /// The export file the command writes.
        path: std::path::PathBuf,
        /// The history directory the file would live in.
        dir: std::path::PathBuf,
    },
    /// The tier history's export for the build's major differs from the
    /// translation the build just computed.
    #[error("the export {path} for major {major} is stale against the current sources, rewrite it with `connetto_translate::export_tier`", path = .path.display())]
    StaleExport {
        /// The major the export is stale for.
        major: u32,
        /// The export file the command rewrites.
        path: std::path::PathBuf,
        /// The history directory the file lives in.
        dir: std::path::PathBuf,
    },
    /// The history's exported majors skip one the build's tier crossed.
    #[error(
        "the tier history jumps from major {lowest} to major {build} without exporting major {missing}"
    )]
    HistoryGap {
        /// The directory the exports live in.
        dir: std::path::PathBuf,
        /// The major the history skipped.
        missing: u32,
        /// The oldest major the history holds.
        lowest: u32,
        /// The build's own major.
        build: u32,
    },
    /// The diff between two exports drops a table the boundary file does
    /// not declare.
    #[error(
        "the boundary for major {boundary} drops table {table}, which its declaration file does not declare"
    )]
    UndeclaredTableDrop {
        /// The table the diff drops.
        table: String,
        /// The boundary the drop sits in.
        boundary: u32,
    },
    /// The diff between two exports drops a column the boundary file does
    /// not declare.
    #[error(
        "the boundary for major {boundary} drops column {column} of table {table}, which its declaration file does not declare"
    )]
    UndeclaredColumnDrop {
        /// The table the column sits in.
        table: String,
        /// The column the diff drops.
        column: String,
        /// The boundary the drop sits in.
        boundary: u32,
    },
    /// The diff adds a not null column without a default, which an add
    /// column cannot apply and a rebuild would fill with nulls.
    #[error(
        "the boundary for major {boundary} adds not null column {column} of table {table} without a default"
    )]
    NewNotNullColumnWithoutDefault {
        /// The table the column is added to.
        table: String,
        /// The column the diff adds.
        column: String,
        /// The boundary the add sits in.
        boundary: u32,
    },
    /// The boundary file declares a change the diff between the two
    /// exports does not hold.
    #[error("the boundary file {path} declares a change the diff does not hold, {detail}", path = .path.display())]
    DeclarationMismatch {
        /// The declaration file that holds the entry.
        path: std::path::PathBuf,
        /// The entry that does not match.
        detail: String,
    },
    /// A boundary declaration file does not parse.
    #[error("the boundary file {path} does not parse, {detail}", path = .path.display())]
    BoundaryFile {
        /// The file that does not parse.
        path: std::path::PathBuf,
        /// What the parser reported.
        detail: String,
    },
    /// The export for one major holds a view or a trigger that names a
    /// table or view the export does not hold, which a fresh install of the
    /// export would carry dangling.
    #[error(
        "the export for major {major} holds {kind} {name} that names a table or view the export does not hold: {detail}"
    )]
    DanglingExportObject {
        /// The major the export was written for.
        major: u32,
        /// The kind of the object, `view` or `trigger`.
        kind: String,
        /// The name of the object that names what is absent.
        name: String,
        /// What SQLite reported on the probe's rename.
        detail: String,
    },
    /// The shared table list names a table the synced schema does not declare.
    #[error("the shared table list names `{table}`, which the synced schema does not declare")]
    SharedTableUndeclared {
        /// The listed name.
        table: String,
    },
    /// The schema source does not declare a usable major.
    #[error("the schema source does not declare a usable major: {0}")]
    Major(#[from] connetto_core::MajorError),
    /// A warning refuses the build unacknowledged, or an acknowledgement
    /// names a place no refusing warning holds.
    #[error(transparent)]
    Unacknowledged(#[from] Unacknowledged),
    /// The artifact a build reads cannot be read.
    #[error("reading the artifact {path}: {source}", path = .path.display())]
    ReadArtifact {
        /// The artifact's file.
        path: std::path::PathBuf,
        /// Why its bytes were not read.
        source: std::io::Error,
    },
    /// The bytes a build reads hold no artifact this build knows.
    #[error(transparent)]
    Artifact(#[from] ArtifactError),
    /// The translation server cannot be reached.
    #[cfg(feature = "postgres")]
    #[error("connecting to the translation server's database {database}: {source}")]
    Connect {
        /// The database the connection was for.
        database: String,
        /// What the connection attempt reported.
        source: diesel::ConnectionError,
    },
    /// The translation server refuses a statement the step runs.
    #[cfg(feature = "postgres")]
    #[error("the translation server refuses `{statement}`: {source}")]
    Server {
        /// The statement as sent.
        statement: String,
        /// What the server reported.
        source: diesel::result::Error,
    },
    /// The schemas a step reads its catalog from leave out a table the
    /// catalog SQL creates.
    #[cfg(feature = "postgres")]
    #[error(
        "the catalog the step read lacks the table `{table}`, so name its schema among the step's schemas"
    )]
    MissingTable {
        /// The table's stored name.
        table: String,
    },
    /// The catalog of the translation server cannot be read.
    #[cfg(feature = "postgres")]
    #[error("reading the translation server's catalog: {0}")]
    CatalogRead(#[from] Box<pg_diesel::database::PgDatabaseBuildError>),
}

/// The tables the schema document creates, in document order.
///
/// The one list the cap generator and the server's startup check both walk,
/// so the rules a deployment applies and the rules the server requires
/// cannot name different tables.
///
/// # Errors
///
/// [`SchemaError::Translate`] when the schema document does not parse.
pub fn schema_tables(schema_sql: &str) -> Result<Vec<String>, SchemaError> {
    Ok(parse(schema_sql, "the schema document")?
        .iter()
        .filter_map(|statement| match statement {
            Statement::CreateTable(CreateTable { name, .. }) => table_name(name),
            _ => None,
        })
        .collect())
}

/// The bot cap connetto generates for a deployment.
///
/// One `AS RESTRICTIVE` policy per synced table and verb, each admitting a
/// connection whose [`BOT_LIST_SETTING`] holds the table's `table:verb`
/// entry or the person's wildcard [`BOT_LIST_WILDCARD`]. Postgres holds
/// every bot to its declared list on every path, the cap admitting only what
/// it and the deployment's own rules both allow. A connection carrying no
/// list fails the search and sees or writes nothing, which is why every
/// person's connection carries the wildcard.
///
/// A restrictive policy bites only on a table with row-level security
/// enabled, and a table with it on and no permissive policy admits nobody,
/// so for a table the policies document leaves without row-level security
/// the rules also enable it and add one permissive `FOR ALL` policy
/// named `{table}_connetto_open`, which keeps a person's access what it was
/// while the cap holds the bot.
///
/// The rules are part of the translated policy document, so a changed rule
/// changes the replica DDL and with it the schema version.
///
/// # Errors
///
/// [`SchemaError::Translate`] when either document does not parse.
pub fn cap_policies(schema_sql: &str, policies_sql: &str) -> Result<String, SchemaError> {
    let schema_sql = with_registry(schema_sql);
    cap_policies_inner(&schema_sql, policies_sql)
}

fn cap_policies_inner(schema_sql: &str, policies_sql: &str) -> Result<String, SchemaError> {
    let tables = schema_tables(schema_sql)?;
    // A table is secured when either document enables row-level security on
    // it, so the schema document's own `ENABLE ROW LEVEL SECURITY` counts the
    // same as the policies document's. An open policy added over a table that
    // already carries it would OR with the real policy and let every row
    // through.
    let mut secured = rls_enabled(schema_sql)?;
    secured.extend(rls_enabled(policies_sql)?);
    let mut statements = Vec::new();
    for table in &tables {
        if !secured.contains(table) {
            statements.push(format!(
                "ALTER TABLE {} ENABLE ROW LEVEL SECURITY",
                quote_ident(table)
            ));
            statements.push(format!(
                "CREATE POLICY {} ON {} FOR ALL USING (true) WITH CHECK (true)",
                quote_ident(&cap_name(table, "open")),
                quote_ident(table)
            ));
        }
        for verb in ["read", "insert", "update", "delete"] {
            statements.push(cap_statement(table, verb));
        }
    }
    Ok(statements.join(";\n"))
}

/// The schema document connetto translates, the deployment's own document
/// with the registry tables connetto appends, a `;` between the deployment's
/// last statement and the registry DDL.
pub fn with_registry(schema_sql: &str) -> String {
    let mut out = schema_sql.trim_end().to_owned();
    if !out.ends_with(';') {
        out.push(';');
    }
    out.push('\n');
    out.push_str(connetto_core::bots::registry_ddl());
    out
}

/// `roles` without the `CREATE ROLE` statements of roles `base` creates
/// already, the way a deployment's roles migration skips a role its cluster
/// holds.
///
/// # Errors
///
/// When `roles` does not parse.
pub fn roles_beside(base: &str, roles: &str) -> Result<String, SchemaError> {
    let created: Vec<&str> = base
        .lines()
        .filter_map(|line| {
            line.trim_start()
                .strip_prefix("CREATE ROLE ")
                .and_then(|rest| rest.split([' ', ';']).next())
        })
        .collect();
    let mut kept = String::with_capacity(roles.len());
    for statement in parse(roles, "the roles document")? {
        if let Statement::CreateRole(create) = &statement
            && create.names.iter().all(|name| {
                name.0
                    .last()
                    .and_then(ObjectNamePart::as_ident)
                    .is_some_and(|ident| created.contains(&ident.value.as_str()))
            })
        {
            continue;
        }
        kept.push_str(&statement.to_string());
        kept.push_str(";\n");
    }
    Ok(kept)
}

/// The listed tables, as the schema declares them, that a device may store
/// once for every account.
///
/// Any declared table qualifies, a caller-dependent one included: each
/// identity holds the rows it was served, so a withdrawal releases only that
/// identity's holding and the row stays while another identity holds it
/// (R11 B4).
///
/// # Errors
///
/// [`SchemaError::SharedTableUndeclared`] for a name the synced schema does
/// not declare, and [`SchemaError::Translate`] when the schema does not
/// parse.
pub fn shared_tables(schema_sql: &str, tables: &[&str]) -> Result<Vec<String>, SchemaError> {
    let schema_sql = with_registry(schema_sql);
    let declared = schema_tables(&schema_sql)?;
    let mut shared: Vec<String> = Vec::new();
    for listed in tables {
        let table = declared
            .iter()
            .find(|declared| declared.eq_ignore_ascii_case(listed))
            .ok_or_else(|| SchemaError::SharedTableUndeclared {
                table: (*listed).to_owned(),
            })?;
        if !shared.contains(table) {
            shared.push(table.clone());
        }
    }
    Ok(shared)
}

/// The deployment description both translators read, built once here: the
/// reader role the server logs in as, the role each kind of caller acts as,
/// the three session settings connetto binds on every request, and the
/// [`UNBOUND_SETTINGS`] connetto-schema's policies read.
///
/// The server binds every one of the three on every request. A half the
/// caller does not hold takes [`connetto_core::auth::absent_marker`], and the
/// setting is declared always set, unless `unset` declares a request may
/// leave it unset, when the half binds `''`. Each of the two caller settings
/// declares that absent value, so a policy raising for a caller holding
/// nothing is refused when the deployment is built. The bot list is always
/// held. The caller's identity is declared text, since an anonymous caller of
/// a deployment that keeps the user setting always bound binds the marker,
/// which no other type would read, unless `unset` declares it a `uuid` that
/// may be unset.
///
/// The unbound settings are declared as connetto-schema declares them, each
/// one a request may leave unset, the installation pair and the app pair
/// each set together. No request binds them, so every policy reads them as
/// unset.
///
/// # Errors
///
/// [`SchemaError::Deployment`] when the description cannot hold, which a
/// capability key whose setting name collides with another setting reaches,
/// and two kinds acting as the same role.
pub fn deployment<K: CapabilityKey>(
    reader_role: &str,
    kind_roles: &KindRoles,
    unset: UnsetSettings,
) -> Result<Deployment, SchemaError> {
    let set = |separator: char| SettingValue::Set {
        element: DataType::Text,
        packing: SetPacking::Delimited(separator.to_string()),
    };
    let presence = |setting: SessionSetting, may_be_unset: bool| {
        if may_be_unset {
            setting.may_be_unset()
        } else {
            setting
        }
    };
    let unbound = |name: &str, value: SettingValue| {
        SessionSetting::value(name, value).map(SessionSetting::may_be_unset)
    };
    let link_field = |name: &str| RowField {
        name: name.to_owned(),
        data_type: DataType::Uuid,
    };
    Ok(Deployment::new(
        reader_role,
        kind_roles.iter().map(|(_, role)| role),
        [
            SessionSetting::value(
                connetto_core::auth::DEFAULT_USER_SETTING,
                SettingValue::Caller(DataType::Uuid),
            )?
            .with_absent_value(unset.absent_user())
            .may_be_unset(),
            presence(
                SessionSetting::value(K::SETTING, set(K::SEPARATOR))?
                    .with_absent_value(unset.absent_subjects()),
                unset.subjects_may_be_unset(),
            ),
            SessionSetting::value(BOT_LIST_SETTING, set(BOT_LIST_SEPARATOR))?,
            unbound(
                INSTALLATION_NAMESPACE_SETTING,
                SettingValue::Scalar(DataType::Uuid),
            )?,
            unbound(INSTALLATION_SETTING, SettingValue::Scalar(DataType::Uuid))?,
            unbound(APP_NAMESPACE_SETTING, SettingValue::Scalar(DataType::Uuid))?,
            unbound(APP_SETTING, SettingValue::Scalar(DataType::Uuid))?,
            unbound(
                LINK_IDS_SETTING,
                SettingValue::RowSet {
                    fields: vec![link_field("namespace_id"), link_field("id")],
                },
            )?,
            unbound(VERIFIED_EMAIL_SETTING, SettingValue::Scalar(DataType::Text))?,
        ],
    )?
    .with_settings_set_together([INSTALLATION_NAMESPACE_SETTING, INSTALLATION_SETTING])?
    .with_settings_set_together([APP_NAMESPACE_SETTING, APP_SETTING])?)
}

/// A deployment's three Postgres source documents, the role connetto logs in
/// as, the role each kind of caller acts as, all of which the roles document
/// creates, and which caller settings a request may leave unset.
///
/// Both translators read grants on the declared tables, while server-only grants stay in a separate document.
///
/// A deployment whose policies read connetto-schema's core tables names the
/// core SQL with [`Documents::with_core`], and the replica holds those tables
/// beside its own.
#[derive(Debug, Clone, Copy)]
pub struct Documents<'a> {
    core: &'a str,
    schema: &'a str,
    policies: &'a str,
    roles: &'a str,
    reader_role: &'a str,
    kind_roles: &'a KindRoles,
    unset_settings: UnsetSettings,
}

impl<'a> Documents<'a> {
    /// The schema, the policies and the roles documents, and the reader role
    /// the roles document creates, with each kind acting as its default role
    /// and both caller settings always bound.
    #[must_use]
    pub fn new(schema: &'a str, policies: &'a str, roles: &'a str, reader_role: &'a str) -> Self {
        Self {
            core: "",
            schema,
            policies,
            roles,
            reader_role,
            kind_roles: KindRoles::defaults(),
            unset_settings: UnsetSettings::ALWAYS_BOUND,
        }
    }

    /// The same documents, each kind acting as the role `kind_roles` names.
    #[must_use]
    pub const fn with_kind_roles(mut self, kind_roles: &'a KindRoles) -> Self {
        self.kind_roles = kind_roles;
        self
    }

    /// The same documents, declaring which caller settings a request may
    /// leave unset, for policies that read them through
    /// `NULLIF(current_setting(.., true), '')`.
    #[must_use]
    pub const fn with_unset_settings(mut self, unset_settings: UnsetSettings) -> Self {
        self.unset_settings = unset_settings;
        self
    }

    /// The same documents over `core`, connetto-schema's core SQL with its
    /// roles, which the replica translates before the schema document and
    /// the version covers. The roles document's `CREATE ROLE` statements for
    /// roles `core` creates are skipped.
    #[must_use]
    pub const fn with_core(mut self, core: &'a str) -> Self {
        self.core = core;
        self
    }

    /// The core SQL the replica holds beneath the schema document, empty
    /// when the deployment reads no core table.
    #[must_use]
    pub const fn core(&self) -> &'a str {
        self.core
    }

    /// The schema document.
    #[must_use]
    pub const fn schema(&self) -> &'a str {
        self.schema
    }

    /// The policies document.
    #[must_use]
    pub const fn policies(&self) -> &'a str {
        self.policies
    }

    /// The roles document.
    #[must_use]
    pub const fn roles(&self) -> &'a str {
        self.roles
    }

    /// The role connetto logs in as.
    #[must_use]
    pub const fn reader_role(&self) -> &'a str {
        self.reader_role
    }

    /// The role each kind of caller acts as.
    #[must_use]
    pub const fn kind_roles(&self) -> &'a KindRoles {
        self.kind_roles
    }

    /// Which caller settings a request may leave unset.
    #[must_use]
    pub const fn unset_settings(&self) -> UnsetSettings {
        self.unset_settings
    }
}

/// Translate a deployment's source documents with connetto's fixed options
/// and return the bundle they produce.
///
/// The options are connetto's, not the caller's. They fix the `uuidv4` representation
/// and function, the `connetto_write_exempt` and
/// `connetto_delivering` functions, arrays as JSON array text, every
/// foreign key left to the server, the caller, subjects and bot-list
/// mappings built from the core constants, and the [`deployment`]
/// description. `K` names the capability key type,
/// which fixes the subjects setting and separator the deployment declares.
/// The documents are translated in the order a migration applies them,
/// schema, roles, policies, then the [`cap_policies`] the schema and policies
/// generate, so the replica holds the cap its Postgres source holds. One
/// replica serves every kind of caller, its policies and grants asking
/// [`ACTING_ROLE_FUNCTION`] for the role the caller acts as. It runs every
/// trigger whole and marks the writes the server derives with
/// [`DERIVED_WRITE_FUNCTION`], so a client keeps them out of its upload. The
/// schema reaches the replica translation without its references, which the
/// server alone enforces, while the bundle keeps the source as written. The
/// DDL is applied to a throwaway in-memory database first, so a translation
/// SQLite refuses is an error here rather than a boot-time failure on the
/// client.
///
/// # Errors
///
/// [`SchemaError::Translate`] when a source does not parse or the translation
/// fails, a roles document that never creates the reader role or a kind's
/// role among them, [`SchemaError::Deployment`] as [`deployment`],
/// [`SchemaError::Major`] when the schema source does not declare its
/// major, and [`SchemaError::Sqlite`] when a replica DDL is not accepted.
pub fn translate<K: CapabilityKey>(documents: Documents<'_>) -> Result<SchemaBundle, SchemaError> {
    translated::<K>(documents, &[], None).map(|report| report.bundle)
}

/// A translated deployment and every warning pg2sqlite raised translating its
/// synced tier.
#[derive(Debug)]
pub struct TranslationReport {
    /// The bundle [`translate`] returns.
    pub bundle: SchemaBundle,
    /// What the replica drops, downgrades or leaves to the server, in the
    /// order pg2sqlite met it.
    pub warnings: Vec<TranslationWarning>,
}

/// As [`translate`], keeping every warning the translation raised.
///
/// # Errors
///
/// As [`translate`].
pub fn translate_with_report<K: CapabilityKey>(
    documents: Documents<'_>,
) -> Result<TranslationReport, SchemaError> {
    translated::<K>(documents, &[], None)
}

/// Translate a deployment's source documents with connetto's fixed options,
/// placing the validated `shared` tables in a separate `connetto_shared` store.
///
/// As [`translate`], but first checks `shared` under [`shared_tables`] and
/// compiles the four shared store lifecycle programs from a second
/// translation that places those tables in the `connetto_shared` schema. The
/// replica carries the shared tables and the layout beside the unshared
/// replica DDL. The version is the unshared one, since where a device stores a
/// table changes nothing on the wire.
///
/// # Errors
///
/// As [`translate`], plus [`SchemaError::SharedTableUndeclared`] when the
/// list names a table the schema does not declare.
pub fn translate_shared<K: CapabilityKey>(
    documents: Documents<'_>,
    shared: &[&str],
) -> Result<SchemaBundle, SchemaError> {
    let shared = shared_tables(documents.schema, shared)?;
    translated::<K>(documents, &shared, None).map(|report| report.bundle)
}

/// The documents the synced tier translates from, the registry, the core and
/// the generated cap included.
struct SyncedDocuments<'a> {
    /// The core, the deployment's schema and the registry tables.
    schema: String,
    /// The roles the core does not create already.
    roles: std::borrow::Cow<'a, str>,
    /// The deployment's own policies.
    policies: &'a str,
    /// The generated bot cap.
    cap: String,
}

impl<'a> SyncedDocuments<'a> {
    fn new(documents: Documents<'a>) -> Result<Self, SchemaError> {
        let own_sql = with_registry(documents.schema);
        // The core carries its own policies, so the cap covers the deployment's
        // tables alone, as the server's catalog does.
        let cap = cap_policies_inner(&own_sql, documents.policies)?;
        let (schema, roles) = if documents.core.trim().is_empty() {
            (own_sql, std::borrow::Cow::Borrowed(documents.roles))
        } else {
            let mut sql = documents.core.trim_end().to_owned();
            if !sql.ends_with(';') {
                sql.push(';');
            }
            sql.push('\n');
            sql.push_str(&own_sql);
            (
                sql,
                std::borrow::Cow::Owned(roles_beside(documents.core, documents.roles)?),
            )
        };
        Ok(Self {
            schema,
            roles,
            policies: documents.policies,
            cap,
        })
    }

    /// The documents in the order a migration applies them, since a role
    /// exists before a policy names it and a grant follows the tables it
    /// names.
    fn in_order(&self) -> [&str; 4] {
        [&self.schema, &self.roles, self.policies, &self.cap]
    }
}

/// Translate the synced tier and carry the local tier's helpers. Warnings
/// describe the unshared translation.
fn translated<K: CapabilityKey>(
    documents: Documents<'_>,
    shared: &[String],
    tier: Option<&TranslatedTier>,
) -> Result<TranslationReport, SchemaError> {
    let synced = SyncedDocuments::new(documents)?;
    let translator = parsed_documents(synced.in_order())?;
    let options = copy_options::<K>(
        documents.reader_role,
        documents.kind_roles,
        documents.unset_settings,
    )?;
    let translate = |options: &Pg2SqliteOptions| {
        translator
            .translate_with_manifest(options)
            .map_err(|err| SchemaError::Translate(err.to_string()))
    };
    let translation = translate(&options)?;
    let shared_translation = if shared.is_empty() {
        None
    } else {
        Some(translate(&options.with_attached_tables(
            "connetto_shared",
            shared.iter().cloned(),
        ))?)
    };
    assembled(
        synced.schema,
        synced.policies,
        documents,
        shared,
        tier,
        translation,
        shared_translation,
    )
}

/// The bundle and the warnings of a translated synced tier,
/// `shared_translation` holding it under the shared table placement when
/// `shared` is non-empty.
fn assembled(
    schema_sql: String,
    policies_sql: &str,
    documents: Documents<'_>,
    shared: &[String],
    tier: Option<&TranslatedTier>,
    translation: Translation,
    shared_translation: Option<Translation>,
) -> Result<TranslationReport, SchemaError> {
    let (replica, warnings) = replica_copy(
        translation,
        shared_translation,
        shared,
        tier.map_or(&[][..], |tier| tier.helpers.as_slice()),
        documents.kind_roles.role(CallerKind::Authenticated),
    )?;
    let replica = replica
        .with_helper_functions(
            tier.into_iter()
                .flat_map(|tier| tier.functions.iter().cloned()),
        )
        .with_function_args(tier.map_or(0, |tier| tier.function_args));
    Ok(TranslationReport {
        bundle: SchemaBundle::new(schema_sql, policies_sql, replica, None::<&str>)?
            .with_unset_settings(documents.unset_settings)
            .with_kind_roles(documents.kind_roles.clone()),
        warnings,
    })
}

/// A translation and its manifest.
type Translation = (
    pg2sqlite::warnings::TranslationReport,
    pg2sqlite::manifest::TranslationManifest,
);

/// The replica `translation` holds, with its shared store layout from
/// `shared_translation` when `shared` is non-empty, and the warnings its
/// translation raised. SQLite proves the DDL as `role`.
fn replica_copy(
    translation: Translation,
    shared_translation: Option<Translation>,
    shared: &[String],
    tier_helpers: &[(String, String)],
    role: &str,
) -> Result<(ReplicaCopy, Vec<TranslationWarning>), SchemaError> {
    let (report, manifest) = translation;
    let replica_ddl = statements_to_ddl(report.script.iter());
    let functions = helper_functions(&report.script);
    validate(&replica_ddl, "replica", &functions, Some(role))?;
    let connection_ddl = connection_program(&report.script)?;
    let pairs = manifest
        .tables
        .iter()
        .filter(|entry| entry.wrapper == WrapperKind::RlsView)
        .map(|entry| (entry.logical.clone(), entry.physical.clone()))
        .collect::<Vec<(String, String)>>();
    let views = view_names(report.script.iter());
    let mut copy = ReplicaCopy::new(replica_ddl, pairs, views)
        .with_tables(manifest.tables.iter().map(|entry| entry.logical.clone()))
        .with_insert_columns(insert_columns(&manifest))
        .with_markers(
            manifest
                .tables
                .iter()
                .flat_map(|entry| entry.markers.iter().cloned()),
        )
        .with_helper_tables(
            unread_tables(&manifest.tables)
                .chain(helper_tables(manifest.helpers, "main"))
                .chain(tier_helpers.iter().cloned()),
        )
        .with_connection_ddl(connection_ddl)
        .with_deferred_checks(deferred_checks(&report.script))
        .with_helper_functions(functions)
        .with_function_args(widest_call(&report.script))
        .with_shared_tables(shared.iter().cloned());
    if let Some((shared_report, manifest)) = shared_translation {
        let unread = unread_tables(&manifest.tables).collect::<Vec<_>>();
        let overlays = manifest.tables.into_iter().filter_map(|entry| {
            entry
                .overlay
                .zip(entry.shared_write)
                .map(|(overlay, shared_write)| {
                    SharedOverlay::new(entry.logical, entry.physical, overlay, shared_write)
                })
        });
        let functions = helper_functions(&shared_report.script);
        let layout = shared_layout(&shared_report.script, &functions, role)?
            .with_overlays(overlays)
            .with_helper_tables(
                unread
                    .into_iter()
                    .chain(helper_tables(manifest.helpers, "main"))
                    .chain(tier_helpers.iter().cloned()),
            );
        copy = copy
            .with_shared_layout(layout)
            .with_deferred_checks(deferred_checks(&shared_report.script))
            .with_helper_functions(functions)
            .with_function_args(widest_call(&shared_report.script));
    }
    Ok((copy, report.warnings))
}

/// As `(role, table, columns)`, the columns each role `manifest` names may
/// `INSERT` into a table, for each role and table where that leaves a column
/// out.
fn insert_columns(
    manifest: &pg2sqlite::manifest::TranslationManifest,
) -> impl Iterator<Item = (&str, &str, &[String])> {
    manifest.tables.iter().flat_map(|entry| {
        entry
            .permissions
            .iter()
            .filter(|held| held.insert.len() < entry.columns.len())
            .map(|held| {
                (
                    held.role.as_str(),
                    entry.logical.as_str(),
                    held.insert.as_slice(),
                )
            })
    })
}

/// The helper inventory with each placement resolved to its SQLite schema.
fn helper_tables(
    helpers: Vec<pg2sqlite::prelude::HelperTable>,
    main_schema: &'static str,
) -> impl Iterator<Item = (String, String)> {
    helpers.into_iter().map(move |helper| {
        (
            placed_schema(helper.placement, main_schema).to_owned(),
            helper.name,
        )
    })
}

/// The SQLite schema holding what the translation gave `placement`.
const fn placed_schema(
    placement: pg2sqlite::prelude::Placement,
    main_schema: &'static str,
) -> &'static str {
    match placement {
        pg2sqlite::prelude::Placement::Main => main_schema,
        pg2sqlite::prelude::Placement::Attached => "connetto_shared",
        pg2sqlite::prelude::Placement::Temp => "temp",
    }
}

/// The tables standing for the ones no caller kind may read, each with its
/// SQLite schema. They hold no row and declare no key.
fn unread_tables(tables: &[TableManifestEntry]) -> impl Iterator<Item = (String, String)> {
    tables
        .iter()
        .filter(|entry| {
            matches!(
                entry.wrapper,
                WrapperKind::RlsView | WrapperKind::PrivilegeView
            ) && !entry.permissions.is_empty()
                && entry
                    .permissions
                    .iter()
                    .all(|permissions| permissions.select.is_empty())
        })
        .map(|entry| {
            (
                placed_schema(entry.physical_placement, "main").to_owned(),
                entry.physical.clone(),
            )
        })
}

/// The local tier a build translates beside its synced schema, and the
/// directory of its exports the build reads its tier history from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TierSource {
    /// The Postgres source document the tier translates from.
    source: std::path::PathBuf,
    /// The directory the tier exports and boundary files live in.
    history: std::path::PathBuf,
}

impl TierSource {
    /// The tier source document and the directory its exports live in.
    #[must_use]
    pub fn new(
        source: impl Into<std::path::PathBuf>,
        history: impl Into<std::path::PathBuf>,
    ) -> Self {
        Self {
            source: source.into(),
            history: history.into(),
        }
    }

    /// The Postgres source document the tier translates from.
    #[must_use]
    pub fn source(&self) -> &Path {
        &self.source
    }

    /// The directory the tier exports and boundary files live in.
    #[must_use]
    pub fn history(&self) -> &Path {
        &self.history
    }
}

/// The export one run of [`export_tier`] wrote or checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportOutcome {
    /// The export file the run wrote or checked.
    pub path: std::path::PathBuf,
}

/// Translate one local tier source exactly the way the build translates it
/// and write, or with `check` check only, the export for the schema source's
/// major into the history directory.
///
/// A run never rewrites an export for a major it was not given, so a history
/// directory keeps its older exports intact while its current one is
/// refreshed. `check` writes nothing and fails when the current export is
/// missing or differs from the translation the same sources would compute
/// now, which is the CI gate that keeps a history fresh.
///
/// # Errors
///
/// As [`translate`], plus [`SchemaError::MissingExport`] and
/// [`SchemaError::StaleExport`] in `check` mode for the current export.
pub fn export_tier(
    schema: &Path,
    tier: &Path,
    dir: &Path,
    check: bool,
) -> Result<ExportOutcome, SchemaError> {
    let schema_sql = std::fs::read_to_string(schema)?;
    let tier_sql = std::fs::read_to_string(tier)?;
    let major = connetto_core::Major::declared_in(&schema_sql)?;
    let tier_ddl = translate_tier(&tier_sql)?.ddl;
    export_ddl(major, &tier_ddl, dir, check)
}

/// Write `tier_ddl` as the export of `major` into `dir`, or with `check`
/// only compare it with the export there.
///
/// # Errors
///
/// As [`export_tier`], minus the translation's own.
fn export_ddl(
    major: connetto_core::Major,
    tier_ddl: &str,
    dir: &Path,
    check: bool,
) -> Result<ExportOutcome, SchemaError> {
    let path = dir.join(format!("{major}.sql"));
    let existing = match std::fs::read_to_string(&path) {
        Ok(existing) => Some(existing),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };
    let fresh = existing.as_deref() != Some(tier_ddl);
    if check && fresh {
        return Err(match existing {
            Some(_) => SchemaError::StaleExport {
                major: major.get(),
                path,
                dir: dir.to_path_buf(),
            },
            None => SchemaError::MissingExport {
                major: major.get(),
                path,
                dir: dir.to_path_buf(),
            },
        });
    }
    if fresh {
        std::fs::create_dir_all(dir)?;
        std::fs::write(&path, tier_ddl)?;
    }
    Ok(ExportOutcome { path })
}

struct TranslatedTier {
    ddl: String,
    deferred_checks: Option<DeferredChecks>,
    functions: Vec<HelperFunction<String>>,
    helpers: Vec<(String, String)>,
    function_args: usize,
}

/// The translated local tier one source document holds, validated against a
/// throwaway SQLite database the same way the build validates it, and the
/// helpers it calls.
///
/// # Errors
///
/// As [`translate`], with [`SchemaError::Sqlite`] for the local tier.
fn translate_tier(tier_sql: &str) -> Result<TranslatedTier, SchemaError> {
    parsed_documents([tier_sql])?
        .translate_with_manifest(&options())
        .map_err(|err| SchemaError::Translate(err.to_string()))
        .and_then(assembled_tier)
}

/// The local tier `translation` holds, validated against a throwaway SQLite
/// database, and the helpers it calls.
///
/// # Errors
///
/// [`SchemaError::Sqlite`] when SQLite refuses the tier.
fn assembled_tier((report, manifest): Translation) -> Result<TranslatedTier, SchemaError> {
    let ddl = statements_to_ddl(report.script.iter());
    let functions = helper_functions(&report.script);
    validate(&ddl, "local tier", &functions, None)?;
    Ok(TranslatedTier {
        ddl,
        deferred_checks: deferred_checks(&report.script),
        functions,
        helpers: helper_tables(manifest.helpers, "connetto_local").collect(),
        function_args: widest_call(&report.script),
    })
}

/// The most arguments any function call in `script` passes, across every
/// statement a replica connection runs and every helper body.
fn widest_call(script: &Script) -> usize {
    let mut widest = 0;
    let statements = script
        .iter()
        .chain(script.connection.iter().flatten())
        .chain(script.functions.iter().map(|function| &function.body));
    for statement in statements {
        let _ = sqlparser_walk::walk_expressions(statement, |expression| {
            if let Expr::Function(function) = expression
                && let FunctionArguments::List(list) = &function.args
            {
                widest = widest.max(list.args.len());
            }
            ControlFlow::<()>::Continue(())
        });
    }
    widest
}

/// The helpers `script` calls as table-valued functions, as a bundle carries them.
fn helper_functions(script: &Script) -> Vec<HelperFunction<String>> {
    script
        .functions
        .iter()
        .map(|function| HelperFunction {
            name: function.name.clone(),
            parameters: function.parameters.clone(),
            columns: function.columns.clone(),
            body: function.body.to_string(),
        })
        .collect()
}

/// Print a rerun trigger for the history directory and every file in it,
/// failing the build when the directory is not there.
///
/// # Errors
///
/// [`SchemaError::MissingHistoryDir`] when the directory is absent,
/// [`SchemaError::Io`] when a file cannot be read.
fn rerun_history(dir: &Path) -> Result<(), SchemaError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(SchemaError::MissingHistoryDir {
                dir: dir.to_path_buf(),
            });
        }
        Err(err) => return Err(err.into()),
    };
    println!("cargo::rerun-if-changed={}", dir.display());
    for entry in entries {
        let path = entry.map_err(SchemaError::from)?.path();
        println!("cargo::rerun-if-changed={}", path.display());
    }
    Ok(())
}

/// The build-script entry point.
///
/// Reads the three Postgres source documents, `sources` holding the schema,
/// the policies and the roles documents in that order, over `core` as
/// [`Documents::with_core`] takes it, empty for a deployment reading no core
/// table, translates the synced
/// tier once per kind as the role `kind_roles` names for it, with
/// `reader_role` the role connetto logs in as and,
/// when a [`TierSource`] is given, the deployment's own local tier as a
/// separate reference universe and the tier history its exports hold,
/// validates every DDL against a throwaway SQLite database, checks `shared`
/// under [`shared_tables`], and writes `connetto-translate.rs` under `OUT_DIR`.
/// It prints `cargo::rerun-if-changed` for every file it reads, the history
/// directory's files included, and a `cargo::warning` for every warning the
/// translation raised, with the reason `acknowledged` gives for it.
///
/// A `LossyDowngrade` or `RlsDeniesEveryRow` warning
/// refuses the build unless `acknowledged` names its [`WarningPlace`], and an
/// acknowledgement whose place holds none refuses it too, as an unfulfilled
/// `#[expect]` does. Every other warning is shown only.
///
/// The application that ships the schema includes the file and reads the
/// bundle through the module it defines:
///
/// ```ignore
/// include!(concat!(env!("OUT_DIR"), "/connetto-translate.rs"));
/// let bundle = connetto_schema_bundle::bundle();
/// let version = bundle.version();
/// ```
///
/// `emit` also writes the cap document to `connetto-cap-policies.sql` in
/// `OUT_DIR`, the SQL the deployment applies beside its schema and policies.
///
/// # Errors
///
/// As [`translate`] and [`shared_tables`], plus [`SchemaError::MissingOutDir`]
/// outside a build script, [`SchemaError::Unacknowledged`] when `acknowledged`
/// leaves a refusing warning out or names a place holding none,
/// [`SchemaError::Sqlite`] for a refused local tier, and the tier history
/// errors for a build with a tier.
#[expect(
    clippy::too_many_arguments,
    reason = "Each input is a separate document or declaration of the deployment's build."
)]
pub fn emit<K: CapabilityKey>(
    sources: [&Path; 3],
    core: &str,
    reader_role: &str,
    kind_roles: &KindRoles,
    unset_settings: UnsetSettings,
    acknowledged: &Acknowledgements,
    tier: Option<&TierSource>,
    shared: &[&str],
) -> Result<(), SchemaError> {
    let out_dir = std::env::var("OUT_DIR").map_err(|_| SchemaError::MissingOutDir)?;
    emit_to::<K>(
        sources,
        core,
        reader_role,
        kind_roles,
        unset_settings,
        acknowledged,
        tier,
        shared,
        Path::new(&out_dir),
    )
}

/// [`emit`] for a build whose translation step already ran, reading the
/// [`Artifact`] the step wrote to `path` under `key` in place of the documents.
///
/// # Errors
///
/// [`SchemaError::MissingOutDir`] outside a build script,
/// [`SchemaError::ReadArtifact`] and [`SchemaError::Artifact`] when `path`
/// holds no artifact of `key`, and [`SchemaError::Io`] when a file cannot be
/// written.
pub fn emit_artifact(path: &Path, key: &str) -> Result<(), SchemaError> {
    let out_dir = std::env::var("OUT_DIR").map_err(|_| SchemaError::MissingOutDir)?;
    emit_artifact_to(path, key, Path::new(&out_dir))
}

/// The body of [`emit_artifact`], its output directory supplied, so a test
/// can run it without a build script.
///
/// # Errors
///
/// As [`emit_artifact`], minus [`SchemaError::MissingOutDir`].
pub(crate) fn emit_artifact_to(path: &Path, key: &str, out_dir: &Path) -> Result<(), SchemaError> {
    println!("cargo::rerun-if-changed={}", path.display());
    let bytes = std::fs::read(path).map_err(|source| SchemaError::ReadArtifact {
        path: path.to_path_buf(),
        source,
    })?;
    let artifact = Artifact::from_bytes(&bytes, key)?;
    write_bundle(artifact.bundle(), artifact.cap_policies(), out_dir)
}

/// Write the bundle file and the cap document a build includes.
fn write_bundle(bundle: &SchemaBundle, cap: &str, out_dir: &Path) -> Result<(), SchemaError> {
    std::fs::write(out_dir.join("connetto-cap-policies.sql"), cap)?;
    std::fs::write(out_dir.join("connetto-translate.rs"), render(bundle, cap))?;
    Ok(())
}

/// The body of [`emit`], its output directory supplied, so a test can run
/// the step without a build script.
///
/// # Errors
///
/// As [`emit`], minus [`SchemaError::MissingOutDir`].
#[expect(
    clippy::too_many_arguments,
    reason = "Each input is a separate document or declaration of the deployment's build."
)]
pub(crate) fn emit_to<K: CapabilityKey>(
    sources: [&Path; 3],
    core: &str,
    reader_role: &str,
    kind_roles: &KindRoles,
    unset_settings: UnsetSettings,
    acknowledged: &Acknowledgements,
    tier: Option<&TierSource>,
    shared: &[&str],
    out_dir: &Path,
) -> Result<(), SchemaError> {
    for source in sources {
        println!("cargo::rerun-if-changed={}", source.display());
    }
    if let Some(tier) = tier {
        println!("cargo::rerun-if-changed={}", tier.source().display());
        rerun_history(tier.history())?;
    }
    let [schema_sql, policies_sql, roles_sql] = [
        std::fs::read_to_string(sources[0])?,
        std::fs::read_to_string(sources[1])?,
        std::fs::read_to_string(sources[2])?,
    ];
    let cap = cap_policies(&schema_sql, &policies_sql)?;
    let shared = shared_tables(&schema_sql, shared)?;
    let tier = match tier {
        Some(tier) => Some((
            tier,
            translate_tier(&std::fs::read_to_string(tier.source())?)?,
        )),
        None => None,
    };
    let report = translated::<K>(
        Documents::new(&schema_sql, &policies_sql, &roles_sql, reader_role)
            .with_core(core)
            .with_kind_roles(kind_roles)
            .with_unset_settings(unset_settings),
        &shared,
        tier.as_ref().map(|(_, translated)| translated),
    )?;
    for warning in &report.warnings {
        let line = match acknowledged.reason_for(warning) {
            Some(reason) => format!("{warning}, acknowledged: {reason}"),
            None => warning.to_string(),
        };
        // Cargo reads one directive per line.
        println!("cargo::warning={}", line.replace('\n', " "));
    }
    acknowledged.check(&report.warnings)?;
    let mut bundle = report.bundle;
    if let Some((tier, translated)) = tier {
        let history = boundary::tier_history(tier.history(), bundle.major(), &translated.ddl)?;
        bundle = with_tier(bundle, translated, history);
    }
    write_bundle(&bundle, &cap, out_dir)
}

/// `bundle` carrying its local tier and `history`, which
/// [`boundary::history_between`] ends at the bundle's major.
fn with_tier(
    bundle: SchemaBundle,
    tier: TranslatedTier,
    history: connetto_core::TierHistory,
) -> SchemaBundle {
    bundle
        .with_local_tier(tier.ddl)
        .with_local_tier_deferred_checks(tier.deferred_checks)
        .with_tier_history(history)
        .expect("the history ends at the bundle's major")
}

/// The fixed option set every document translates under: the `uuidv4`
/// representation and function, the
/// `connetto_write_exempt` and `connetto_delivering` functions, arrays stored
/// as JSON array text, with every foreign key left to the server.
fn options() -> Pg2SqliteOptions {
    Pg2SqliteOptions::default()
        .with_uuid_representation(UuidRepresentation::Blob)
        .with_uuid_function_name(UUID_FUNCTION)
        .with_rls_exemption_function(WRITE_EXEMPTION_FUNCTION)
        .with_delivery_function(DELIVERY_FUNCTION)
        .with_array_representation(ArrayRepresentation::Json)
        .with_foreign_keys_omitted()
}

/// The pg2sqlite options a client's query reverse translates under on the
/// server: the fixed set, the [`deployment`] declaring what each session
/// setting holds, and the replica function answering each setting, so a
/// replica function reads back as the setting the build translated it from.
///
/// They name no acting role. The server runs the translated query as the
/// caller's kind role, so PostgreSQL holds it to that role's grants and
/// policies.
///
/// # Errors
///
/// As [`deployment`].
pub fn query_options<K: CapabilityKey>(
    reader_role: &str,
    kind_roles: &KindRoles,
    unset_settings: UnsetSettings,
) -> Result<Pg2SqliteOptions, SchemaError> {
    with_caller::<K>(options(), reader_role, kind_roles, unset_settings)
}

/// `options` with the [`deployment`] and the replica function answering each
/// caller setting.
fn with_caller<K: CapabilityKey>(
    options: Pg2SqliteOptions,
    reader_role: &str,
    kind_roles: &KindRoles,
    unset_settings: UnsetSettings,
) -> Result<Pg2SqliteOptions, SchemaError> {
    let options = options
        .with_deployment(deployment::<K>(reader_role, kind_roles, unset_settings)?)
        .with_session_variable(SessionVariableMapping::new(
            connetto_core::auth::DEFAULT_USER_SETTING,
            CALLER_FUNCTION,
        ))
        .with_session_variable(SessionVariableMapping::new(K::SETTING, SUBJECTS_FUNCTION))
        .with_session_variable(SessionVariableMapping::new(
            BOT_LIST_SETTING,
            BOT_LIST_FUNCTION,
        ));
    Ok(UNBOUND_SETTINGS
        .into_iter()
        .fold(options, |options, (setting, function)| {
            options.with_session_variable(SessionVariableMapping::new(setting, function))
        }))
}

/// The options of every replica connetto ships, whatever its deployment: the
/// fixed set, with every write the server derives from a client's write marked
/// by [`DERIVED_WRITE_FUNCTION`] and [`ACTING_ROLE_FUNCTION`] naming the role a
/// statement acts as.
///
/// A translator outside this crate starts from them and adds its own
/// [`Deployment`] and session settings.
///
/// The role settles every policy's `TO` clause the way PostgreSQL settles it
/// for the server's `SET ROLE` to that role, and the replica records the
/// statements each role's grants refuse. The replica runs every trigger whole,
/// so a client sees the rows its writes derive at once, and keeps the marked
/// rows out of its upload, so a client write never uploads a row its caller
/// may not insert.
#[must_use]
pub fn replica_options() -> Pg2SqliteOptions {
    options()
        .with_server_derived_write_function(DERIVED_WRITE_FUNCTION)
        .with_runtime_role_function(ACTING_ROLE_FUNCTION)
}

/// The [`replica_options`] the build translates a deployment's replica under,
/// with its [`deployment`] and the replica function answering each setting.
/// The source's seed rows stay on the server, which syncs them, since a
/// replica is always created empty.
///
/// # Errors
///
/// As [`deployment`].
fn copy_options<K: CapabilityKey>(
    reader_role: &str,
    kind_roles: &KindRoles,
    unset_settings: UnsetSettings,
) -> Result<Pg2SqliteOptions, SchemaError> {
    Ok(
        with_caller::<K>(replica_options(), reader_role, kind_roles, unset_settings)?
            .with_seed_rows_omitted(),
    )
}

/// Parse the documents into one translator, in the given order.
fn parsed_documents<'a>(
    documents: impl IntoIterator<Item = &'a str>,
) -> Result<Pg2Sqlite, SchemaError> {
    documents
        .into_iter()
        .filter(|document| !document.trim().is_empty())
        .try_fold(Pg2Sqlite::default(), Pg2Sqlite::sql)
        .map_err(|err| SchemaError::Translate(err.to_string()))
}

/// Parse one document into its statements.
fn parse(sql: &str, what: &str) -> Result<Vec<Statement>, SchemaError> {
    Parser::parse_sql(&PostgreSqlDialect {}, sql)
        .map_err(|err| SchemaError::Translate(format!("{what} does not parse: {err}")))
}

/// The unqualified name a statement's object names, its last part.
fn table_name(name: &sqlparser::ast::ObjectName) -> Option<String> {
    name.0
        .iter()
        .filter_map(ObjectNamePart::as_ident)
        .next_back()
        .map(|ident| ident.value.clone())
}

/// The tables the policies document enables row-level security on, by name.
fn rls_enabled(policies_sql: &str) -> Result<BTreeSet<String>, SchemaError> {
    Ok(parse(policies_sql, "the policies document")?
        .iter()
        .filter_map(|statement| match statement {
            Statement::AlterTable(AlterTable {
                name, operations, ..
            }) => operations
                .iter()
                .any(|operation| {
                    matches!(
                        operation,
                        AlterTableOperation::EnableRowLevelSecurity
                            | AlterTableOperation::ForceRowLevelSecurity
                    )
                })
                .then(|| table_name(name))
                .flatten(),
            _ => None,
        })
        .collect())
}

/// The policy name one generated rule takes on its table.
fn cap_name(table: &str, suffix: &str) -> String {
    format!("{table}_connetto_{suffix}")
}

/// The predicate one cap policy admits: the table's verb in the connection's
/// list, or the person's wildcard.
fn cap_clause(table: &str, verb: &str) -> String {
    let list = format!(
        "string_to_array(current_setting('{BOT_LIST_SETTING}', true), '{BOT_LIST_SEPARATOR}')"
    );
    format!("'{table}:{verb}' = ANY({list}) OR '{BOT_LIST_WILDCARD}' = ANY({list})")
}

/// The one `AS RESTRICTIVE` policy `table` carries for `verb`.
fn cap_statement(table: &str, verb: &str) -> String {
    let clause = cap_clause(table, verb);
    let on = format!(
        "{} ON {}",
        quote_ident(&cap_name(table, &format!("cap_{verb}"))),
        quote_ident(table)
    );
    match verb {
        "read" => format!("CREATE POLICY {on} AS RESTRICTIVE FOR SELECT USING ({clause})"),
        "insert" => format!("CREATE POLICY {on} AS RESTRICTIVE FOR INSERT WITH CHECK ({clause})"),
        "update" => format!(
            "CREATE POLICY {on} AS RESTRICTIVE FOR UPDATE USING ({clause}) WITH CHECK ({clause})"
        ),
        _ => format!("CREATE POLICY {on} AS RESTRICTIVE FOR DELETE USING ({clause})"),
    }
}

/// The checks `script` runs before each `COMMIT` of a writing transaction,
/// `None` when it declares no deferred constraint trigger.
fn deferred_checks(script: &Script) -> Option<DeferredChecks> {
    script.pending_checks.as_ref().map(|pending| {
        DeferredChecks::new(
            pending.to_string(),
            statements_to_ddl(script.before_commit.iter()),
        )
    })
}

/// `checks` as an expression of the generated file.
fn deferred_checks_expression(checks: Option<&DeferredChecks>) -> String {
    checks.map_or_else(
        || "None".to_owned(),
        |checks| {
            format!(
                "Some(connetto_core::DeferredChecks::new({}, {}))",
                raw_literal(checks.pending()),
                raw_literal(checks.statements())
            )
        },
    )
}

/// Join the translated statements the way the artifacts do: `;` between and
/// a `;` after the last.
fn statements_to_ddl<'a>(statements: impl Iterator<Item = &'a Statement>) -> String {
    let mut ddl = statements
        .map(Statement::to_string)
        .collect::<Vec<_>>()
        .join(";\n");
    ddl.push(';');
    ddl
}

/// A throwaway in-memory database acting as `role`.
fn probe(tier: &'static str, role: Option<&str>) -> Result<SqliteConnection, SchemaError> {
    let refused = |detail: String| SchemaError::Sqlite { tier, detail };
    let mut probe =
        SqliteConnection::establish(":memory:").map_err(|err| refused(err.to_string()))?;
    connetto_core::schema::register_acting_role(&mut probe, role)
        .map_err(|err| refused(err.to_string()))?;
    Ok(probe)
}

/// Apply `ddl` to a [`probe`] and fail when SQLite refuses it.
fn validate(
    ddl: &str,
    tier: &'static str,
    functions: &[HelperFunction<String>],
    role: Option<&str>,
) -> Result<(), SchemaError> {
    let mut probe = probe(tier, role)?;
    register_helper_functions(&mut probe, tier, functions)?;
    probe.batch_execute(ddl).map_err(|err| SchemaError::Sqlite {
        tier,
        detail: err.to_string(),
    })
}

/// Registers the helpers a program calls as table-valued functions on
/// `probe`, as every replica connection registers them before running it.
fn register_helper_functions(
    probe: &mut SqliteConnection,
    tier: &'static str,
    functions: &[HelperFunction<String>],
) -> Result<(), SchemaError> {
    functions.iter().try_for_each(|function| {
        function.register(probe).map_err(|err| SchemaError::Sqlite {
            tier,
            detail: format!(
                "the helper function {} cannot be registered: {err}",
                function.name
            ),
        })
    })
}

/// The views a translation leaves in the catalogue, in the order SQLite lists
/// them, read off the `CREATE VIEW` and `DROP VIEW` statements it emits, so a
/// server without SQLite can compute them.
fn view_names<'a>(statements: impl Iterator<Item = &'a Statement>) -> Vec<String> {
    fn last_part(name: &ObjectName) -> Option<&str> {
        name.0
            .iter()
            .filter_map(ObjectNamePart::as_ident)
            .next_back()
            .map(|ident| ident.value.as_str())
    }
    let mut views: Vec<String> = Vec::new();
    for statement in statements {
        match statement {
            Statement::CreateView(CreateView { name, .. }) => {
                views.extend(last_part(name).map(str::to_owned));
            }
            Statement::Drop {
                object_type: ObjectType::View,
                names,
                ..
            } => views.retain(|view| {
                !names
                    .iter()
                    .any(|name| last_part(name) == Some(view.as_str()))
            }),
            _ => {}
        }
    }
    views
}

/// The program a connection to an existing replica runs, the statements that
/// recreate the source's `TEMP` objects.
fn connection_program(script: &Script) -> Result<String, SchemaError> {
    let program = script.connect().map_err(|err| {
        SchemaError::Translate(format!("the connection program cannot be rendered: {err}"))
    })?;
    Ok(statements_to_ddl(program))
}

/// The shared store's four lifecycle programs, compiled from the shared
/// translation's script and validated against a throwaway database with the
/// store attached.
fn shared_layout(
    script: &Script,
    functions: &[HelperFunction<String>],
    role: &str,
) -> Result<SharedLayout, SchemaError> {
    let fresh_both = selection(script, FreshFiles::Both, "the both-fresh program")?;
    let fresh_main = selection(script, FreshFiles::Main, "the main-fresh program")?;
    let fresh_shared = selection(script, FreshFiles::Attached, "the shared-fresh program")?;
    let reopen = connection_program(script)?;
    // The both-fresh program creates every file object, so applying it to a
    // throwaway database with the store attached is what proves SQLite accepts
    // the placement.
    validate_shared(&fresh_both, functions, role)?;
    Ok(SharedLayout::new(
        fresh_both,
        fresh_main,
        fresh_shared,
        reopen,
    ))
}

/// One fresh-file selection of a script, rendered as its DDL.
fn selection(
    script: &Script,
    files: FreshFiles,
    what: &'static str,
) -> Result<String, SchemaError> {
    let program = script
        .initialize(files)
        .map_err(|err| SchemaError::Translate(format!("{what} cannot be rendered: {err}")))?;
    Ok(statements_to_ddl(program))
}

/// Apply `program` to a [`probe`] with the shared store attached, failing
/// when SQLite refuses it.
fn validate_shared(
    program: &str,
    functions: &[HelperFunction<String>],
    role: &str,
) -> Result<(), SchemaError> {
    let tier = "shared store";
    let mut probe = probe(tier, Some(role))?;
    register_helper_functions(&mut probe, tier, functions)?;
    probe
        .batch_execute("ATTACH ':memory:' AS connetto_shared")
        .and_then(|()| probe.batch_execute(program))
        .map_err(|err| SchemaError::Sqlite {
            tier,
            detail: err.to_string(),
        })
}

/// `layout`'s overlays as the entries of a `SharedOverlay::new` argument array.
fn overlay_literals(layout: &SharedLayout) -> String {
    layout
        .overlays()
        .iter()
        .map(|overlay| {
            format!(
                "connetto_core::SharedOverlay::new({}, {}, {}, {})",
                raw_literal(overlay.logical()),
                raw_literal(overlay.physical()),
                raw_literal(overlay.overlay()),
                raw_literal(overlay.shared_write()),
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The file an application `include!`s.
///
/// The translated documents are named as literals so the included module is
/// all the demo's runtime needs, a `bundle()` that builds the
/// [`connetto_core::SchemaBundle`], plus the `pub const` source documents.
/// When the build has a local tier, `bundle()` also attaches the tier history
/// the build read from its exports, so the device holds every generated step
/// from the oldest exported major to the build's own major.
fn render(bundle: &SchemaBundle, cap: &str) -> String {
    let tier = match bundle.local_tier_ddl() {
        Some(tier) => {
            // An `Option` either way, so the const's type never depends on
            // whether this build has a tier.
            format!(
                "pub const LOCAL_TIER_DDL: Option<&str> = Some({});",
                raw_literal(tier)
            )
        }
        None => "pub const LOCAL_TIER_DDL: Option<&str> = None;".to_string(),
    };
    let history = if bundle.local_tier_ddl().is_some() {
        format!(
            ".with_local_tier_deferred_checks({})\n{}",
            deferred_checks_expression(bundle.local_tier_deferred_checks()),
            history_call(bundle.tier_history())
        )
    } else {
        String::new()
    };
    let replica = replica_function(bundle.replica());
    let unset = unset_settings_expression(bundle.unset_settings());
    let roles = bundle.kind_roles().map(kind_roles_call).unwrap_or_default();
    format!(
        "// Generated by connetto_translate::emit. Do not edit.\n\
         #[doc(hidden)]\n\
         pub mod connetto_schema_bundle {{\n\
         /// The Postgres schema source document.\n\
         pub const SCHEMA_SOURCE: &str = {};\n\
         /// The Postgres policy source document.\n\
         pub const POLICIES_SOURCE: &str = {};\n\
         /// The bot cap the deployment applies beside its schema and policies.\n\
         pub const CAP_POLICIES: &str = {};\n\
         /// The translated local tier, when the build has one.\n\
         {tier}\n\
         {replica}\
         /// The schema bundle this build translated from its own Postgres\n\
         /// sources. The version is the hash of exactly these contents.\n\
         #[must_use]\n\
         pub fn bundle() -> connetto_core::SchemaBundle {{\n\
         connetto_core::SchemaBundle::new(\n\
             SCHEMA_SOURCE,\n\
             POLICIES_SOURCE,\n\
             replica(),\n\
             LOCAL_TIER_DDL,\n\
         )\n\
         .expect(\"the build step translated this bundle\")\n\
         .with_unset_settings({unset})\n\
         {roles}\
         {history}\n\
         }}\n\
         }}\n",
        raw_literal(bundle.schema_source()),
        raw_literal(bundle.policies_source()),
        raw_literal(cap),
    )
}

/// The generated `.with_kind_roles(…)` line giving a bundle `roles`.
fn kind_roles_call(roles: &KindRoles) -> String {
    let named = roles.iter().fold(String::new(), |mut named, (kind, role)| {
        use core::fmt::Write as _;
        write!(
            named,
            ".with_role(connetto_core::CallerKind::{kind:?}, {})",
            raw_literal(role)
        )
        .expect("writing to a String never fails");
        named
    });
    format!(".with_kind_roles(connetto_core::KindRoles::default(){named})\n")
}

/// The generated function `replica` that builds `copy`.
fn replica_function(copy: &ReplicaCopy) -> String {
    let tables = copy
        .policy_tables()
        .iter()
        .map(|(logical, physical)| format!("({}, {})", raw_literal(logical), raw_literal(physical)))
        .collect::<Vec<_>>()
        .join(", ");
    let layout = copy.shared_layout().map_or_else(String::new, |layout| {
        format!(
            "\n.with_shared_layout(connetto_core::SharedLayout::new({}, {}, {}, {}).with_overlays([{}]).with_helper_tables([{}]))",
            raw_literal(layout.sql(true, true)),
            raw_literal(layout.sql(true, false)),
            raw_literal(layout.sql(false, true)),
            raw_literal(layout.sql(false, false)),
            overlay_literals(layout),
            helper_table_literals(layout.helper_tables()),
        )
    });
    format!(
        "/// The replica a caller of every kind opens.\n\
         fn replica() -> connetto_core::ReplicaCopy {{\n\
         const TABLES: &[&str] = {};\n\
         const MARKERS: &[&str] = {};\n\
         const POLICY_TABLES: &[(&str, &str)] = &[{tables}];\n\
         const POLICY_VIEWS: &[&str] = {};\n\
         const SHARED_TABLES: &[&str] = {};\n\
         const HELPER_FUNCTIONS: &[(&str, &[&str], &[&str], &str)] = &[{}];\n\
         connetto_core::ReplicaCopy::new(\n\
             {},\n\
             POLICY_TABLES.iter().copied(),\n\
             POLICY_VIEWS.iter().copied(),\n\
         )\n\
         .with_tables(TABLES.iter().copied())\n\
         .with_markers(MARKERS.iter().map(|&marker| marker.to_owned()))\n\
         .with_shared_tables(SHARED_TABLES.iter().copied())\n\
         .with_helper_tables([{}])\n\
         .with_connection_ddl({})\n\
         .with_deferred_checks({})\n\
         .with_function_args({})\n\
         .with_insert_columns([{}])\n\
         .with_helper_functions(HELPER_FUNCTIONS.iter().map(\n\
             |&(name, parameters, columns, body)| connetto_core::HelperFunction {{\n\
                 name: name.to_owned(),\n\
                 parameters: parameters.iter().map(|&parameter| parameter.to_owned()).collect(),\n\
                 columns: columns.iter().map(|&column| column.to_owned()).collect(),\n\
                 body: body.to_owned(),\n\
             }},\n\
         )){layout}\n\
         }}\n",
        borrowed_slice(copy.tables()),
        borrowed_slice(copy.markers()),
        borrowed_slice(copy.policy_views()),
        borrowed_slice(copy.shared_tables()),
        helper_function_literals(copy),
        raw_literal(copy.replica_ddl()),
        helper_table_literals(copy.helper_tables()),
        raw_literal(copy.connection_ddl()),
        deferred_checks_expression(copy.deferred_checks()),
        copy.function_args(),
        copy.insert_column_entries()
            .iter()
            .map(|(role, table, columns)| format!(
                "({}, {}, <[&str]>::iter({}).copied())",
                raw_literal(role),
                raw_literal(table),
                borrowed_slice(columns)
            ))
            .collect::<Vec<_>>()
            .join(", "),
    )
}

/// The helper inventory as owned `(schema, name)` expressions.
fn helper_table_literals(tables: &[(String, String)]) -> String {
    tables
        .iter()
        .map(|(schema, name)| {
            format!(
                "({}.to_owned(), {}.to_owned())",
                raw_literal(schema),
                raw_literal(name)
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// `copy`'s helpers as the entries of the `HELPER_FUNCTIONS` slice literal.
fn helper_function_literals(copy: &ReplicaCopy) -> String {
    copy.helper_functions()
        .iter()
        .map(|function| {
            format!(
                "({}, {}, {}, {})",
                raw_literal(&function.name),
                borrowed_slice(&function.parameters),
                borrowed_slice(&function.columns),
                raw_literal(&function.body),
            )
        })
        .collect::<Vec<_>>()
        .join(",\n            ")
}

/// `names` as a borrowed slice literal of raw strings.
fn borrowed_slice(names: &[String]) -> String {
    let names = names
        .iter()
        .map(|name| raw_literal(name))
        .collect::<Vec<_>>()
        .join(", ");
    format!("&[{names}]")
}

/// The `bundle()` expression naming which caller settings may be unset.
fn unset_settings_expression(unset: UnsetSettings) -> String {
    let mut expression = "connetto_core::auth::UnsetSettings::ALWAYS_BOUND".to_owned();
    if unset.subjects_may_be_unset() {
        expression.push_str(".with_subjects()");
    }
    expression
}

/// The `bundle()` code that attaches the tier history a build with a tier
/// read from its exports.
fn history_call(history: &connetto_core::schema::TierHistory) -> String {
    let first = match history.first_with_tier() {
        Some(first) => format!("Some({})", major_literal(first)),
        None => "None".to_string(),
    };
    let boundaries = history
        .boundaries()
        .iter()
        .map(|boundary| {
            format!(
                "connetto_core::TierBoundary::new(\n    {},\n    {},\n)",
                major_literal(boundary.from()),
                raw_literal(boundary.sql())
            )
        })
        .collect::<Vec<_>>()
        .join(",\n        ");
    format!(
        ".with_tier_history(\n\
         connetto_core::TierHistory::new(\n\
         {},\n\
         {},\n\
         vec![\n\
         {}\n\
         ],\n\
         ),\n\
         )\n\
         .expect(\"the build step generated this history\")",
        major_literal(history.oldest()),
        first,
        boundaries
    )
}

/// The one-line code a build's `bundle()` holds for one checked major.
fn major_literal(major: connetto_core::Major) -> String {
    format!(
        "connetto_core::Major::new({major})\n    .expect(\"the build step checked the history majors\")"
    )
}

/// Wrap `text` in a Rust raw string literal, adding `#`s until the closing
/// delimiter cannot occur inside, or in an escaped one where `text` holds a
/// carriage return, which a raw string cannot.
fn raw_literal(text: &str) -> String {
    if text.contains('\r') {
        return format!("{text:?}");
    }
    let mut hashes = String::new();
    while text.contains(format!("\"{hashes}").as_str()) {
        hashes.push('#');
    }
    format!("r{hashes}\"{text}\"{hashes}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use diesel::{ExpressionMethods, QueryDsl, RunQueryDsl};

    /// The major a test bundle's schema source declares, prepended to `source`.
    fn majored(source: &str) -> String {
        format!("{} 1\n{source}", connetto_core::MAJOR_DIRECTIVE)
    }

    /// The views a translated tier's own catalogue reports after the DDL is
    /// applied on a probe holding connetto's functions and the script's
    /// helpers, the ground truth the derivation is pinned against.
    fn sqlite_views(ddl: &str, functions: &[HelperFunction<String>]) -> Vec<String> {
        let role = KindRoles::defaults().role(CallerKind::Authenticated);
        let mut probe = probe("replica", Some(role)).expect("open the probe");
        register_helper_functions(&mut probe, "replica", functions).expect("register the helpers");
        probe.batch_execute(ddl).expect("apply the translated DDL");
        sqlite_catalog::table
            .select(sqlite_catalog::name)
            .filter(sqlite_catalog::kind.eq("view"))
            .load::<String>(&mut probe)
            .expect("list the views")
    }

    /// The cap document is the four `AS RESTRICTIVE` policies per table the
    /// schema document creates, in document order, with the row-level
    /// security enabling pair only on a table the policies document leaves
    /// without it, and it reaches the registry tables connetto appends.
    #[test]
    fn cap_policies_cover_every_table_and_enable_rls_where_absent() {
        let schema = majored(
            "CREATE TABLE orders (id INT PRIMARY KEY, label TEXT); \
                              CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);",
        );
        let policies = "ALTER TABLE orders ENABLE ROW LEVEL SECURITY; \
                        CREATE POLICY orders_p ON orders FOR ALL USING (true);";
        let list = |entry: &str| {
            format!(
                "'{entry}' = ANY(string_to_array(current_setting('app.bot_list', true), ',')) \
                 OR '*' = ANY(string_to_array(current_setting('app.bot_list', true), ','))"
            )
        };
        // The deployment's tables in document order, then the five registry
        // tables connetto appends. `orders` is secured; the rest are not.
        let tables = [
            ("orders", false),
            ("notes", true),
            ("connetto_bots", true),
            ("connetto_registration_codes", true),
            ("connetto_bot_lists", true),
            ("connetto_installations", true),
            ("connetto_installation_optional_tables", true),
        ];
        let mut expected = Vec::new();
        for (table, needs_enable) in tables {
            if needs_enable {
                expected.push(format!("ALTER TABLE \"{table}\" ENABLE ROW LEVEL SECURITY"));
                expected.push(format!(
                    "CREATE POLICY \"{table}_connetto_open\" ON \"{table}\" \
                     FOR ALL USING (true) WITH CHECK (true)"
                ));
            }
            expected.push(format!(
                "CREATE POLICY \"{table}_connetto_cap_read\" ON \"{table}\" AS RESTRICTIVE \
                 FOR SELECT USING ({})",
                list(&format!("{table}:read"))
            ));
            expected.push(format!(
                "CREATE POLICY \"{table}_connetto_cap_insert\" ON \"{table}\" AS RESTRICTIVE \
                 FOR INSERT WITH CHECK ({})",
                list(&format!("{table}:insert"))
            ));
            let update = list(&format!("{table}:update"));
            expected.push(format!(
                "CREATE POLICY \"{table}_connetto_cap_update\" ON \"{table}\" AS RESTRICTIVE \
                 FOR UPDATE USING ({update}) WITH CHECK ({update})"
            ));
            expected.push(format!(
                "CREATE POLICY \"{table}_connetto_cap_delete\" ON \"{table}\" AS RESTRICTIVE \
                 FOR DELETE USING ({})",
                list(&format!("{table}:delete"))
            ));
        }
        assert_eq!(
            cap_policies(&schema, policies).expect("the documents parse"),
            expected.join(";\n")
        );
    }

    /// A table the schema document itself enables row-level security on is
    /// secured, so the cap adds no open policy for it. A `FOR ALL USING
    /// (true)` policy would admit every row alongside the table's real
    /// policy.
    #[test]
    fn a_schema_document_rls_enable_counts_as_secured() {
        let schema = majored(
            "CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT); \
                              ALTER TABLE notes ENABLE ROW LEVEL SECURITY;",
        );
        let policies = "CREATE POLICY notes_p ON notes FOR ALL USING \
                        (owner = current_setting('app.user_id', true));";
        let cap = cap_policies(&schema, policies).expect("the documents parse");
        assert!(
            !cap.contains("notes_connetto_open"),
            "the schema document enabled row-level security, so the cap adds \
             no open policy that would OR with the real one: {cap}"
        );
        assert!(
            !cap.contains("ALTER TABLE \"notes\" ENABLE ROW LEVEL SECURITY"),
            "the schema document already enabled row-level security: {cap}"
        );
    }

    /// The cap reaches the replica. The translated DDL names the
    /// `current_bot_list()` function the client registers, so a replica
    /// enforces the same rule its Postgres source holds.
    #[test]
    fn the_replica_carries_the_cap_through_the_bot_list_function() {
        let schema =
            majored("CREATE TABLE items (id INT PRIMARY KEY, owner TEXT NOT NULL, label TEXT);");
        let policies = "ALTER TABLE items ENABLE ROW LEVEL SECURITY;\n\
                        CREATE POLICY items_p ON items FOR ALL USING \
                        (owner = current_setting('app.user_id', true));";
        let bundle = translate::<String>(documents(&schema, policies)).expect("translates");
        let replica_ddl = bundle.replica().replica_ddl();
        assert!(
            replica_ddl.contains("current_bot_list"),
            "the replica DDL names the bot list function: {replica_ddl}"
        );
        // connetto adds the registry tables to the document it translates, so
        // the Postgres source and the replica DDL both carry them.
        for table in [
            "connetto_bots",
            "connetto_registration_codes",
            "connetto_bot_lists",
            "connetto_installations",
            "connetto_installation_optional_tables",
        ] {
            assert!(
                bundle
                    .schema_source()
                    .contains(&format!("CREATE TABLE {table} ")),
                "the Postgres source carries {table}: {}",
                bundle.schema_source()
            );
            assert!(
                replica_ddl.contains(table),
                "the replica DDL carries {table}"
            );
        }
    }

    /// A policy for one kind's role holds for a connection acting as that role
    /// alone, and a policy for a role outside connetto admits nobody instead
    /// of refusing the build.
    #[test]
    fn a_kind_policy_holds_for_its_role_and_an_outside_role_policy_is_left_out() {
        let schema = majored(
            "CREATE TABLE notes (id INT PRIMARY KEY, word_id INT NOT NULL, \
             owner_id TEXT NOT NULL, body TEXT);",
        );
        let policies = "ALTER TABLE notes ENABLE ROW LEVEL SECURITY; \
                        CREATE POLICY notes_signed_in ON notes FOR ALL TO authenticated \
                          USING (owner_id = current_setting('app.user_id', true)); \
                        CREATE POLICY notes_staff ON notes FOR ALL TO support_staff \
                          USING (true);";
        let roles = format!("{ROLES}\nCREATE ROLE support_staff;");
        let bundle = translate::<String>(Documents::new(&schema, policies, &roles, READER))
            .expect("a policy for a role outside connetto refuses nothing");
        for (kind, expected) in [
            (CallerKind::Authenticated, &[1][..]),
            (CallerKind::Anon, &[][..]),
            (CallerKind::BotInstallation, &[][..]),
            (CallerKind::Bot, &[][..]),
            (CallerKind::Delegated, &[][..]),
        ] {
            let mut conn = SqliteConnection::establish(":memory:").expect("open the replica");
            conn.batch_execute(bundle.replica().replica_ddl())
                .expect("apply the replica DDL");
            let exemption =
                register_replica_functions(&mut conn, "f7d8be13-2a72-5104-bd02-7a5964737a91", "*");
            let role = KindRoles::defaults().role(kind);
            connetto_core::schema::register_acting_role(&mut conn, Some(role))
                .expect("act as the kind's role");
            for (id, owner) in [
                (1, "f7d8be13-2a72-5104-bd02-7a5964737a91"),
                (2, "515e93c6-3782-59db-96be-ad5b8cf872a5"),
            ] {
                diesel::insert_into(notes::table)
                    .values((
                        notes::id.eq(id),
                        notes::word_id.eq(0),
                        notes::owner_id.eq(owner),
                        notes::body.eq("b"),
                    ))
                    .execute(&mut conn)
                    .expect("seed a row");
            }
            exemption.store(false, std::sync::atomic::Ordering::Relaxed);
            let visible: Vec<i32> = notes::table
                .select(notes::id)
                .order(notes::id)
                .load(&mut conn)
                .expect("read the view");
            assert_eq!(
                visible, expected,
                "the signed-in policy admits alice's row to the signed-in role alone, read as \
                 {kind:?}, and support_staff's policy admitting every row reaches no role"
            );
        }
    }

    /// The table standing for one no caller kind may read holds no row and
    /// declares no key, so the client counts it among the translation's own
    /// tables and not among the tables whose writes it records.
    #[test]
    fn a_table_no_kind_reads_is_a_helper_table() {
        let schema = majored(
            "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT); \
             CREATE TABLE secrets (id INT PRIMARY KEY, token TEXT NOT NULL);",
        );
        let roles = format!(
            "{ROLES}\nREVOKE ALL ON secrets \
             FROM anon, authenticated, bot_installation, bot, delegated;"
        );
        let documents = Documents::new(&schema, "", &roles, READER);
        let bundle = translate_shared::<String>(documents, &["notes"])
            .expect("a table no kind reads translates");
        let replica = bundle.replica();
        let layout = replica
            .shared_layout()
            .expect("a shared table has a layout");
        let unread = ("main".to_owned(), "secrets_rls".to_owned());
        for helpers in [replica.helper_tables(), layout.helper_tables()] {
            assert!(helpers.contains(&unread), "{helpers:?}");
            assert!(!helpers.iter().any(|(_, name)| name.starts_with("notes")));
        }
    }

    /// A statement under a role the deployment does not name reads and writes
    /// nothing over an empty table, where SQLite evaluates no gate, and fails
    /// once a row meets one.
    #[test]
    fn an_unknown_role_reads_and_writes_nothing() {
        let schema = majored(
            "CREATE TABLE notes (id INT PRIMARY KEY, word_id INT NOT NULL, \
             owner_id TEXT NOT NULL, body TEXT);",
        );
        let policies = "ALTER TABLE notes ENABLE ROW LEVEL SECURITY; \
                        CREATE POLICY notes_signed_in ON notes FOR ALL TO authenticated \
                          USING (true);";
        let bundle = translate::<String>(documents(&schema, policies)).expect("translates");
        let caller = "f7d8be13-2a72-5104-bd02-7a5964737a91";
        let mut conn = SqliteConnection::establish(":memory:").expect("open the replica");
        let exemption = register_replica_functions(&mut conn, caller, BOT_LIST_WILDCARD);
        conn.batch_execute(bundle.replica().replica_ddl())
            .expect("apply the replica DDL");
        let act_as = |conn: &mut SqliteConnection, role: &str| {
            connetto_core::schema::register_acting_role(conn, Some(role)).expect("act as the role");
        };
        let insert = |conn: &mut SqliteConnection, id: i32| {
            diesel::insert_into(notes::table)
                .values((
                    notes::id.eq(id),
                    notes::word_id.eq(0),
                    notes::owner_id.eq(caller),
                    notes::body.eq("b"),
                ))
                .execute(conn)
        };
        let read = |conn: &mut SqliteConnection| notes::table.select(notes::id).load::<i32>(conn);

        exemption.store(false, std::sync::atomic::Ordering::Relaxed);
        act_as(&mut conn, "nobody");
        assert_eq!(read(&mut conn).expect("the empty table reads"), [0; 0]);
        let updated = diesel::update(notes::table)
            .set(notes::body.eq("c"))
            .execute(&mut conn)
            .expect("the empty table updates");
        assert_eq!(updated, 0);
        let deleted = diesel::delete(notes::table)
            .execute(&mut conn)
            .expect("the empty table deletes");
        assert_eq!(deleted, 0);
        insert(&mut conn, 1).expect_err("an unknown role inserts nothing");

        let signed_in = KindRoles::defaults().role(CallerKind::Authenticated);
        act_as(&mut conn, signed_in);
        assert_eq!(read(&mut conn).expect("the table reads"), [0; 0]);
        insert(&mut conn, 1).expect("the signed-in role inserts");
        act_as(&mut conn, "nobody");
        read(&mut conn).expect_err("a stored row meets the gate");
    }

    /// A policy reading into a `jsonb` column holds on the replica.
    #[test]
    fn a_policy_reading_a_jsonb_column_holds_on_the_replica() {
        let schema = majored("CREATE TABLE docs (id INT PRIMARY KEY, body JSONB NOT NULL);");
        let policies = "ALTER TABLE docs ENABLE ROW LEVEL SECURITY; \
                        CREATE POLICY docs_owner ON docs FOR ALL \
                          USING (body->>'owner' = current_setting('app.user_id', true));";
        let bundle = translate::<String>(documents(&schema, policies))
            .expect("a jsonb column under a policy translates");
        let mut conn = SqliteConnection::establish(":memory:").expect("open the replica");
        let exemption = register_replica_functions(
            &mut conn,
            "f7d8be13-2a72-5104-bd02-7a5964737a91",
            BOT_LIST_WILDCARD,
        );
        conn.batch_execute(bundle.replica().replica_ddl())
            .expect("the replica DDL applies");
        conn.batch_execute(
            "INSERT INTO docs (id, body) VALUES \
             (1, '{\"owner\": \"f7d8be13-2a72-5104-bd02-7a5964737a91\"}'), (2, '{\"owner\": \"515e93c6-3782-59db-96be-ad5b8cf872a5\"}')",
        )
        .expect("the exempt writes land");
        exemption.store(false, std::sync::atomic::Ordering::Relaxed);
        let visible = diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(
            "(SELECT group_concat(id) FROM (SELECT id FROM docs ORDER BY id))",
        ))
        .get_result::<String>(&mut conn)
        .expect("the read of the policy view succeeds");
        assert_eq!(visible, "1", "the policy admits alice's document alone");
    }

    /// The replica records no policy violation, so a write to a policy-bearing
    /// table fires no trigger that only observes it.
    #[test]
    fn the_replica_holds_no_row_security_monitor() {
        let schema = majored("CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT NOT NULL);");
        let policies = "ALTER TABLE notes ENABLE ROW LEVEL SECURITY; \
                        CREATE POLICY notes_owner ON notes FOR ALL \
                          USING (owner = current_setting('app.user_id', true));";
        let bundle =
            translate::<String>(documents(&schema, policies)).expect("the policy translates");
        let mut conn = SqliteConnection::establish(":memory:").expect("open the replica");
        register_replica_functions(
            &mut conn,
            "f7d8be13-2a72-5104-bd02-7a5964737a91",
            BOT_LIST_WILDCARD,
        );
        conn.batch_execute(bundle.replica().replica_ddl())
            .expect("the replica DDL applies");
        let mut names = sqlite_catalog::table
            .select(sqlite_catalog::name)
            .load::<String>(&mut conn)
            .expect("list the replica's objects");
        assert!(
            names.iter().any(|name| name == "notes_rls"),
            "the policy splits the table: {names:?}"
        );
        names.retain(|name| {
            name.contains("rls_audit")
                || name.contains("_rls_monitor")
                || name.ends_with("_violations")
        });
        assert!(names.is_empty(), "{names:?}");
    }

    /// A translated trigger derives its row inside a marked run.
    #[test]
    fn the_replica_runs_a_server_derived_write() {
        let schema = majored(
            "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT); \
             CREATE TABLE note_log (id INT PRIMARY KEY); \
             CREATE FUNCTION log_note() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$ \
               BEGIN INSERT INTO note_log (id) VALUES (NEW.id); RETURN NEW; END $$; \
             ALTER FUNCTION log_note() OWNER TO trigger_owner; \
             CREATE TRIGGER notes_log AFTER INSERT ON notes \
               FOR EACH ROW EXECUTE FUNCTION log_note();",
        );
        let roles = "CREATE ROLE app_reader LOGIN;\n\
                     CREATE ROLE anon NOLOGIN;\n\
                     CREATE ROLE authenticated NOLOGIN;\n\
                     CREATE ROLE bot_installation NOLOGIN;\n\
                     CREATE ROLE bot NOLOGIN;\n\
                     CREATE ROLE delegated NOLOGIN;\n\
                     GRANT anon, authenticated, bot_installation, bot, delegated TO app_reader \
                       WITH INHERIT FALSE, SET TRUE;\n\
                     CREATE ROLE trigger_owner BYPASSRLS;\n\
                     GRANT USAGE ON SCHEMA public TO trigger_owner;\n\
                     GRANT INSERT ON note_log TO trigger_owner;\n\
                     GRANT USAGE ON SCHEMA public TO anon, authenticated, bot_installation, bot, delegated;\n\
                     GRANT SELECT, INSERT ON notes TO anon, authenticated, bot_installation, bot, delegated;\n\
                     GRANT SELECT ON note_log TO anon, authenticated, bot_installation, bot, delegated;";
        let report = translate_with_report::<String>(Documents::new(&schema, "", roles, READER))
            .expect("a derived write translates");
        assert!(
            !report.warnings.iter().any(|warning| matches!(
                warning,
                TranslationWarning::LeftToServer { name, .. } if name == "notes_log"
            )),
            "the trigger must run on the replica: {:?}",
            report.warnings
        );
        let mut conn = SqliteConnection::establish(":memory:").expect("open the replica");
        let exemption = register_replica_functions(
            &mut conn,
            "f7d8be13-2a72-5104-bd02-7a5964737a91",
            BOT_LIST_WILDCARD,
        );
        conn.batch_execute(report.bundle.replica().replica_ddl())
            .expect("the replica DDL applies");
        exemption.store(false, std::sync::atomic::Ordering::Relaxed);
        conn.batch_execute("INSERT INTO notes (id, body) VALUES (1, 'b')")
            .expect("the client's write lands");
        let derived = diesel::select(diesel::dsl::sql::<diesel::sql_types::BigInt>(
            "(SELECT count(*) FROM note_log)",
        ))
        .get_result::<i64>(&mut conn)
        .expect("the log reads");
        assert_eq!(derived, 1, "the replica writes the derived row");
    }

    /// A replica connection admitting exactly the counted width runs a
    /// translated trigger that builds a twelve-argument JSON object.
    #[test]
    fn the_counted_function_width_admits_a_wide_trigger_call() {
        let schema = majored(
            "CREATE TABLE notes (id INT PRIMARY KEY, a TEXT, b TEXT, c TEXT, d TEXT, e TEXT); \
             CREATE TABLE note_log (id INT PRIMARY KEY, body JSONB NOT NULL); \
             CREATE FUNCTION log_note() RETURNS TRIGGER LANGUAGE plpgsql SECURITY DEFINER AS $$ \
               BEGIN INSERT INTO note_log (id, body) VALUES (NEW.id, jsonb_build_object( \
                 'id', NEW.id, 'a', NEW.a, 'b', NEW.b, 'c', NEW.c, 'd', NEW.d, 'e', NEW.e)); \
               RETURN NEW; END $$; \
             ALTER FUNCTION log_note() OWNER TO trigger_owner; \
             CREATE TRIGGER notes_log AFTER INSERT ON notes \
               FOR EACH ROW EXECUTE FUNCTION log_note();",
        );
        let roles = "CREATE ROLE app_reader LOGIN;\n\
                     CREATE ROLE anon NOLOGIN;\n\
                     CREATE ROLE authenticated NOLOGIN;\n\
                     CREATE ROLE bot_installation NOLOGIN;\n\
                     CREATE ROLE bot NOLOGIN;\n\
                     CREATE ROLE delegated NOLOGIN;\n\
                     GRANT anon, authenticated, bot_installation, bot, delegated TO app_reader \
                       WITH INHERIT FALSE, SET TRUE;\n\
                     CREATE ROLE trigger_owner BYPASSRLS;\n\
                     GRANT USAGE ON SCHEMA public TO trigger_owner;\n\
                     GRANT INSERT ON note_log TO trigger_owner;\n\
                     GRANT USAGE ON SCHEMA public TO anon, authenticated, bot_installation, bot, delegated;\n\
                     GRANT SELECT, INSERT ON notes TO anon, authenticated, bot_installation, bot, delegated;\n\
                     GRANT SELECT ON note_log TO anon, authenticated, bot_installation, bot, delegated;";
        let bundle = translate::<String>(Documents::new(&schema, "", roles, READER))
            .expect("a wide derived write translates");
        let copy = bundle.replica();
        let mut conn = SqliteConnection::establish(":memory:").expect("open the replica");
        conn.set_limit(
            diesel::sqlite::SqliteLimit::FunctionArg,
            u32::try_from(copy.function_args()).expect("the width fits"),
        )
        .expect("the ceiling sets");
        let exemption = register_replica_functions(
            &mut conn,
            "f7d8be13-2a72-5104-bd02-7a5964737a91",
            BOT_LIST_WILDCARD,
        );
        conn.batch_execute(copy.replica_ddl())
            .expect("the replica DDL applies under the counted width");
        exemption.store(false, std::sync::atomic::Ordering::Relaxed);
        conn.batch_execute(
            "INSERT INTO notes (id, a, b, c, d, e) VALUES (1, 'a', 'b', 'c', 'd', 'e')",
        )
        .expect("the trigger's wide call runs under the counted width");
        let logged = diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(
            "(SELECT json_extract(body, '$.e') FROM note_log)",
        ))
        .get_result::<String>(&mut conn)
        .expect("the log reads");
        assert_eq!(logged, "e", "the trigger built the whole object");
    }

    /// The derivation and the database agree on the views over the
    /// deployment's own schema and policies.
    #[test]
    fn the_derived_views_are_the_views_sqlite_builds() {
        let options = copy_options::<String>(
            connetto_demo_deployment::READER_ROLE,
            KindRoles::defaults(),
            UnsetSettings::ALWAYS_BOUND,
        )
        .expect("the demo deployment's description holds");
        // The demo's policies read core's `team_members`.
        let core = connetto_schema_source::schema().expect("connetto-schema's core");
        let schema = format!("{core}\n{}", connetto_demo_deployment::SCHEMA_SQL);
        let roles =
            roles_beside(&core, connetto_demo_deployment::ROLES_SQL).expect("the demo roles parse");
        let translator =
            parsed_documents([&schema, connetto_demo_deployment::POLICIES_SQL, &roles])
                .expect("parse the deployment documents");
        let report = translator
            .translate_with_report(&options)
            .expect("translate the deployment");
        let ddl = statements_to_ddl(report.script.iter());
        let derived = view_names(report.script.iter());
        let built = sqlite_views(&ddl, &helper_functions(&report.script));
        assert!(!derived.is_empty(), "the deployment's policies build views");
        assert_eq!(
            derived, built,
            "the views a server derives without SQLite are the views SQLite builds"
        );
    }

    /// `raw_literal` round-trips, the emitted literal being a well-formed raw
    /// string that names the input byte for byte.
    #[test]
    fn raw_literal_round_trips_through_a_quote_and_a_hash_quote() {
        for text in [
            "plain",
            "with a \"quote\" inside",
            "with a #\" sequence",
            "with \" and #\" together",
        ] {
            let literal = raw_literal(text);
            assert!(literal.starts_with('r'), "raw literals open with r");
            let start = literal.find('"').expect("an opening quote");
            let end = literal.rfind('"').expect("a closing quote");
            assert!(end > start, "the literal has an interior");
            assert_eq!(&literal[start + 1..end], text, "the interior is the input");
        }
    }

    /// Rust refuses a bare carriage return in a raw string, and the `GLOB`
    /// set of `[:space:]` holds one.
    #[test]
    fn a_carriage_return_is_written_escaped() {
        assert_eq!(raw_literal("[^\t-\r \"]"), r#""[^\t-\r \"]""#);
    }

    /// The replica a render test bundle holds.
    fn orders_copy() -> ReplicaCopy {
        ReplicaCopy::new(
            "CREATE TABLE orders_rls (id INTEGER);",
            [("orders", "orders_rls")],
            ["orders"],
        )
    }

    /// The rendered bundle names the role each kind acts as, and one naming
    /// none renders none.
    #[test]
    fn render_names_the_role_of_each_kind() {
        let bundle = SchemaBundle::new(majored(""), "", orders_copy(), None::<&str>)
            .expect("the source declares its major");
        assert!(!render(&bundle, "").contains("with_kind_roles"));
        let rendered = render(
            &bundle.with_kind_roles(KindRoles::default().with_role(CallerKind::Bot, "robot")),
            "",
        );
        assert!(
            rendered.contains(&format!(
                ".with_role(connetto_core::CallerKind::Bot, {})",
                raw_literal("robot")
            )),
            "{rendered}"
        );
    }

    /// The rendered file names the bundle module and embeds the DDL verbatim.
    #[test]
    fn render_embeds_the_bundle_contents() {
        let bundle = SchemaBundle::new(
            majored("CREATE TABLE orders (id INT);"),
            "CREATE POLICY orders_p ON orders USING (true);",
            orders_copy(),
            None::<&str>,
        )
        .expect("the source declares major 1");
        let source = render(&bundle, "");
        assert!(source.contains("pub mod connetto_schema_bundle"));
        assert!(source.contains("pub fn bundle() -> connetto_core::SchemaBundle"));
        assert!(source.contains(&raw_literal(orders_copy().replica_ddl())));
        assert!(
            source.contains("LOCAL_TIER_DDL: Option<&str> = None"),
            "the tier is an Option even when the build has none"
        );
    }

    /// The tier const is an `Option` with a tier too, so its type does not
    /// depend on the build input.
    #[test]
    fn render_keeps_the_tier_const_an_option_with_a_tier() {
        let bundle = SchemaBundle::new(
            majored("CREATE TABLE orders (id INT);"),
            "",
            ReplicaCopy::new(
                "CREATE TABLE orders (id INTEGER);",
                [] as [(&str, &str); 0],
                [] as [&str; 0],
            ),
            None::<&str>,
        )
        .expect("the source declares major 1")
        .with_local_tier("CREATE TABLE notes (id INTEGER);");
        let source = render(&bundle, "");
        assert!(
            source.contains("LOCAL_TIER_DDL: Option<&str> = Some("),
            "the tier const stays an Option when the build has a tier"
        );
        assert!(source.contains(&raw_literal("CREATE TABLE notes (id INTEGER);")));
    }

    /// Each database's own checks reach the generated file, and a build
    /// declaring none says so.
    #[test]
    fn render_names_the_deferred_checks_of_each_database() {
        let bundle = |copy| {
            SchemaBundle::new(
                majored("CREATE TABLE orders (id INT);"),
                "",
                copy,
                Some("CREATE TABLE notes (id INTEGER);"),
            )
            .expect("the source declares major 1")
        };
        let source = render(&bundle(orders_copy()), "");
        assert!(source.contains(".with_deferred_checks(None)"), "{source}");
        assert!(
            source.contains(".with_local_tier_deferred_checks(None)"),
            "{source}"
        );
        let source = render(
            &bundle(
                orders_copy()
                    .with_deferred_checks(Some(DeferredChecks::new("SELECT 1", "SELECT 2;"))),
            )
            .with_local_tier_deferred_checks(Some(DeferredChecks::new("SELECT 3", "SELECT 4;"))),
            "",
        );
        assert!(
            source.contains(
                r#".with_deferred_checks(Some(connetto_core::DeferredChecks::new(r"SELECT 1", r"SELECT 2;")))"#
            ),
            "{source}"
        );
        assert!(
            source.contains(
                r#".with_local_tier_deferred_checks(Some(connetto_core::DeferredChecks::new(r"SELECT 3", r"SELECT 4;")))"#
            ),
            "{source}"
        );
    }

    /// The slice consts borrow, so the file an application `include!`s
    /// compiles with any number of pairs, zero included.
    #[test]
    fn render_borrows_the_slice_consts() {
        let bundle = SchemaBundle::new(
            majored("CREATE TABLE orders (id INT);"),
            "",
            orders_copy(),
            None::<&str>,
        )
        .expect("the source declares major 1");
        let source = render(&bundle, "");
        assert!(
            source.contains(
                "const POLICY_TABLES: &[(&str, &str)] = &[(r\"orders\", r\"orders_rls\")];"
            ),
            "the pairs const is a borrowed slice: {source}"
        );
        assert!(
            source.contains("const POLICY_VIEWS: &[&str] = &[r\"orders\"];"),
            "the views const is a borrowed slice: {source}"
        );
        let empty = SchemaBundle::new(
            majored("CREATE TABLE orders (id INT);"),
            "",
            ReplicaCopy::new(
                "CREATE TABLE orders (id INTEGER);",
                [] as [(&str, &str); 0],
                [] as [&str; 0],
            ),
            None::<&str>,
        )
        .expect("the source declares major 1");
        let source = render(&empty, "");
        assert!(
            source.contains("const POLICY_TABLES: &[(&str, &str)] = &[];"),
            "zero pairs still emit a borrowed slice: {source}"
        );
        assert!(
            source.contains("const POLICY_VIEWS: &[&str] = &[];"),
            "zero views still emit a borrowed slice: {source}"
        );
    }

    /// A deployment schema with a public table, a constant-policy table, an
    /// owned table, a keyed table and a table whose policy reads the owned one.
    const SHARING_SCHEMA: &str = "CREATE TABLE words (id INT PRIMARY KEY, word TEXT); \
                                  CREATE TABLE posts (id INT PRIMARY KEY, published BOOLEAN); \
                                  CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT); \
                                  CREATE TABLE papers (id INT PRIMARY KEY, viewer TEXT); \
                                  CREATE TABLE tags (id INT PRIMARY KEY, note_id INT);";

    /// The policies [`SHARING_SCHEMA`] carries.
    fn sharing_policies() -> String {
        let keys = <String as CapabilityKey>::SETTING;
        format!(
            "ALTER TABLE posts ENABLE ROW LEVEL SECURITY; \
             CREATE POLICY posts_p ON posts FOR SELECT USING (published); \
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY; \
             CREATE POLICY notes_p ON notes FOR ALL USING \
               (owner = current_setting('app.user_id', true)); \
             ALTER TABLE papers ENABLE ROW LEVEL SECURITY; \
             CREATE POLICY papers_p ON papers FOR SELECT USING \
               (viewer = ANY(string_to_array(current_setting('{keys}', true), ','))); \
             ALTER TABLE tags ENABLE ROW LEVEL SECURITY; \
             CREATE POLICY tags_p ON tags FOR SELECT USING \
               (EXISTS (SELECT 1 FROM notes n WHERE n.id = tags.note_id));"
        )
    }

    fn shared(tables: &[&str]) -> Result<Vec<String>, SchemaError> {
        shared_tables(SHARING_SCHEMA, tables)
    }

    /// A listed table comes back as the schema spells it, once.
    #[test]
    fn listed_tables_come_back_as_declared() {
        assert_eq!(
            shared(&["Words", "posts", "WORDS"]).expect("both are shareable"),
            ["words", "posts"]
        );
    }

    /// A table whose rows differ by caller, through its own policy, the keys
    /// the caller holds or a per-caller table its policy reads, is shared too
    /// (R11 B4), and translates with its policies.
    #[test]
    fn a_caller_dependent_table_is_shareable() {
        let bundle = translate_shared::<String>(
            documents(
                &format!("-- connetto:major 1\n{SHARING_SCHEMA}"),
                &sharing_policies(),
            ),
            &["notes", "papers", "tags"],
        )
        .expect("every caller-dependent table translates shared");
        assert_eq!(
            bundle.replica().shared_tables(),
            ["notes", "papers", "tags"]
        );
    }

    /// A name the synced schema does not declare is refused rather than
    /// silently shared as nothing.
    #[test]
    fn an_undeclared_table_is_refused() {
        assert!(matches!(
            shared(&["drafts"]),
            Err(SchemaError::SharedTableUndeclared { table }) if table == "drafts"
        ));
    }

    /// The replica a translation produces carries no synced reference, and
    /// it is the replica the same schema written without references produces,
    /// while the source the server enforces keeps its keys.
    #[test]
    fn the_replica_translation_drops_references_and_keeps_the_rest() {
        let with = "CREATE TABLE folders (id INT PRIMARY KEY, code TEXT UNIQUE); \
                    CREATE TABLE notes (id INT PRIMARY KEY, \
                      folder_id INT NOT NULL REFERENCES folders(id) ON DELETE CASCADE, \
                      code TEXT, label TEXT DEFAULT 'x' CHECK (label <> ''), \
                      CONSTRAINT to_code FOREIGN KEY (code) REFERENCES folders(code)); \
                    CREATE TABLE pins (id INT PRIMARY KEY, note_id INT); \
                    ALTER TABLE pins ADD CONSTRAINT to_note FOREIGN KEY (note_id) REFERENCES notes(id);";
        let without = "CREATE TABLE folders (id INT PRIMARY KEY, code TEXT UNIQUE); \
                       CREATE TABLE notes (id INT PRIMARY KEY, folder_id INT NOT NULL, \
                         code TEXT, label TEXT DEFAULT 'x' CHECK (label <> '')); \
                       CREATE TABLE pins (id INT PRIMARY KEY, note_id INT);";
        let bundle =
            translate::<String>(documents(&majored(with), "")).expect("translates with references");
        let plain = translate::<String>(documents(&majored(without), ""))
            .expect("translates without references");
        assert_eq!(
            bundle.replica().replica_ddl(),
            plain.replica().replica_ddl()
        );
        assert!(bundle.schema_source().contains("REFERENCES folders(id)"));
        assert!(bundle.schema_source().contains("REFERENCES notes(id)"));
    }

    /// A `CHECK` on a constant pattern judges rows on a connection holding
    /// none of connetto's functions.
    #[test]
    fn a_pattern_check_needs_no_registered_function() {
        let tier = translate_tier(
            "CREATE TABLE hooks (id INT PRIMARY KEY, \
               url TEXT NOT NULL CHECK (url ~ '^https://[^[:space:]/?#]+'));",
        )
        .expect("the pattern translates");
        let mut connection = SqliteConnection::establish(":memory:").expect("open SQLite");
        connection
            .batch_execute(&tier.ddl)
            .expect("the table creates");
        connection
            .batch_execute("INSERT INTO hooks (id, url) VALUES (1, 'https://example.org/wake')")
            .expect("a matching value is stored");
        for refused in ["http://example.org", "https:///wake", "https://"] {
            let error = connection
                .batch_execute(&format!(
                    "INSERT INTO hooks (id, url) VALUES (2, '{refused}')"
                ))
                .expect_err("a value the pattern refuses");
            assert!(
                error.to_string().contains("CHECK constraint failed"),
                "{refused}: {error}"
            );
        }
    }

    /// A `jsonb` column and a folded `CHECK` judge rows on a connection
    /// holding none of connetto's functions.
    #[test]
    fn a_jsonb_column_and_a_folded_check_need_no_registered_function() {
        let tier = translate_tier(
            "CREATE TABLE contacts (id INT PRIMARY KEY, \
               email TEXT NOT NULL CHECK (email = lower(email)), \
               card JSONB NOT NULL DEFAULT '{\"tags\": []}');",
        )
        .expect("the table translates");
        let mut connection = SqliteConnection::establish(":memory:").expect("open SQLite");
        connection
            .batch_execute(&tier.ddl)
            .expect("the table creates");
        connection
            .batch_execute("INSERT INTO contacts (id, email) VALUES (1, 'alice@example.org')")
            .expect("a folded address is stored");
        let error = connection
            .batch_execute("INSERT INTO contacts (id, email) VALUES (2, 'Alice@example.org')")
            .expect_err("an address that is not folded");
        assert!(
            error.to_string().contains("CHECK constraint failed"),
            "{error}"
        );
        let card = diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(
            "(SELECT card FROM contacts)",
        ))
        .get_result::<String>(&mut connection)
        .expect("the document reads");
        assert_eq!(card, "{\"tags\": []}");
    }

    /// The one replica names, for each of the five kind roles, the columns it
    /// may insert where that is not every column, a role allowed no column
    /// with an empty list, and leaves out a table a role may insert every
    /// column of.
    #[test]
    fn the_replica_names_the_columns_each_role_may_insert() {
        let roles = format!(
            "{ROLES}\nREVOKE INSERT ON stamped FROM anon, authenticated, bot_installation, bot, delegated;\n\
             GRANT INSERT (id, label) ON stamped TO authenticated, bot_installation, bot, delegated;"
        );
        let bundle = translate::<String>(Documents::new(
            "-- connetto:major 1\n\
             CREATE TABLE stamped (id INT PRIMARY KEY, label TEXT NOT NULL, \
               stamp TEXT NOT NULL DEFAULT 'fresh'); \
             CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);",
            "ALTER TABLE stamped ENABLE ROW LEVEL SECURITY; \
             CREATE POLICY stamped_open ON stamped FOR ALL USING (true) WITH CHECK (true);",
            &roles,
            READER,
        ))
        .expect("the schema translates");
        let replica = bundle.replica();
        assert_eq!(
            replica.insert_column_entries().len(),
            CallerKind::ALL.len(),
            "one entry for each role"
        );
        let kind_roles = KindRoles::default();
        for kind in CallerKind::ALL {
            let role = kind_roles.role(kind);
            let granted: &[&str] = if kind == CallerKind::Anon {
                &[]
            } else {
                &["id", "label"]
            };
            let named: Vec<(&str, &[String])> = replica.insert_columns(role).collect();
            assert_eq!(named.len(), 1, "{kind:?} names one table: {named:?}");
            assert_eq!(named[0].0, "stamped", "{kind:?}");
            assert_eq!(named[0].1, granted, "{kind:?}");
        }
    }

    /// The reader role every test deployment declares.
    const READER: &str = "app_reader";

    /// The roles document every test deployment carries, creating [`READER`]
    /// and the five kind roles it switches to, and granting the kinds every
    /// table.
    const ROLES: &str = "CREATE ROLE app_reader LOGIN;\n\
         CREATE ROLE anon NOLOGIN;\n\
         CREATE ROLE authenticated NOLOGIN;\n\
         CREATE ROLE bot_installation NOLOGIN;\n\
         CREATE ROLE bot NOLOGIN;\n\
         CREATE ROLE delegated NOLOGIN;\n\
         GRANT anon, authenticated, bot_installation, bot, delegated TO app_reader \
           WITH INHERIT FALSE, SET TRUE;\n\
         GRANT USAGE ON SCHEMA public TO anon, authenticated, bot_installation, bot, delegated;\n\
         GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public \
           TO anon, authenticated, bot_installation, bot, delegated;";

    /// `schema` and `policies` with [`ROLES`] and [`READER`].
    fn documents<'a>(schema: &'a str, policies: &'a str) -> Documents<'a> {
        Documents::new(schema, policies, ROLES, READER)
    }

    /// Both caller settings always bound, the declaration most tests build.
    const ALWAYS: UnsetSettings = UnsetSettings::ALWAYS_BOUND;

    /// No acknowledgements, so every refusing warning refuses the build.
    const UNACKNOWLEDGED: Acknowledgements = Acknowledgements::new();

    /// A table keyed on a `uuid` owner, with a public flag every caller reads.
    const UUID_OWNER_SCHEMA: &str = "-- connetto:major 1\nCREATE TABLE owned \
                                     (id INT PRIMARY KEY, owner UUID, public BOOLEAN NOT NULL);";

    /// The policy a deployment writes when it reads the user setting through
    /// `NULLIF` and casts it to the owner's type.
    const UUID_OWNER_POLICIES: &str = "ALTER TABLE owned ENABLE ROW LEVEL SECURITY; \
         CREATE POLICY owned_p ON owned FOR ALL USING \
           (public OR owner = NULLIF(current_setting('app.user_id', true), '')::uuid);";

    #[test]
    fn a_uuid_identity_that_may_be_unset_reads_as_owner_or_nobody_on_the_replica() {
        let unset = UnsetSettings::ALWAYS_BOUND;
        let bundle = translate::<String>(
            documents(UUID_OWNER_SCHEMA, UUID_OWNER_POLICIES).with_unset_settings(unset),
        )
        .expect("a policy reading the user setting through NULLIF translates");
        assert_eq!(
            bundle.unset_settings(),
            unset,
            "the bundle carries what the build declared"
        );
        for (caller, expected) in [
            (unset.absent_user(), "2"),
            ("00000000-0000-0000-0000-000000000001", "1,2"),
        ] {
            let mut conn = SqliteConnection::establish(":memory:").expect("open the replica");
            let exemption = register_replica_functions(&mut conn, caller, BOT_LIST_WILDCARD);
            conn.batch_execute(bundle.replica().replica_ddl())
                .expect("the replica DDL applies");
            conn.batch_execute(
                "INSERT INTO owned (id, owner, public) VALUES \
                 (1, X'00000000000000000000000000000001', 0), (2, NULL, 1)",
            )
            .expect("the exempt writes land");
            exemption.store(false, std::sync::atomic::Ordering::Relaxed);
            let visible = diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(
                "(SELECT group_concat(id) FROM (SELECT id FROM owned ORDER BY id))",
            ))
            .get_result::<String>(&mut conn)
            .expect("the read of the policy view succeeds");
            assert_eq!(visible, expected, "the caller {caller:?}");
        }
    }

    /// A table each of whose rows one of connetto-schema's settings opens,
    /// beside an owned row and a public one.
    const SCHEMA_SETTINGS_SCHEMA: &str = "-- connetto:major 1\n\
         CREATE TABLE opened (id INT PRIMARY KEY, owner UUID, public BOOLEAN NOT NULL, \
           installation_namespace_id UUID, installation_id UUID, app_namespace_id UUID, \
           app_id UUID, link_namespace_id UUID, link_id UUID, email TEXT);\n\
         CREATE FUNCTION acting_installation(OUT namespace_id UUID, OUT id UUID) RETURNS RECORD \
         LANGUAGE plpgsql STABLE AS $$\n\
         BEGIN\n\
           namespace_id := NULLIF(current_setting('app.installation_namespace_id', true), '')::UUID;\n\
           id := NULLIF(current_setting('app.installation_id', true), '')::UUID;\n\
           IF (namespace_id IS NULL) <> (id IS NULL) THEN\n\
             RAISE EXCEPTION 'incomplete installation identity' USING ERRCODE = '22023';\n\
           END IF;\n\
         END\n\
         $$;\n\
         REVOKE EXECUTE ON FUNCTION acting_installation() FROM PUBLIC;\n\
         CREATE FUNCTION acting_installation_id() RETURNS UUID \
         LANGUAGE sql STABLE SECURITY DEFINER AS $$\n\
           SELECT id FROM acting_installation()\n\
         $$;\n\
         CREATE FUNCTION acting_installation_namespace_id() RETURNS UUID \
         LANGUAGE sql STABLE SECURITY DEFINER AS $$\n\
           SELECT CASE WHEN id IS NOT NULL THEN namespace_id END FROM acting_installation()\n\
         $$;\n\
         ALTER FUNCTION acting_installation() OWNER TO app_reader;\n\
         ALTER FUNCTION acting_installation_id() OWNER TO app_reader;\n\
         ALTER FUNCTION acting_installation_namespace_id() OWNER TO app_reader;\n\
         CREATE FUNCTION link_ids() RETURNS TABLE (namespace_id UUID, id UUID) \
         LANGUAGE sql STABLE AS $$\n\
           SELECT link.namespace_id, link.id FROM jsonb_to_recordset(\
             NULLIF(current_setting('app.link_ids', true), '')::jsonb) AS link (namespace_id uuid, id uuid)\n\
         $$;";

    /// connetto-schema's reads of each setting it declares beside connetto's
    /// own, each through `NULLIF`, as its policies read them.
    const SCHEMA_SETTINGS_POLICIES: &str = "ALTER TABLE opened ENABLE ROW LEVEL SECURITY; \
         CREATE POLICY opened_p ON opened FOR ALL USING (public \
           OR owner = NULLIF(current_setting('app.user_id', true), '')::uuid \
           OR (installation_namespace_id = (SELECT acting_installation_namespace_id()) \
             AND installation_id = (SELECT acting_installation_id())) \
           OR (app_namespace_id = NULLIF(current_setting('app.app_namespace_id', true), '')::uuid \
             AND app_id = NULLIF(current_setting('app.app_id', true), '')::uuid) \
           OR (link_namespace_id, link_id) IN (SELECT * FROM link_ids()) \
           OR email = NULLIF(current_setting('app.verified_email', true), ''));";

    /// A deployment reading every setting connetto-schema reads translates
    /// for every kind, and a replica binding none of the settings connetto
    /// does not bind yet opens only the caller's own row and the public one.
    #[test]
    fn connetto_schema_settings_translate_and_read_as_unset_on_the_replica() {
        let unset = UnsetSettings::ALWAYS_BOUND.with_subjects();
        let bundle = translate::<String>(
            documents(SCHEMA_SETTINGS_SCHEMA, SCHEMA_SETTINGS_POLICIES).with_unset_settings(unset),
        )
        .expect("every setting connetto-schema reads is declared");
        let mut conn = SqliteConnection::establish(":memory:").expect("open the replica");
        let exemption = register_replica_functions(
            &mut conn,
            "00000000-0000-0000-0000-000000000001",
            BOT_LIST_WILDCARD,
        );
        conn.batch_execute(bundle.replica().replica_ddl())
            .expect("the replica DDL applies");
        conn.batch_execute(
            "INSERT INTO opened (id, owner, public, installation_namespace_id, installation_id, \
               app_namespace_id, app_id, link_namespace_id, link_id, email) VALUES \
             (1, X'00000000000000000000000000000001', 0, NULL, NULL, NULL, NULL, NULL, NULL, NULL), \
             (2, NULL, 1, NULL, NULL, NULL, NULL, NULL, NULL, NULL), \
             (3, NULL, 0, X'00000000000000000000000000000002', X'00000000000000000000000000000003', \
               NULL, NULL, NULL, NULL, NULL), \
             (4, NULL, 0, NULL, NULL, X'00000000000000000000000000000004', \
               X'00000000000000000000000000000005', NULL, NULL, NULL), \
             (5, NULL, 0, NULL, NULL, NULL, NULL, X'00000000000000000000000000000006', \
               X'00000000000000000000000000000007', NULL), \
             (6, NULL, 0, NULL, NULL, NULL, NULL, NULL, NULL, '')",
        )
        .expect("the exempt writes land");
        exemption.store(false, std::sync::atomic::Ordering::Relaxed);
        let visible = diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(
            "(SELECT group_concat(id) FROM (SELECT id FROM opened ORDER BY id))",
        ))
        .get_result::<String>(&mut conn)
        .expect("the read of the policy view succeeds");
        assert_eq!(visible, "1,2");
    }

    /// The source documents a build step reads, the schema source declaring
    /// `major`, written under `dir`: the schema, policies and roles documents,
    /// then the tier source. The last result is the DDL the same tier source
    /// translates to now.
    fn emit_inputs(
        dir: &std::path::Path,
        major: u32,
    ) -> ([std::path::PathBuf; 3], std::path::PathBuf, String) {
        let schema = dir.join("schema.sql");
        let policies = dir.join("policies.sql");
        let roles = dir.join("roles.sql");
        let tier = dir.join("tier.sql");
        let schema_sql = format!(
            "{} {major}\nCREATE TABLE orders (id INT PRIMARY KEY, label TEXT);",
            connetto_core::MAJOR_DIRECTIVE
        );
        let policies_sql = "ALTER TABLE orders ENABLE ROW LEVEL SECURITY; \
                            CREATE POLICY orders_p ON orders FOR ALL USING (true);";
        let tier_sql = "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);";
        std::fs::write(&schema, schema_sql).expect("the schema source writes");
        std::fs::write(&policies, policies_sql).expect("the policies source writes");
        std::fs::write(&roles, ROLES).expect("the roles source writes");
        std::fs::write(&tier, tier_sql).expect("the tier source writes");
        (
            [schema, policies, roles],
            tier,
            translate_tier(tier_sql).expect("the tier translates").ddl,
        )
    }

    /// The source paths [`emit_inputs`] wrote, borrowed for [`emit_to`].
    fn paths(sources: &[std::path::PathBuf; 3]) -> [&std::path::Path; 3] {
        sources.each_ref().map(std::path::PathBuf::as_path)
    }

    /// A build without a tier writes the bundle file and attaches no
    /// history to it.
    #[test]
    fn emit_without_a_tier_attaches_no_history() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, _, _) = emit_inputs(dir.path(), 1);
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            None,
            &[],
            &out,
        )
        .expect("emits");
        let rendered =
            std::fs::read_to_string(out.join("connetto-translate.rs")).expect("the bundle file");
        assert!(
            rendered.contains("LOCAL_TIER_DDL: Option<&str> = None"),
            "a build without a tier has no tier const: {rendered}"
        );
        assert!(
            !rendered.contains("with_tier_history"),
            "a build without a tier attaches no history: {rendered}"
        );
        assert!(
            out.join("connetto-cap-policies.sql").exists(),
            "the cap document lands beside the bundle file"
        );
    }

    /// A build whose policy calls a SQL helper renders that helper into the
    /// bundle file, so the generated `bundle()` carries what a device
    /// registers before it runs the DDL calling it.
    #[test]
    fn emit_renders_the_helpers_the_replica_calls() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let schema = dir.path().join("schema.sql");
        let policies = dir.path().join("policies.sql");
        let roles = dir.path().join("roles.sql");
        let schema_sql = majored(
            "CREATE TABLE public_ids (id INT PRIMARY KEY);\n\
             CREATE TABLE docs (id INT PRIMARY KEY, label TEXT);",
        );
        let policies_sql = "CREATE FUNCTION is_public(p_id INT) RETURNS BOOLEAN LANGUAGE sql STABLE \
                              AS $$ SELECT EXISTS (SELECT 1 FROM public_ids WHERE id = p_id) $$;\n\
                            ALTER TABLE docs ENABLE ROW LEVEL SECURITY;\n\
                            CREATE POLICY docs_public ON docs USING (is_public(id));";
        std::fs::write(&schema, &schema_sql).expect("the schema source writes");
        std::fs::write(&policies, policies_sql).expect("the policies source writes");
        std::fs::write(&roles, ROLES).expect("the roles source writes");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        emit_to::<String>(
            [schema.as_path(), policies.as_path(), roles.as_path()],
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            None,
            &[],
            &out,
        )
        .expect("emits");
        let bundle = translate::<String>(Documents::new(&schema_sql, policies_sql, ROLES, READER))
            .expect("translates");
        let helpers = bundle.replica().helper_functions();
        assert!(
            helpers.iter().any(|helper| helper.name == "is_public"),
            "the copy carries the helper the policy calls: {helpers:?}"
        );
        assert!(
            helpers
                .iter()
                .any(|helper| helper.body.contains("public_ids")),
            "a helper answers from the table it reads: {helpers:?}"
        );
        let rendered =
            std::fs::read_to_string(out.join("connetto-translate.rs")).expect("the bundle file");
        for helper in helpers {
            let entry = format!(
                "({}, {}, {}, {})",
                raw_literal(&helper.name),
                borrowed_slice(&helper.parameters),
                borrowed_slice(&helper.columns),
                raw_literal(&helper.body),
            );
            assert!(
                rendered.contains(&entry),
                "the bundle file carries {}: {rendered}",
                helper.name
            );
        }
        assert!(
            rendered.contains(".with_helper_functions(HELPER_FUNCTIONS"),
            "the generated copy attaches them: {rendered}"
        );
    }

    /// A build whose history holds a fresh export for its major attaches
    /// the history to the bundle it renders.
    #[test]
    fn emit_with_a_fresh_history_attaches_it() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, tier, tier_ddl) = emit_inputs(dir.path(), 1);
        let history = dir.path().join("tier_history");
        std::fs::create_dir_all(&history).expect("the history directory writes");
        std::fs::write(history.join("1.sql"), tier_ddl).expect("the current export writes");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        let source = TierSource::new(&tier, &history);
        emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            Some(&source),
            &[],
            &out,
        )
        .expect("emits with the history");
        let rendered =
            std::fs::read_to_string(out.join("connetto-translate.rs")).expect("the bundle file");
        assert!(
            rendered.contains("LOCAL_TIER_DDL: Option<&str> = Some("),
            "a build with a tier carries its tier: {rendered}"
        );
        assert!(
            rendered.contains(".with_tier_history("),
            "the bundle attaches the history: {rendered}"
        );
        assert!(rendered.contains("connetto_core::TierHistory::new("));
        assert!(rendered.contains("connetto_core::Major::new(1)"));
        assert!(rendered.contains("the build step generated this history"));
    }

    #[test]
    fn emit_carries_local_tier_helper_table_inventory() {
        let directory = tempfile::tempdir().expect("scratch directory");
        let (sources, tier, _) = emit_inputs(directory.path(), 1);
        let source_sql = "CREATE TABLE notes (id INT PRIMARY KEY, body TEXT NOT NULL);
            CREATE FUNCTION stamp_note() RETURNS TRIGGER LANGUAGE plpgsql AS $$
            BEGIN NEW.body := 'stamped'; RETURN NEW; END $$;
            CREATE TRIGGER notes_stamp BEFORE INSERT OR UPDATE ON notes
            FOR EACH ROW EXECUTE FUNCTION stamp_note();";
        std::fs::write(&tier, source_sql).expect("write local source");
        let history = directory.path().join("tier_history");
        std::fs::create_dir_all(&history).expect("create history");
        std::fs::write(
            history.join("1.sql"),
            translate_tier(source_sql)
                .expect("translate local source")
                .ddl,
        )
        .expect("write local history");
        let output = directory.path().join("out");
        std::fs::create_dir_all(&output).expect("create output");
        emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            Some(&TierSource::new(&tier, &history)),
            &[],
            &output,
        )
        .expect("emit local inventory");
        let manifest = parsed_documents([source_sql])
            .expect("parse local source")
            .translation_manifest(&options())
            .expect("inventory local helpers");
        let helpers = helper_tables(manifest.helpers, "main")
            .map(|(schema, name)| {
                (
                    if schema == "main" {
                        "connetto_local".to_owned()
                    } else {
                        schema
                    },
                    name,
                )
            })
            .collect::<Vec<_>>();
        assert_ne!(helpers, []);
        let generated = std::fs::read_to_string(output.join("connetto-translate.rs"))
            .expect("read generated bundle");
        assert!(generated.contains(&helper_table_literals(&helpers)));
    }

    /// A tier whose history directory is absent refuses the build.
    #[test]
    fn emit_refuses_a_missing_history_directory() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, tier, _) = emit_inputs(dir.path(), 1);
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        let source = TierSource::new(&tier, dir.path().join("absent"));
        let err = emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            Some(&source),
            &[],
            &out,
        )
        .expect_err("an absent history directory refuses");
        match err {
            SchemaError::MissingHistoryDir { dir: reported } => {
                assert_eq!(reported, dir.path().join("absent"));
            }
            other => panic!("the absent directory must refuse, got {other}"),
        }
    }

    /// A current export the translation no longer computes refuses the
    /// build as stale.
    #[test]
    fn emit_refuses_a_stale_current_export() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, tier, _) = emit_inputs(dir.path(), 1);
        let history = dir.path().join("tier_history");
        std::fs::create_dir_all(&history).expect("the history directory writes");
        std::fs::write(
            history.join("1.sql"),
            "an export the sources no longer compute",
        )
        .expect("the stale export writes");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        let source = TierSource::new(&tier, &history);
        let err = emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            Some(&source),
            &[],
            &out,
        )
        .expect_err("a stale export refuses");
        match err {
            SchemaError::StaleExport { major, path, .. } => {
                assert_eq!(major, 1);
                assert_eq!(path, history.join("1.sql"));
            }
            other => panic!("a stale export must refuse, got {other}"),
        }
    }

    /// A history without the build's own major refuses the build.
    #[test]
    fn emit_refuses_a_missing_current_export() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, tier, _) = emit_inputs(dir.path(), 1);
        let history = dir.path().join("tier_history");
        std::fs::create_dir_all(&history).expect("the history directory writes");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        let source = TierSource::new(&tier, &history);
        let err = emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            Some(&source),
            &[],
            &out,
        )
        .expect_err("a missing export refuses");
        match err {
            SchemaError::MissingExport { major, path, .. } => {
                assert_eq!(major, 1);
                assert_eq!(path, history.join("1.sql"));
            }
            other => panic!("a missing export must refuse, got {other}"),
        }
    }

    /// A history that skips a major between its lowest export and the
    /// build's major refuses the build.
    #[test]
    fn emit_refuses_a_gap_between_exports() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, tier, tier_ddl) = emit_inputs(dir.path(), 3);
        let history = dir.path().join("tier_history");
        std::fs::create_dir_all(&history).expect("the history directory writes");
        std::fs::write(history.join("1.sql"), tier_ddl.clone()).expect("the first export writes");
        std::fs::write(history.join("3.sql"), tier_ddl).expect("the current export writes");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        let source = TierSource::new(&tier, &history);
        let err = emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            Some(&source),
            &[],
            &out,
        )
        .expect_err("a gap refuses");
        match err {
            SchemaError::HistoryGap { dir, missing, .. } => {
                assert_eq!(dir, history);
                assert_eq!(missing, 2);
            }
            other => panic!("a gap must refuse, got {other}"),
        }
    }

    /// The export command writes the current major's export and leaves
    /// the history's older exports untouched.
    #[test]
    fn export_tier_writes_the_current_major_and_keeps_the_older_ones() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let ([schema, ..], tier, tier_ddl) = emit_inputs(dir.path(), 2);
        let history = dir.path().join("tier_history");
        std::fs::create_dir_all(&history).expect("the history directory writes");
        std::fs::write(
            history.join("1.sql"),
            "an export the command never rewrites",
        )
        .expect("the older export writes");
        let outcome =
            export_tier(&schema, &tier, &history, false).expect("writes the current export");
        assert_eq!(outcome.path, history.join("2.sql"));
        assert_eq!(
            std::fs::read_to_string(&outcome.path).expect("the export"),
            tier_ddl
        );
        assert_eq!(
            std::fs::read_to_string(history.join("1.sql")).expect("the older export"),
            "an export the command never rewrites"
        );
    }

    /// The check mode writes nothing and reports the export it would
    /// write or refresh.
    #[test]
    fn export_tier_check_mode_reports_a_missing_or_stale_export() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let ([schema, ..], tier, tier_ddl) = emit_inputs(dir.path(), 1);
        let history = dir.path().join("tier_history");
        std::fs::create_dir_all(&history).expect("the history directory writes");
        std::fs::write(history.join("1.sql"), tier_ddl).expect("the export writes");
        let fresh =
            export_tier(&schema, &tier, &history, true).expect("a fresh export checks clean");
        assert_eq!(fresh.path, history.join("1.sql"));
        std::fs::write(history.join("1.sql"), "a drifted export").expect("the drift writes");
        let err = export_tier(&schema, &tier, &history, true)
            .expect_err("a drifted export fails the check");
        match err {
            SchemaError::StaleExport { major, .. } => assert_eq!(major, 1),
            other => panic!("a drifted export must fail the check, got {other}"),
        }
        std::fs::remove_file(history.join("1.sql")).expect("the export deletes");
        let err = export_tier(&schema, &tier, &history, true)
            .expect_err("a missing export fails the check");
        match err {
            SchemaError::MissingExport { major, .. } => assert_eq!(major, 1),
            other => panic!("a missing export must fail the check, got {other}"),
        }
        assert!(
            !history.join("1.sql").exists(),
            "the check mode never writes"
        );
    }

    /// An export whose schema source carries no major directive refuses with
    /// the major error.
    #[test]
    fn export_tier_refuses_a_schema_without_the_major_directive() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let schema = dir.path().join("schema.sql");
        let tier = dir.path().join("tier.sql");
        std::fs::write(&schema, "CREATE TABLE orders (id INT);").expect("the source writes");
        std::fs::write(&tier, "CREATE TABLE notes (id INT);").expect("the source writes");
        let err = export_tier(&schema, &tier, &dir.path().join("tier_history"), false)
            .expect_err("a source without the directive refuses");
        assert!(matches!(
            err,
            SchemaError::Major(connetto_core::MajorError::Missing)
        ));
    }

    /// An export whose tier source is missing, unparseable or refused by the
    /// translation refuses with the matching error.
    #[test]
    fn export_tier_refuses_a_missing_or_untranslatable_tier_source() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let schema = dir.path().join("schema.sql");
        let tier = dir.path().join("tier.sql");
        std::fs::write(&schema, majored("CREATE TABLE orders (id INT);"))
            .expect("the schema source writes");
        let history = dir.path().join("tier_history");
        let err =
            export_tier(&schema, &tier, &history, false).expect_err("a missing source refuses");
        assert!(matches!(err, SchemaError::Io(_)));
        std::fs::write(&tier, "not a Postgres document").expect("the source writes");
        let err = export_tier(&schema, &tier, &history, false)
            .expect_err("an unparseable source refuses");
        assert!(matches!(err, SchemaError::Translate(_)));
        std::fs::write(
            &tier,
            "CREATE TABLE notes (id INT PRIMARY KEY); \
             ALTER TABLE notes ENABLE ROW LEVEL SECURITY; \
             ALTER TABLE notes RENAME TO notes_v2;",
        )
        .expect("the source writes");
        let err = export_tier(&schema, &tier, &history, false)
            .expect_err("a refused translation refuses the export");
        assert!(matches!(err, SchemaError::Translate(_)));
    }
    /// An export whose tier declares a column twice refuses with the
    /// translation error, before it writes anything.
    #[test]
    fn export_tier_refuses_a_tier_that_declares_a_column_twice() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let schema = dir.path().join("schema.sql");
        let tier = dir.path().join("tier.sql");
        std::fs::write(&schema, majored("CREATE TABLE orders (id INT);"))
            .expect("the schema source writes");
        std::fs::write(&tier, "CREATE TABLE notes (id INT PRIMARY KEY, id INT);")
            .expect("the tier source writes");
        let err = export_tier(&schema, &tier, &dir.path().join("tier_history"), false)
            .expect_err("the duplicated column refuses the export");
        assert!(matches!(
            err,
            SchemaError::Translate(detail) if detail.contains("`id` already exists")
        ));
        assert!(
            !dir.path().join("tier_history").exists(),
            "the refusal writes nothing"
        );
    }

    /// An export whose history holds a directory where the export should be
    /// reports the read error, not a missing or stale export.
    #[test]
    fn export_tier_reports_a_read_error_when_the_export_is_a_directory() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let schema = dir.path().join("schema.sql");
        let tier = dir.path().join("tier.sql");
        std::fs::write(&schema, majored("CREATE TABLE orders (id INT);"))
            .expect("the schema source writes");
        std::fs::write(&tier, "CREATE TABLE notes (id INT);").expect("the tier source writes");
        let history = dir.path().join("tier_history");
        std::fs::create_dir_all(history.join("1.sql")).expect("the directory writes");
        let err = export_tier(&schema, &tier, &history, false)
            .expect_err("a directory where the export should be refuses");
        assert!(matches!(err, SchemaError::Io(_)));
    }

    /// Each document that does not parse refuses the translation, whichever
    /// step reads it first.
    #[test]
    fn a_document_that_does_not_parse_is_refused() {
        let schema = majored("CREATE TABLE notes (id INT PRIMARY KEY);");
        let broken = "not a Postgres document";
        for documents in [
            Documents::new(&schema, broken, ROLES, READER),
            Documents::new(&schema, "", broken, READER),
            Documents::new(&schema, "", broken, READER).with_core("CREATE TABLE core (id INT)"),
        ] {
            assert!(matches!(
                translate::<String>(documents),
                Err(SchemaError::Translate(_))
            ));
        }
    }

    /// A core whose last statement ends without a semicolon stays apart from
    /// the deployment's first.
    #[test]
    fn a_core_without_a_closing_semicolon_translates() {
        let schema = majored("CREATE TABLE notes (id INT PRIMARY KEY);");
        let bundle = translate::<String>(
            documents(&schema, "").with_core("CREATE TABLE core (id INT PRIMARY KEY)"),
        )
        .expect("the documents translate");
        let tables = bundle.replica().tables();
        for name in ["core", "notes"] {
            assert!(tables.iter().any(|table| table == name), "{tables:?}");
        }
    }

    /// A temporary table translates in place and cannot be shared.
    #[test]
    fn a_table_the_shared_store_cannot_hold_is_refused() {
        let schema = majored("CREATE TEMPORARY TABLE scratch (id INT PRIMARY KEY);");
        translate::<String>(documents(&schema, "")).expect("the table translates unshared");
        assert!(matches!(
            translate_shared::<String>(documents(&schema, ""), &["scratch"]),
            Err(SchemaError::Translate(_))
        ));
    }

    /// An export whose history directory cannot be created reports the
    /// error.
    #[test]
    fn export_tier_reports_a_write_error_when_the_history_cannot_be_created() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let schema = dir.path().join("schema.sql");
        let tier = dir.path().join("tier.sql");
        std::fs::write(&schema, majored("CREATE TABLE orders (id INT);"))
            .expect("the schema source writes");
        std::fs::write(&tier, "CREATE TABLE notes (id INT);").expect("the tier source writes");
        let blocker = dir.path().join("blocker");
        std::fs::write(&blocker, "a file in the way").expect("the blocker writes");
        let err = export_tier(&schema, &tier, &blocker.join("history"), false)
            .expect_err("a history that cannot be created refuses");
        assert!(matches!(err, SchemaError::Io(_)));
    }

    /// A build whose tier source is missing or does not translate refuses
    /// before it writes its bundle.
    #[test]
    fn emit_refuses_a_tier_source_that_is_missing_or_untranslatable() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, tier, _) = emit_inputs(dir.path(), 1);
        let history = dir.path().join("tier_history");
        std::fs::create_dir_all(&history).expect("the history directory writes");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        let source = TierSource::new(&tier, &history);
        std::fs::remove_file(&tier).expect("the source deletes");
        let err = emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            Some(&source),
            &[],
            &out,
        )
        .expect_err("a missing tier source refuses");
        assert!(matches!(err, SchemaError::Io(_)));
        std::fs::write(&tier, "not a Postgres document").expect("the source writes");
        let err = emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            Some(&source),
            &[],
            &out,
        )
        .expect_err("an untranslatable tier source refuses");
        assert!(matches!(err, SchemaError::Translate(_)));
    }

    /// A share key bound to the identity's own setting refuses the
    /// deployment description, and with it every translation built on it.
    #[test]
    fn a_share_key_on_the_identity_setting_refuses_the_description() {
        #[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
        struct OnIdentity(String);
        impl std::fmt::Display for OnIdentity {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl CapabilityKey for OnIdentity {
            const SETTING: &'static str = connetto_core::auth::DEFAULT_USER_SETTING;
        }

        assert!(matches!(
            deployment::<OnIdentity>(READER, KindRoles::defaults(), ALWAYS),
            Err(SchemaError::Deployment(_))
        ));
        assert!(matches!(
            query_options::<OnIdentity>(READER, KindRoles::defaults(), ALWAYS),
            Err(SchemaError::Deployment(_))
        ));
        assert!(matches!(
            translate::<OnIdentity>(documents(&majored("CREATE TABLE t (id INT);"), "")),
            Err(SchemaError::Deployment(_))
        ));
    }

    /// A build whose roles document is missing, or never creates the reader
    /// role, refuses before it writes its bundle.
    #[test]
    fn emit_refuses_a_roles_document_that_is_missing_or_lacks_the_reader() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, _, _) = emit_inputs(dir.path(), 1);
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        std::fs::write(&sources[2], "CREATE ROLE someone_else LOGIN;").expect("the roles write");
        let err = emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            None,
            &[],
            &out,
        )
        .expect_err("a roles document without the reader refuses");
        assert!(err.to_string().contains(READER), "{err}");
        std::fs::remove_file(&sources[2]).expect("the roles source deletes");
        let err = emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            None,
            &[],
            &out,
        )
        .expect_err("a missing roles document refuses");
        assert!(matches!(err, SchemaError::Io(_)));
    }

    /// A build whose history directory it cannot read refuses with the
    /// error, not a missing directory.
    #[test]
    #[cfg(unix)]
    fn emit_refuses_a_history_directory_it_cannot_read() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, tier, _) = emit_inputs(dir.path(), 1);
        let history = dir.path().join("tier_history");
        std::fs::create_dir_all(&history).expect("the history directory writes");
        std::fs::set_permissions(
            &history,
            std::os::unix::fs::PermissionsExt::from_mode(0o000),
        )
        .expect("the permissions apply");
        let source = TierSource::new(&tier, &history);
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        let result = emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            Some(&source),
            &[],
            &out,
        );
        std::fs::set_permissions(
            &history,
            std::os::unix::fs::PermissionsExt::from_mode(0o755),
        )
        .expect("the permissions apply");
        let err = result.expect_err("a history it cannot read refuses");
        assert!(matches!(err, SchemaError::Io(_)));
    }

    /// The entry point refuses outside a build script, where `OUT_DIR` is
    /// unset.
    #[test]
    fn emit_refuses_outside_a_build_script() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, _, _) = emit_inputs(dir.path(), 1);
        assert!(
            std::env::var("OUT_DIR").is_err(),
            "cargo leaves OUT_DIR unset for tests"
        );
        let err = emit::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            None,
            &[],
        )
        .expect_err("without OUT_DIR the entry point refuses");
        assert!(matches!(err, SchemaError::MissingOutDir));
    }

    /// An output path a directory already occupies refuses the write.
    #[test]
    fn emit_to_refuses_an_output_file_that_is_a_directory() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, _, _) = emit_inputs(dir.path(), 1);
        let out = dir.path().join("out");
        std::fs::create_dir_all(out.join("connetto-cap-policies.sql"))
            .expect("the blocking directory writes");
        let err = emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            None,
            &[],
            &out,
        )
        .expect_err("a directory where the cap file should be refuses");
        assert!(matches!(err, SchemaError::Io(_)));
        let out = dir.path().join("out2");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        std::fs::create_dir_all(out.join("connetto-translate.rs"))
            .expect("the blocking directory writes");
        let err = emit_to::<String>(
            paths(&sources),
            "",
            READER,
            KindRoles::defaults(),
            ALWAYS,
            &UNACKNOWLEDGED,
            None,
            &[],
            &out,
        )
        .expect_err("a directory where the bundle file should be refuses");
        assert!(matches!(err, SchemaError::Io(_)));
    }

    /// A downgraded column refuses the build until the deployment
    /// acknowledges that column, and an acknowledgement of a place holding no
    /// warning refuses it too.
    #[test]
    fn emit_refuses_a_downgrade_until_its_place_is_acknowledged() {
        let dir = tempfile::tempdir().expect("a scratch directory");
        let (sources, _, _) = emit_inputs(dir.path(), 1);
        std::fs::write(
            &sources[0],
            majored("CREATE TABLE orders (id INT PRIMARY KEY, currency CHAR(3));"),
        )
        .expect("the schema source writes");
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).expect("the output directory writes");
        let emitted = |acknowledged: &Acknowledgements| {
            emit_to::<String>(
                paths(&sources),
                "",
                READER,
                KindRoles::defaults(),
                ALWAYS,
                acknowledged,
                None,
                &[],
                &out,
            )
        };
        let Err(SchemaError::Unacknowledged(refused)) = emitted(&UNACKNOWLEDGED) else {
            panic!("an unacknowledged downgrade refuses the build");
        };
        assert!(
            matches!(
                refused.unacknowledged.as_slice(),
                [TranslationWarning::LossyDowngrade {
                    location: pg2sqlite::warnings::DowngradeLocation::Column { table, column },
                    ..
                }] if table == "orders" && column == "currency"
            ),
            "the column downgrade alone refuses: {refused}"
        );
        let currency = Acknowledgements::new().with(
            WarningPlace::column("orders", "currency"),
            "currency codes are always three letters",
        );
        emitted(&currency).expect("the acknowledged downgrade builds");
        let Err(SchemaError::Unacknowledged(refused)) =
            emitted(&currency.with(WarningPlace::table("orders"), "nothing to acknowledge"))
        else {
            panic!("an acknowledgement holding no warning refuses the build");
        };
        assert_eq!(refused.unacknowledged, []);
        assert_eq!(refused.unfulfilled, [WarningPlace::table("orders")]);
    }

    /// The rendered bundle attaches the tier history the build read, its
    /// boundaries included.
    #[test]
    fn render_attaches_the_tier_history_with_its_boundaries() {
        let bundle = SchemaBundle::new(
            format!(
                "{} 2\nCREATE TABLE orders (id INT);",
                connetto_core::MAJOR_DIRECTIVE
            ),
            "",
            orders_copy(),
            None::<&str>,
        )
        .expect("the source declares major 2")
        .with_local_tier("CREATE TABLE notes (id INTEGER);")
        .with_tier_history(connetto_core::TierHistory::new(
            connetto_core::Major::new(1).expect("major 1"),
            Some(connetto_core::Major::new(2).expect("major 2")),
            vec![connetto_core::TierBoundary::new(
                connetto_core::Major::new(1).expect("major 1"),
                "ALTER TABLE notes ADD COLUMN body TEXT;",
            )],
        ))
        .expect("the history reaches the build's major");
        let source = render(&bundle, "");
        assert!(source.contains("connetto_core::TierHistory::new("));
        assert!(source.contains("connetto_core::TierBoundary::new("));
        assert!(source.contains("connetto_core::Major::new(1)"));
        assert!(source.contains("connetto_core::Major::new(2)"));
        assert!(source.contains(r#"r"ALTER TABLE notes ADD COLUMN body TEXT;""#));
    }

    /// A history whose builds carry no tier before the build's own renders
    /// the first tier as `None`, the same gap the history it names carries.
    #[test]
    fn render_marks_a_history_without_a_earlier_tier() {
        let bundle = SchemaBundle::new(
            majored("CREATE TABLE orders (id INT);"),
            "",
            orders_copy(),
            None::<&str>,
        )
        .expect("the source declares major 1")
        .with_local_tier("CREATE TABLE notes (id INTEGER);")
        .with_tier_history(connetto_core::TierHistory::new(
            connetto_core::Major::new(1).expect("major 1"),
            None,
            Vec::new(),
        ))
        .expect("the history reaches the build's major");
        let source = render(&bundle, "");
        assert!(
            source.contains(",\nNone,\nvec!["),
            "no earlier tier renders as None: {source}"
        );
    }
    // The consumer behavior of the shared store layout, read through the
    // replica's logical names the way an application does.

    diesel::table! {
        /// The shareable table the layout consumer tests translate.
        words (id) {
            id -> Integer,
            word -> Text,
        }
    }

    diesel::table! {
        /// The caller-private main table the shared one joins against.
        notes (id) {
            id -> Integer,
            word_id -> Integer,
            owner_id -> Text,
            body -> Text,
        }
    }

    diesel::allow_tables_to_appear_in_same_query!(words, notes);

    /// The schema the layout consumer tests translate, a shareable table and a
    /// caller-private one.
    const SHARED_CONSUMER_SCHEMA: &str = "-- connetto:major 1\nCREATE TABLE words (id INT PRIMARY KEY, word TEXT); \
                                          CREATE TABLE notes (id INT PRIMARY KEY, \
                                            word_id INT NOT NULL, owner_id TEXT NOT NULL, \
                                            body TEXT);";

    /// The policies [`SHARED_CONSUMER_SCHEMA`] carries, constant on the shared
    /// `words` and private to the caller on `notes`.
    const SHARED_CONSUMER_POLICIES: &str = "ALTER TABLE words ENABLE ROW LEVEL SECURITY; \
                                            CREATE POLICY words_p ON words FOR ALL USING (true); \
                                            ALTER TABLE notes ENABLE ROW LEVEL SECURITY; \
                                            CREATE POLICY notes_p ON notes FOR ALL USING \
                                              (owner_id = current_setting('app.user_id', true));";

    /// The bundle a build of the consumer schema sharing `words` produces.
    fn shared_consumer_bundle() -> connetto_core::SchemaBundle {
        translate_shared::<String>(
            documents(SHARED_CONSUMER_SCHEMA, SHARED_CONSUMER_POLICIES),
            &["words"],
        )
        .expect("the schema translates with a shared store")
    }

    #[test]
    fn shared_derived_tables_carry_the_manifest_overlay_names() {
        let schema = majored(
            "CREATE TABLE sources (id INT PRIMARY KEY); \
             CREATE TABLE entries (id INT PRIMARY KEY, body TEXT); \
             CREATE FUNCTION derive_entry() RETURNS TRIGGER LANGUAGE plpgsql AS $$ \
               BEGIN INSERT INTO entries VALUES (NEW.id, 'derived'); RETURN NEW; END $$; \
             CREATE TRIGGER sources_derive AFTER INSERT ON sources \
               FOR EACH ROW EXECUTE FUNCTION derive_entry();",
        );
        let documents = documents(&schema, "");
        let bundle = translate_shared::<String>(documents, &["entries"])
            .expect("a shared derived table translates");
        let layout = bundle.replica().shared_layout().expect("the shared layout");
        let overlays = layout.overlays();
        assert_eq!(overlays.len(), 1);
        assert_eq!(overlays[0].logical(), "entries");
        assert_eq!(overlays[0].physical(), "entries_rls_pg2sqlite_shared");
        assert_eq!(overlays[0].overlay(), "entries_rls_pg2sqlite_overlay");
        assert_eq!(
            overlays[0].shared_write(),
            "entries_rls_pg2sqlite_shared_write"
        );
        let unshared = translate::<String>(Documents::new(&schema, "", ROLES, READER))
            .expect("the unshared schema translates");
        assert_eq!(bundle.version(), unshared.version());
        for (fresh_main, fresh_shared) in
            [(true, true), (true, false), (false, true), (false, false)]
        {
            let statements = Parser::parse_sql(
                &sqlparser::dialect::SQLiteDialect {},
                layout.sql(fresh_main, fresh_shared),
            )
            .expect("the lifecycle program parses");
            let creates = |table_name: &str| {
                statements.iter().any(|statement| {
                    matches!(statement, Statement::CreateTable(table)
                        if table.name.0.last().and_then(ObjectNamePart::as_ident)
                            .is_some_and(|name| name.value == table_name))
                })
            };
            assert_eq!(creates(overlays[0].overlay()), fresh_main);
            assert_eq!(creates(overlays[0].physical()), fresh_shared);
            assert!(creates(overlays[0].shared_write()));
        }
        let mut connection = conn_with_shared(":memory:");
        let exemption = register_replica_functions(
            &mut connection,
            "f7d8be13-2a72-5104-bd02-7a5964737a91",
            BOT_LIST_WILDCARD,
        );
        connection
            .batch_execute(layout.sql(true, true))
            .expect("initialize the layout");
        exemption.store(false, std::sync::atomic::Ordering::Relaxed);
        connection
            .batch_execute("INSERT INTO sources VALUES (1)")
            .expect("derive an entry");
        let counts = diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(
            "(SELECT count(*) FROM entries) || ',' || \
             (SELECT count(*) FROM main.entries_rls_pg2sqlite_overlay) || ',' || \
             (SELECT count(*) FROM connetto_shared.entries_rls_pg2sqlite_shared)",
        ))
        .get_result::<String>(&mut connection)
        .expect("read logical and physical rows");
        assert_eq!(counts, "1,1,0");
        let rendered = render(&bundle, "");
        assert!(rendered.contains(
            ".with_overlays([connetto_core::SharedOverlay::new(r\"entries\", r\"entries_rls_pg2sqlite_shared\", r\"entries_rls_pg2sqlite_overlay\", r\"entries_rls_pg2sqlite_shared_write\")])"
        ));
    }

    /// A fresh replica connection with the shared store attached from `shared`.
    fn conn_with_shared(shared: &str) -> SqliteConnection {
        let mut conn = SqliteConnection::establish(":memory:").expect("open the replica");
        conn.batch_execute(&format!("ATTACH '{shared}' AS connetto_shared"))
            .expect("attach the shared store");
        conn
    }

    /// Register the replica functions a translated replica calls, holding the
    /// exemption open so the test's own writes are admitted. The exemption
    /// lifts reads too, so a test reading as the caller stores `false` in the
    /// returned flag first.
    fn register_replica_functions(
        conn: &mut SqliteConnection,
        caller: &str,
        bot_list: &str,
    ) -> std::sync::Arc<std::sync::atomic::AtomicBool> {
        use diesel::sqlite::SqliteFunctionBehavior;
        let behavior = SqliteFunctionBehavior::DETERMINISTIC | SqliteFunctionBehavior::INNOCUOUS;
        // The caller setting is declared `uuid`, which the replica stores as
        // the bytes `unhex` reads from the text, so `''` answers no bytes.
        let hex = caller.replace('-', "");
        let caller: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("the caller is a uuid"))
            .collect();
        conn.register_noarg_sql_function::<diesel::sql_types::Binary, _, _>(
            CALLER_FUNCTION,
            behavior,
            move || caller.clone(),
        )
        .expect("register the caller");
        conn.register_noarg_sql_function::<
            diesel::sql_types::Nullable<diesel::sql_types::Text>,
            _,
            _,
        >(
            SUBJECTS_FUNCTION,
            behavior,
            move || None::<String>,
        )
        .expect("register the subjects");
        let bot_list = bot_list.to_owned();
        conn.register_noarg_sql_function::<diesel::sql_types::Text, _, _>(
            BOT_LIST_FUNCTION,
            behavior,
            move || bot_list.clone(),
        )
        .expect("register the bot list");
        for (_, function) in UNBOUND_SETTINGS {
            conn.register_noarg_sql_function::<
                diesel::sql_types::Nullable<diesel::sql_types::Text>,
                _,
                _,
            >(function, behavior, || None::<String>)
            .expect("register an unbound setting");
        }
        let exemption = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        let held = std::sync::Arc::clone(&exemption);
        conn.register_noarg_sql_function::<diesel::sql_types::Bool, _, _>(
            WRITE_EXEMPTION_FUNCTION,
            SqliteFunctionBehavior::INNOCUOUS,
            move || held.load(std::sync::atomic::Ordering::Relaxed),
        )
        .expect("register the write exemption");
        let delivering = std::sync::Arc::clone(&exemption);
        conn.register_noarg_sql_function::<diesel::sql_types::Bool, _, _>(
            DELIVERY_FUNCTION,
            SqliteFunctionBehavior::INNOCUOUS,
            move || delivering.load(std::sync::atomic::Ordering::Relaxed),
        )
        .expect("register the delivery function");
        let mut derived = 0_i32;
        conn.register_sql_function::<diesel::sql_types::Integer, diesel::sql_types::Integer, _, _, _>(
            connetto_core::DERIVED_WRITE_FUNCTION,
            SqliteFunctionBehavior::INNOCUOUS,
            move |delta: i32| {
                derived += delta;
                derived
            },
        )
        .expect("register the derived write function");
        let role = KindRoles::defaults().role(CallerKind::Authenticated);
        connetto_core::schema::register_acting_role(conn, Some(role))
            .expect("register the acting role");
        exemption
    }

    /// A guard that removes its temp files on drop.
    struct TempFiles(Vec<std::path::PathBuf>);

    impl Drop for TempFiles {
        fn drop(&mut self) {
            for path in &self.0 {
                let _ = std::fs::remove_file(path);
            }
        }
    }

    /// A unique temp file path for one test run.
    fn temp_file(name: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("connetto-shared-{}-{name}", std::process::id()));
        path
    }

    fn url(path: &std::path::Path) -> String {
        path.to_str().expect("a utf-8 temporary path").to_owned()
    }

    /// A policy-independent shared table joins with a caller-private main table
    /// on the replica the layout builds.
    #[test]
    fn a_shared_table_joins_with_a_private_main_table() {
        use diesel::JoinOnDsl as _;
        let bundle = shared_consumer_bundle();
        let layout = bundle
            .replica()
            .shared_layout()
            .expect("the build shares a table");
        let mut conn = conn_with_shared(":memory:");
        conn.batch_execute(layout.sql(true, true))
            .expect("apply the fresh layout");
        register_replica_functions(&mut conn, "f7d8be13-2a72-5104-bd02-7a5964737a91", "*");
        diesel::insert_into(words::table)
            .values((words::id.eq(1), words::word.eq("hello")))
            .execute(&mut conn)
            .expect("seed the shared table");
        diesel::insert_into(notes::table)
            .values((
                notes::id.eq(1),
                notes::word_id.eq(1),
                notes::owner_id.eq("f7d8be13-2a72-5104-bd02-7a5964737a91"),
                notes::body.eq("b"),
            ))
            .execute(&mut conn)
            .expect("seed the main table");
        let joined: Vec<String> = words::table
            .inner_join(notes::table.on(words::id.eq(notes::word_id)))
            .select(words::word)
            .load(&mut conn)
            .expect("read the join");
        assert_eq!(joined, vec!["hello".to_owned()]);
    }

    /// Reopening with a fresh main file over an existing shared file keeps the
    /// shared rows and applies the main-fresh program to the new main.
    #[test]
    fn a_reopen_with_a_fresh_main_keeps_the_shared_file() {
        let bundle = shared_consumer_bundle();
        let layout = bundle
            .replica()
            .shared_layout()
            .expect("the build shares a table");
        let shared = temp_file("shared.db");
        let main_first = temp_file("main-first.db");
        let main_second = temp_file("main-second.db");
        let _guard = TempFiles(vec![
            shared.clone(),
            main_first.clone(),
            main_second.clone(),
        ]);

        // First open: both files fresh, seed a shared row.
        {
            let mut conn = SqliteConnection::establish(url(&main_first).as_str())
                .expect("open the first main");
            conn.batch_execute(&format!("ATTACH '{}' AS connetto_shared", url(&shared)))
                .expect("attach the shared store");
            conn.batch_execute(layout.sql(true, true))
                .expect("apply the fresh layout");
            register_replica_functions(&mut conn, "f7d8be13-2a72-5104-bd02-7a5964737a91", "*");
            diesel::insert_into(words::table)
                .values((words::id.eq(1), words::word.eq("hello")))
                .execute(&mut conn)
                .expect("seed the shared store");
        }

        // Second open: a fresh main over the existing shared file.
        let mut conn =
            SqliteConnection::establish(url(&main_second).as_str()).expect("open the fresh main");
        conn.batch_execute(&format!("ATTACH '{}' AS connetto_shared", url(&shared)))
            .expect("attach the existing shared store");
        conn.batch_execute(layout.sql(true, false))
            .expect("apply the main-fresh layout");
        register_replica_functions(&mut conn, "f7d8be13-2a72-5104-bd02-7a5964737a91", "*");
        diesel::insert_into(notes::table)
            .values((
                notes::id.eq(1),
                notes::word_id.eq(1),
                notes::owner_id.eq("f7d8be13-2a72-5104-bd02-7a5964737a91"),
                notes::body.eq("b"),
            ))
            .execute(&mut conn)
            .expect("seed the fresh main");
        let shared_rows: Vec<String> = words::table
            .select(words::word)
            .load(&mut conn)
            .expect("read the shared store");
        assert_eq!(
            shared_rows,
            vec!["hello".to_owned()],
            "the shared row survived the main being rebuilt"
        );
        let bodies: Vec<String> = notes::table
            .select(notes::body)
            .load(&mut conn)
            .expect("read the fresh main");
        assert_eq!(bodies, vec!["b".to_owned()]);
    }

    /// Reopening both existing files recreates the shared table's readers.
    #[test]
    fn a_reopen_recreates_the_shared_readers() {
        let bundle = shared_consumer_bundle();
        let layout = bundle
            .replica()
            .shared_layout()
            .expect("the build shares a table");
        let shared = temp_file("shared-reopen.db");
        let main = temp_file("main-reopen.db");
        let _guard = TempFiles(vec![shared.clone(), main.clone()]);
        {
            let mut conn = SqliteConnection::establish(url(&main).as_str()).expect("open the main");
            conn.batch_execute(&format!("ATTACH '{}' AS connetto_shared", url(&shared)))
                .expect("attach the shared store");
            conn.batch_execute(layout.sql(true, true))
                .expect("apply the fresh layout");
            register_replica_functions(&mut conn, "f7d8be13-2a72-5104-bd02-7a5964737a91", "*");
            diesel::insert_into(words::table)
                .values((words::id.eq(1), words::word.eq("hello")))
                .execute(&mut conn)
                .expect("seed the shared store");
        }
        let mut conn = SqliteConnection::establish(url(&main).as_str()).expect("reopen the main");
        conn.batch_execute(&format!("ATTACH '{}' AS connetto_shared", url(&shared)))
            .expect("attach the shared store");
        conn.batch_execute(layout.sql(false, false))
            .expect("apply the reopen layout");
        register_replica_functions(&mut conn, "f7d8be13-2a72-5104-bd02-7a5964737a91", "*");
        let words: Vec<String> = words::table
            .select(words::word)
            .load(&mut conn)
            .expect("read through the recreated reader");
        assert_eq!(words, vec!["hello".to_owned()]);
    }

    /// The schema a device shares and the one it does not present the same wire
    /// version, so a server that names no shared table accepts the client that
    /// does.
    #[test]
    fn sharing_a_table_does_not_change_the_wire_version() {
        let unshared =
            translate::<String>(documents(SHARED_CONSUMER_SCHEMA, SHARED_CONSUMER_POLICIES))
                .expect("translates unshared");
        let shared = shared_consumer_bundle();
        assert_eq!(
            unshared.version(),
            shared.version(),
            "sharing a table changes nothing the server sees"
        );
    }

    /// A source without the directive is refused once the translation
    /// reaches the bundle, so the build fails on the missing major.
    #[test]
    fn a_source_without_the_directive_is_refused_by_the_translation() {
        assert!(matches!(
            translate::<String>(documents(
                "CREATE TABLE orders (id INT PRIMARY KEY, label TEXT);",
                ""
            )),
            Err(SchemaError::Major(connetto_core::MajorError::Missing))
        ));
    }
}
