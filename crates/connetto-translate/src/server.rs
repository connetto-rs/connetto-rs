//! The translation step over a PostgreSQL server.
//!
//! Every translation runs its documents in a database of its own, which the
//! step creates from a template and drops afterwards. Roles belong to the
//! whole cluster, so the statements about them run once, before any database
//! exists.

use std::collections::BTreeSet;
use std::path::Path;

use connetto_core::auth::CapabilityKey;
use connetto_core::sql::quote_ident;
use connetto_core::{CallerKind, Major};
use diesel::connection::SimpleConnection;
use diesel::{ConnectionResult, PgConnection, RunQueryDsl};
use pg_diesel::PgDieselDatabase;
use pg_diesel::database::{PgCatalogRows, PgDatabaseBuildError, PgDieselDatabaseBuilder};
use pg_diesel::model_metadata::PgExtensionEntry;
use pg2sqlite::postgres::Server;
use pg2sqlite::prelude::{Pg2Sqlite, TranslationWarning};
use sql_traits::traits::{DatabaseLike as _, TableLike};
use sqlparser::ast::{ObjectName, ObjectNamePart, Statement};

use crate::artifact::{self, Artifact, Contents, InstalledExtension};
use crate::{
    Acknowledgements, Documents, ExportOutcome, SchemaError, SyncedDocuments, TierSource,
    TranslatedTier, Translation, assembled, assembled_tier, boundary, copy_options, export_ddl,
    options, parsed_documents, shared_tables, with_registry, with_tier,
};

/// The database every cluster holds, which the step creates its own from.
const MAINTENANCE_DATABASE: &str = "postgres";

diesel::define_sql_function! {
    /// The value of the run-time setting `name`.
    fn current_setting(name: diesel::sql_types::Text) -> diesel::sql_types::Text;
}

/// What one translation step reads.
#[derive(Debug, Clone, Copy)]
pub struct ServerStep<'a> {
    documents: Documents<'a>,
    catalog_sql: &'a str,
    owner_role: &'a str,
    schemas: &'a [&'a str],
    shared: &'a [&'a str],
    tier: Option<&'a TierSource>,
    acknowledged: Option<&'a Acknowledgements>,
    template: &'a str,
}

/// The artifact of a translation step and the warnings its translation raised.
#[derive(Debug)]
pub struct StepReport {
    /// What both builds read.
    pub artifact: Artifact,
    /// What the replicas drop, downgrade or leave to the server, in the order
    /// pg2sqlite met it, each once across the kinds' copies.
    pub warnings: Vec<TranslationWarning>,
}

impl<'a> ServerStep<'a> {
    /// A step translating `documents` and reading the catalog `catalog_sql`
    /// leaves, the SQL of everything the connetto server reads.
    ///
    /// `owner_role` is the role the deployment applies its schema as. Both the
    /// SQL and the catalog read run as it, over the schemas `schemas` names.
    #[must_use]
    pub const fn new(
        documents: Documents<'a>,
        catalog_sql: &'a str,
        owner_role: &'a str,
        schemas: &'a [&'a str],
    ) -> Self {
        Self {
            documents,
            catalog_sql,
            owner_role,
            schemas,
            shared: &[],
            tier: None,
            acknowledged: None,
            template: "template0",
        }
    }

    /// The same step placing `shared` in the store every account on a device
    /// shares, checked under [`shared_tables`].
    #[must_use]
    pub const fn with_shared(mut self, shared: &'a [&'a str]) -> Self {
        self.shared = shared;
        self
    }

    /// The same step also translating the local tier `tier`.
    #[must_use]
    pub const fn with_tier(mut self, tier: &'a TierSource) -> Self {
        self.tier = Some(tier);
        self
    }

    /// The same step accepting the warnings `acknowledged` names, none
    /// otherwise.
    #[must_use]
    pub const fn with_acknowledgements(mut self, acknowledged: &'a Acknowledgements) -> Self {
        self.acknowledged = Some(acknowledged);
        self
    }

    /// The same step creating its databases from `template`, which holds the
    /// extensions the owner role may not create itself. `template0` otherwise.
    #[must_use]
    pub const fn with_template(mut self, template: &'a str) -> Self {
        self.template = template;
        self
    }

    /// Run the step on the cluster `connect` reaches, which answers a
    /// connection to the database it is given.
    ///
    /// The connecting role is a superuser. The step creates the roles the
    /// documents create and refuses to run beside a role of the same name, and
    /// it drops its roles and databases before it returns, on failure too.
    /// Each statement runs under autocommit.
    ///
    /// # Errors
    ///
    /// [`SchemaError::Connect`], [`SchemaError::Server`] and
    /// [`SchemaError::CatalogRead`] when the server cannot be reached, refuses
    /// a statement or cannot be read, [`SchemaError::MissingTable`] when the
    /// schemas leave out a table the catalog SQL creates,
    /// [`SchemaError::Translate`] when a
    /// document does not parse or translate, [`SchemaError::Unacknowledged`]
    /// when a refusing warning is not acknowledged or an acknowledgement names
    /// a place holding none, and otherwise as [`crate::emit`].
    pub fn run<K: CapabilityKey>(
        self,
        connect: impl FnMut(&str) -> ConnectionResult<PgConnection>,
    ) -> Result<StepReport, SchemaError> {
        let documents = self.documents;
        let options = copy_options::<K>(
            documents.reader_role,
            documents.kind_roles,
            documents.unset_settings,
        )?
        .with_schema_owner_role(self.owner_role);
        let shared = shared_tables(documents.schema, self.shared)?;
        let synced = SyncedDocuments::new(documents)?;
        let served = parsed_documents([self.catalog_sql])?;
        let batch = parsed_documents(synced.in_order())?;
        let tier = self
            .tier
            .map(|tier| {
                let batch = parsed_documents([std::fs::read_to_string(tier.source())?.as_str()])?;
                Ok::<_, SchemaError>((tier, batch))
            })
            .transpose()?;

        let mut cluster = Cluster::open(connect, self.owner_role, self.template)?;
        cluster.apply_roles(
            [&served, &batch]
                .into_iter()
                .chain(tier.iter().map(|(_, tier)| tier)),
        )?;
        let (rows, server_version, extensions) = cluster.catalog(&served, self.schemas)?;
        let catalog = artifact::encode(&rows);
        require_tables(rows, &served)?;
        let batch = without_roles(&batch);
        let roles = CallerKind::ALL.map(|kind| documents.kind_roles.role(kind));
        let mut translate = |options: &_| -> Result<Vec<Translation>, SchemaError> {
            cluster.in_database(|connection| {
                batch
                    .on_server(&mut Server::new(connection, self.schemas.iter().copied()))
                    .translate_with_manifest_as(options, roles)
                    .map_err(|err| SchemaError::Translate(err.to_string()))
            })
        };
        let translations = translate(&options)?;
        let shared_translations = if shared.is_empty() {
            None
        } else {
            Some(translate(&options.with_attached_tables(
                "connetto_shared",
                shared.iter().cloned(),
            ))?)
        };
        let tier = tier
            .map(|(tier, batch)| Ok::<_, SchemaError>((tier, cluster.tier(&batch, self.schemas)?)))
            .transpose()?;
        cluster.close()?;

        let report = assembled(
            synced.schema,
            synced.policies,
            documents.unset_settings,
            &shared,
            tier.as_ref().map(|(_, translated)| translated),
            translations,
            shared_translations,
        )?;
        self.acknowledged
            .unwrap_or(const { &Acknowledgements::new() })
            .check(&report.warnings)?;
        let mut bundle = report.bundle;
        let mut tier_exports = std::collections::BTreeMap::new();
        if let Some((tier, translated)) = tier {
            tier_exports = boundary::tier_exports(tier.history(), bundle.major(), &translated.ddl)?;
            let history = boundary::history_between(tier.history(), &tier_exports)?;
            bundle = with_tier(bundle, translated, history);
        }
        let contents = Contents {
            bundle,
            server_version,
            extensions,
            reader_role: documents.reader_role.to_owned(),
            kind_roles: documents.kind_roles.clone(),
            schemas: self.schemas.iter().map(ToString::to_string).collect(),
            schema_sql: with_registry(documents.schema),
            cap_policies: synced.cap,
            tier_exports,
        };
        Ok(StepReport {
            artifact: Artifact::new(contents, catalog),
            warnings: report.warnings,
        })
    }
}

/// As [`crate::export_tier`], translating the tier in a database of its own on
/// the cluster `connect` reaches, as `owner_role`.
///
/// # Errors
///
/// As [`crate::export_tier`], plus [`SchemaError::Connect`] and
/// [`SchemaError::Server`] when the server cannot be reached or refuses a
/// statement.
pub fn export_tier_on_server(
    connect: impl FnMut(&str) -> ConnectionResult<PgConnection>,
    owner_role: &str,
    schema: &Path,
    tier: &Path,
    dir: &Path,
    check: bool,
) -> Result<ExportOutcome, SchemaError> {
    let major = Major::declared_in(&std::fs::read_to_string(schema)?)?;
    let batch = parsed_documents([std::fs::read_to_string(tier)?.as_str()])?;
    let mut cluster = Cluster::open(connect, owner_role, "template0")?;
    cluster.apply_roles([&batch])?;
    let translated = cluster.tier(&batch, &["public"])?;
    cluster.close()?;
    export_ddl(major, &translated.ddl, dir, check)
}

/// Whether `statement` changes the cluster's roles rather than the database
/// it runs in.
const fn is_about_roles(statement: &Statement) -> bool {
    matches!(
        statement,
        Statement::CreateRole(_)
            | Statement::AlterRole { .. }
            | Statement::GrantRole(_)
            | Statement::RevokeRole(_)
    )
}

/// The name PostgreSQL stores the role `name` under.
fn stored_name(name: &ObjectName) -> Option<String> {
    name.0
        .last()
        .and_then(ObjectNamePart::as_ident)
        .map(|name| match name.quote_style {
            Some(_) => name.value.clone(),
            None => name.value.to_lowercase(),
        })
}

/// Refuse `rows` that hold no table of a name `served` creates one under.
///
/// # Errors
///
/// [`SchemaError::MissingTable`] naming the first, and
/// [`SchemaError::CatalogRead`] when `rows` do not assemble.
fn require_tables(rows: PgCatalogRows, served: &Pg2Sqlite) -> Result<(), SchemaError> {
    let catalog =
        PgDieselDatabase::try_from(rows).map_err(|err| SchemaError::CatalogRead(Box::new(err)))?;
    let held: BTreeSet<&str> = catalog.tables().map(TableLike::table_name).collect();
    let missing = served
        .source_statements()
        .filter_map(|statement| match statement.statement() {
            Statement::CreateTable(create) if !create.temporary => stored_name(&create.name),
            _ => None,
        })
        .find(|table| !held.contains(table.as_str()));
    match missing {
        None => Ok(()),
        Some(table) => Err(SchemaError::MissingTable { table }),
    }
}

/// `batch` without the statements [`Cluster::apply_roles`] runs.
fn without_roles(batch: &Pg2Sqlite) -> Pg2Sqlite {
    let mut sql = String::new();
    for statement in batch.source_statements() {
        if !is_about_roles(statement.statement()) {
            sql.push_str(statement.text());
            sql.push_str(";\n");
        }
    }
    parsed_documents([sql.as_str()]).expect("statements that parsed parse again")
}

/// The cluster a step runs on, and what the step created there and drops
/// again.
struct Cluster<'a, C> {
    connect: C,
    maintenance: PgConnection,
    owner_role: &'a str,
    template: &'a str,
    /// The names of this step's databases start with it.
    prefix: String,
    created: usize,
    databases: Vec<String>,
    roles: Vec<String>,
}

impl<'a, C: FnMut(&str) -> ConnectionResult<PgConnection>> Cluster<'a, C> {
    fn open(mut connect: C, owner_role: &'a str, template: &'a str) -> Result<Self, SchemaError> {
        let maintenance = connected(&mut connect, MAINTENANCE_DATABASE)?;
        let started = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        Ok(Self {
            connect,
            maintenance,
            owner_role,
            template,
            prefix: format!("connetto_translate_{:x}_{started:x}", std::process::id()),
            created: 0,
            databases: Vec::new(),
            roles: Vec::new(),
        })
    }

    /// Run every statement of `batches` about roles, a role or a statement two
    /// batches share once.
    fn apply_roles<'b>(
        &mut self,
        batches: impl IntoIterator<Item = &'b Pg2Sqlite>,
    ) -> Result<(), SchemaError> {
        let mut ran: Vec<&str> = Vec::new();
        for batch in batches {
            for statement in batch.source_statements() {
                if !is_about_roles(statement.statement()) || ran.contains(&statement.text()) {
                    continue;
                }
                let created: Vec<String> = match statement.statement() {
                    Statement::CreateRole(create) => {
                        create.names.iter().filter_map(stored_name).collect()
                    }
                    _ => Vec::new(),
                };
                if !created.is_empty() && created.iter().all(|role| self.roles.contains(role)) {
                    continue;
                }
                execute(&mut self.maintenance, statement.text())?;
                self.roles.extend(created);
                ran.push(statement.text());
            }
        }
        Ok(())
    }

    /// A new database owned by the owner role.
    fn create_database(&mut self) -> Result<String, SchemaError> {
        let database = format!("{}_{}", self.prefix, self.created);
        self.created += 1;
        execute(
            &mut self.maintenance,
            &format!(
                "CREATE DATABASE {} TEMPLATE {} OWNER {}",
                quote_ident(&database),
                quote_ident(self.template),
                quote_ident(self.owner_role)
            ),
        )?;
        self.databases.push(database.clone());
        Ok(database)
    }

    /// A session of `database` that is the owner role's own, so a `RESET ROLE`
    /// in a document returns to that role.
    fn owner_session(&mut self, database: &str) -> Result<PgConnection, SchemaError> {
        let mut connection = connected(&mut self.connect, database)?;
        execute(
            &mut connection,
            &format!("SET SESSION AUTHORIZATION {}", quote_ident(self.owner_role)),
        )?;
        Ok(connection)
    }

    /// What `run` answers over an owner session of a new database.
    fn in_database<T>(
        &mut self,
        run: impl FnOnce(&mut PgConnection) -> Result<T, SchemaError>,
    ) -> Result<T, SchemaError> {
        let database = self.create_database()?;
        run(&mut self.owner_session(&database)?)
    }

    /// The local tier `batch` translates to in a database of its own.
    fn tier(&mut self, batch: &Pg2Sqlite, schemas: &[&str]) -> Result<TranslatedTier, SchemaError> {
        let batch = without_roles(batch);
        let options = options().with_schema_owner_role(self.owner_role);
        let translation = self.in_database(|connection| {
            batch
                .on_server(&mut Server::new(connection, schemas.iter().copied()))
                .translate_with_manifest(&options)
                .map_err(|err| SchemaError::Translate(err.to_string()))
        })?;
        assembled_tier(translation)
    }

    /// The catalog rows of `schemas` once `batch` ran in a database of its
    /// own, beside the server's version and that database's extensions.
    ///
    /// A second session reads them, so no setting a document changed reaches
    /// the read, as none reaches the server's own.
    fn catalog(
        &mut self,
        batch: &Pg2Sqlite,
        schemas: &[&str],
    ) -> Result<(PgCatalogRows, u32, Vec<InstalledExtension>), SchemaError> {
        let database = self.create_database()?;
        {
            let mut connection = self.owner_session(&database)?;
            for statement in batch.source_statements() {
                if !is_about_roles(statement.statement()) {
                    execute(&mut connection, statement.text())?;
                }
            }
        }
        self.owner_session(&database)?
            .build_transaction()
            .repeatable_read()
            .read_only()
            .run(|connection| {
                let version: String =
                    diesel::select(current_setting("server_version_num")).get_result(connection)?;
                let version = version
                    .parse()
                    .expect("PostgreSQL reports `server_version_num` as an integer");
                let mut extensions: Vec<InstalledExtension> =
                    PgExtensionEntry::load_all(connection)?
                        .iter()
                        .map(|extension| InstalledExtension {
                            name: extension.name().to_owned(),
                            version: extension.version().to_owned(),
                        })
                        .collect();
                extensions.sort_unstable_by(|left, right| left.name.cmp(&right.name));
                let rows = PgDieselDatabaseBuilder::default()
                    .connection(connection)
                    .catalog(&database)
                    .schemas(schemas.iter().copied())
                    .fetch()?;
                Ok((rows, version, extensions))
            })
            .map_err(|err: PgDatabaseBuildError| SchemaError::CatalogRead(Box::new(err)))
    }

    /// Drop everything the step created.
    fn close(mut self) -> Result<(), SchemaError> {
        self.drop_created()
    }
}

impl<C> Cluster<'_, C> {
    /// Drop the step's databases, then its roles, trying each whatever the
    /// others answer.
    ///
    /// # Errors
    ///
    /// The first refusal.
    fn drop_created(&mut self) -> Result<(), SchemaError> {
        let databases = self.databases.drain(..).map(|database| {
            // The server may still be ending a session the step closed.
            format!("DROP DATABASE {} WITH (FORCE)", quote_ident(&database))
        });
        let roles = self
            .roles
            .drain(..)
            .map(|role| format!("DROP ROLE {}", quote_ident(&role)));
        let mut dropped = Ok(());
        for statement in databases.chain(roles) {
            dropped = dropped.and(execute(&mut self.maintenance, &statement));
        }
        dropped
    }
}

impl<C> Drop for Cluster<'_, C> {
    fn drop(&mut self) {
        // The error the step stopped on is the one reported.
        let _ = self.drop_created();
    }
}

fn connected(
    connect: &mut impl FnMut(&str) -> ConnectionResult<PgConnection>,
    database: &str,
) -> Result<PgConnection, SchemaError> {
    connect(database).map_err(|source| SchemaError::Connect {
        database: database.to_owned(),
        source,
    })
}

/// Run one statement diesel's query builder has no form for.
fn execute(connection: &mut PgConnection, statement: &str) -> Result<(), SchemaError> {
    connection
        .batch_execute(statement)
        .map_err(|source| SchemaError::Server {
            statement: statement.to_owned(),
            source,
        })
}
