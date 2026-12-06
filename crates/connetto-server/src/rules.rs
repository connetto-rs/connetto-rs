//! Live authorization installation and its accepted database baseline.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use connetto_core::auth::{CapabilityKey, KindRoles};
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::bb8::Pool;
use sha2::{Digest, Sha256};
use sql_traits::prelude::{DatabaseLike, TableLike};
use sql_traits::structs::{Deployment, TargetName};
use subql::ParserDB;
use subql::backend::{Backend, Postgres};
use subql::drift::TableRules;
use subql::visibility::{JudgeError, LocalPolicy};

use crate::auth::Authorization;
use crate::schema::ConnettoSchema;

/// The database read by the PostgreSQL drift reader.
pub type LiveDatabase = <subql::drift::PgLiveCatalog as subql::drift::LiveCatalog>::Database;

/// Why authorization setup could not finish.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// The served catalog could not be resolved.
    #[error("catalog parse failed {0}")]
    Catalog(String),
    /// The database could not supply its rules.
    #[error("reading authorization rules failed {0}")]
    Database(String),
    /// A policy could not be planned.
    #[error(transparent)]
    Refused(#[from] JudgeError),
}

impl SetupError {
    pub(crate) fn pause_cause(&self) -> Option<connetto_core::messages::PauseCause> {
        matches!(self, Self::Database(_))
            .then_some(connetto_core::messages::PauseCause::DatabaseUnreachable)
    }
}

/// A policy generation under the served catalog's identifiers.
pub struct Rules {
    catalog: Arc<ParserDB>,
    deployment: Deployment,
    database: Option<Arc<LiveDatabase>>,
}

impl Rules {
    /// Resolve and validate the served policy generation.
    ///
    /// # Errors
    /// Returns a catalog or policy refusal.
    pub fn of<Key: CapabilityKey, D: ConnettoSchema>(
        documents: connetto_translate::Documents<'_>,
        devices: bool,
    ) -> Result<Self, SetupError> {
        let sql = crate::schema::catalog::<D>(documents, devices)
            .map_err(|error| SetupError::Catalog(error.to_string()))?;
        let catalog = Arc::new(
            ParserDB::parse::<sqlparser::dialect::PostgreSqlDialect>(&sql)
                .map_err(|error| SetupError::Catalog(error.to_string()))?,
        );
        let deployment = connetto_translate::deployment::<Key>(
            documents.reader_role(),
            documents.kind_roles(),
            documents.unset_settings(),
        )
        .map_err(|error| SetupError::Catalog(error.to_string()))?;
        LocalPolicy::<_, subql::rlsish::Request>::new(Arc::clone(&catalog), deployment.clone())?;
        warn_outside_policies(&catalog, documents.kind_roles());
        Ok(Self {
            catalog,
            deployment,
            database: None,
        })
    }

    /// The served table and column numbering.
    #[must_use]
    pub fn catalog_arc(&self) -> Arc<ParserDB> {
        Arc::clone(&self.catalog)
    }

    /// The declared roles and settings.
    #[must_use]
    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }

    pub(crate) fn live_database(&self) -> Option<Arc<LiveDatabase>> {
        self.database.clone()
    }

    /// Resolve live rules under the served identifiers.
    ///
    /// # Errors
    /// Returns the live policy refusal.
    pub fn follow(&self, database: Arc<LiveDatabase>) -> Result<Self, SetupError> {
        LocalPolicy::<_, subql::rlsish::Request>::following(
            self.catalog.as_ref(),
            Arc::clone(&database),
            self.deployment.clone(),
        )?;
        Ok(Self {
            catalog: Arc::clone(&self.catalog),
            deployment: self.deployment.clone(),
            database: Some(database),
        })
    }

    /// Hash each served table's access rules.
    ///
    /// # Errors
    /// Returns a catalog resolution failure.
    pub fn fingerprints(&self) -> Result<BTreeMap<String, String>, SetupError> {
        match &self.database {
            Some(database) => fingerprints(&self.catalog, database.as_ref()),
            None => fingerprints(&self.catalog, self.catalog.as_ref()),
        }
    }
}

/// A prepared authorization generation installed under the dispatch gate.
pub trait RulesSwap: Send {
    /// Publish the prepared generation.
    fn install(self: Box<Self>);
}

/// A pending policy generation.
pub type RulesInstallation<'a> =
    Pin<Box<dyn Future<Output = Result<Box<dyn RulesSwap>, SetupError>> + Send + 'a>>;

/// Preparing and accepting a live policy generation.
pub trait RulesFollower: Send + Sync {
    /// The tables changed since the accepted generation.
    fn changed(&self, database: &LiveDatabase) -> Vec<String>;
    /// Prepare a live generation under the served identifiers.
    ///
    /// # Errors
    /// Returns a catalog or policy refusal.
    fn translate(
        &self,
        database: Arc<LiveDatabase>,
        changed: &[String],
    ) -> Result<Rules, SetupError>;
    /// Build a replacement for installation under the dispatch gate.
    fn install<'a>(&'a self, rules: &'a Rules) -> RulesInstallation<'a>;
    /// Remember the installed generation and its database.
    fn accept(&self, rules: Rules, database: Arc<LiveDatabase>);
}

struct AcceptedRules {
    rules: Rules,
    database: Option<Arc<LiveDatabase>>,
}

pub(crate) struct Coordinator<Id> {
    auth: Authorization<Id>,
    current: Mutex<AcceptedRules>,
    pool: Pool<AsyncPgConnection>,
}

impl<Id> Coordinator<Id> {
    pub(crate) fn new(
        auth: Authorization<Id>,
        rules: Rules,
        database: Option<Arc<LiveDatabase>>,
        pool: Pool<AsyncPgConnection>,
    ) -> Self {
        Self {
            auth,
            current: Mutex::new(AcceptedRules { rules, database }),
            pool,
        }
    }
}

/// The rules and refusals a boot settles before delivery.
pub(crate) enum BootRules {
    Followed {
        database: Arc<LiveDatabase>,
        fingerprints: BTreeMap<String, String>,
        documents: BTreeMap<String, String>,
    },
    Unplannable {
        changed: Vec<String>,
        database: Arc<LiveDatabase>,
    },
}

impl BootRules {
    pub(crate) fn read(
        documents: Rules,
        database: Arc<LiveDatabase>,
    ) -> Result<(Rules, Self), SetupError> {
        let changed = changed_since(&documents, None, &database);
        match documents.follow(Arc::clone(&database)) {
            Ok(rules) => {
                let boot = Self::Followed {
                    fingerprints: rules.fingerprints()?,
                    documents: documents.fingerprints()?,
                    database,
                };
                Ok((rules, boot))
            }
            Err(error) => {
                tracing::error!(error = %error, "live authorization rules cannot be planned");
                Ok((documents, Self::Unplannable { changed, database }))
            }
        }
    }

    pub(crate) fn database(&self) -> Option<Arc<LiveDatabase>> {
        match self {
            Self::Followed { database, .. } => Some(Arc::clone(database)),
            Self::Unplannable { .. } => None,
        }
    }
}

fn changed_since(
    rules: &Rules,
    baseline: Option<&LiveDatabase>,
    database: &LiveDatabase,
) -> Vec<String> {
    match baseline {
        Some(baseline) => changed_tables(&rules.catalog, baseline, database),
        None => changed_tables(&rules.catalog, rules.catalog.as_ref(), database),
    }
}

struct Swap<Id> {
    current: Authorization<Id>,
    replacement: Authorization<Id>,
}

impl<Id: Send + Sync + 'static> RulesSwap for Swap<Id> {
    fn install(self: Box<Self>) {
        self.current.replace_from(&self.replacement);
    }
}

impl<Id: Send + Sync + 'static> RulesFollower for Coordinator<Id> {
    fn changed(&self, database: &LiveDatabase) -> Vec<String> {
        let current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        changed_since(&current.rules, current.database.as_deref(), database)
    }

    fn translate(
        &self,
        database: Arc<LiveDatabase>,
        _changed: &[String],
    ) -> Result<Rules, SetupError> {
        self.current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rules
            .follow(database)
    }

    fn install<'a>(&'a self, rules: &'a Rules) -> RulesInstallation<'a> {
        Box::pin(async move {
            let replacement = Authorization::new(rules, self.pool.clone())?;
            let swap: Box<dyn RulesSwap> = Box::new(Swap {
                current: self.auth.clone(),
                replacement,
            });
            Ok(swap)
        })
    }

    fn accept(&self, rules: Rules, database: Arc<LiveDatabase>) {
        *self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = AcceptedRules {
            rules,
            database: Some(database),
        };
    }
}

fn target(table: &impl TableLike) -> TargetName<'_> {
    let target = TargetName::new(table.table_name(), table.table_name_is_quoted());
    match table.table_schema() {
        Some(schema) => target.with_schema(schema, table.table_schema_is_quoted()),
        None => target,
    }
}
fn changed_tables<Baseline: DatabaseLike, Live: DatabaseLike>(
    catalog: &ParserDB,
    baseline: &Baseline,
    live: &Live,
) -> Vec<String> {
    catalog
        .tables()
        .filter_map(|table| {
            let before = baseline
                .resolve_target_table(
                    target(table),
                    <Postgres as Backend>::WRITTEN_TABLE_NAME_CASE,
                )
                .ok()
                .flatten()
                .map(|table| TableRules::of(table, baseline));
            let after = live
                .resolve_target_table(
                    target(table),
                    <Postgres as Backend>::WRITTEN_TABLE_NAME_CASE,
                )
                .ok()
                .flatten()
                .map(|table| TableRules::of(table, live));
            (before != after).then(|| table.table_name().to_owned())
        })
        .collect()
}

fn fingerprints<Database: DatabaseLike>(
    served: &ParserDB,
    database: &Database,
) -> Result<BTreeMap<String, String>, SetupError> {
    served
        .tables()
        .map(|served_table| {
            let table = database
                .resolve_target_table(
                    target(served_table),
                    <Postgres as Backend>::WRITTEN_TABLE_NAME_CASE,
                )
                .map_err(|error| SetupError::Catalog(error.to_string()))?;
            let mut digest = Sha256::new();
            if let Some(table) = table {
                for fact in TableRules::of(table, database).facts() {
                    let length = u64::try_from(fact.len())
                        .map_err(|error| SetupError::Catalog(error.to_string()))?;
                    digest.update(length.to_le_bytes());
                    digest.update(fact.as_bytes());
                }
            }
            Ok((
                served_table.table_name().to_owned(),
                format!("{:x}", digest.finalize()),
            ))
        })
        .collect()
}

fn warn_outside_policies(catalog: &ParserDB, kind_roles: &KindRoles) {
    use sql_traits::prelude::{DatabaseLike as _, PolicyLike as _};

    let roles: Vec<_> = kind_roles
        .iter()
        .filter_map(|(_, role)| catalog.role(role))
        .collect();
    for policy in catalog.policies().filter(|policy| {
        !roles
            .iter()
            .any(|role| policy.applies_to_role(role, catalog))
    }) {
        tracing::warn!(
            subject = %policy.name(),
            table = %policy.table_name,
            "policy {} on table {} applies to no role connetto acts as, so it serves none of \
             connetto's callers and the model and the replica leave it out",
            policy.name(),
            policy.table_name,
        );
    }
}

/// Compare live fingerprints with persisted fingerprints or their document baseline.
#[must_use]
pub fn changed_fingerprints(
    stored: &BTreeMap<String, String>,
    documents: &BTreeMap<String, String>,
    live: &BTreeMap<String, String>,
) -> Vec<String> {
    live.iter()
        .filter(|(table, fingerprint)| {
            stored.get(*table).or_else(|| documents.get(*table)) != Some(*fingerprint)
        })
        .map(|(table, _)| table.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::changed_tables;
    use sqlparser::dialect::PostgreSqlDialect;
    use subql::ParserDB;

    #[test]
    fn missing_fingerprints_compare_against_documents() {
        use std::collections::BTreeMap;
        let documents = BTreeMap::from([("docs".to_owned(), "document".to_owned())]);
        assert_eq!(
            super::changed_fingerprints(&BTreeMap::new(), &documents, &documents),
            Vec::<String>::new()
        );
        let live = BTreeMap::from([("docs".to_owned(), "live".to_owned())]);
        assert_eq!(
            super::changed_fingerprints(&BTreeMap::new(), &documents, &live),
            vec!["docs"]
        );
        assert_eq!(
            super::changed_fingerprints(&live, &documents, &live),
            Vec::<String>::new()
        );
    }

    #[test]
    fn unchanged_rules_have_no_changed_tables() {
        let catalog =
            ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE items (id INTEGER PRIMARY KEY);")
                .expect("catalog");
        assert_eq!(
            changed_tables(&catalog, &catalog, &catalog),
            Vec::<String>::new()
        );
    }

    #[test]
    fn policy_change_names_only_its_served_table() {
        let documents = "CREATE ROLE reader; CREATE TABLE items (id INTEGER PRIMARY KEY); CREATE TABLE other (id INTEGER PRIMARY KEY); ALTER TABLE items ENABLE ROW LEVEL SECURITY; CREATE POLICY visible ON items TO reader USING (id > 1);";
        let catalog = ParserDB::parse::<PostgreSqlDialect>(documents).expect("catalog");
        let live = ParserDB::parse::<PostgreSqlDialect>(&documents.replace("id > 1", "id > 2"))
            .expect("live catalog");
        assert_eq!(changed_tables(&catalog, &catalog, &live), vec!["items"]);
        assert_eq!(changed_tables(&catalog, &live, &live), Vec::<String>::new());
    }

    #[test]
    fn missing_live_table_is_changed() {
        let catalog =
            ParserDB::parse::<PostgreSqlDialect>("CREATE TABLE items (id INTEGER PRIMARY KEY);")
                .expect("catalog");
        let live = ParserDB::parse::<PostgreSqlDialect>("").expect("live catalog");
        assert_eq!(changed_tables(&catalog, &catalog, &live), vec!["items"]);
    }
}
