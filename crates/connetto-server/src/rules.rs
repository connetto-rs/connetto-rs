//! Live authorization installation and its accepted database baseline.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use connetto_core::auth::{CapabilityKey, KindRoles, UnsetSettings};
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::bb8::Pool;
use sha2::{Digest, Sha256};
use sql_traits::prelude::{DatabaseLike, TableLike};
use sql_traits::structs::{Deployment, TargetName};
use subql::backend::{Backend, Postgres};
use subql::drift::TableRules;
use subql::visibility::JudgeError;
use subql::{PgDieselDatabase, TableId};

use crate::auth::Authorization;

/// The access rules of each table a database holds, by catalog identity.
pub type RulesByTable = BTreeMap<TableId, TableRules>;

/// One read of the live database and the access rules it answered for each table.
pub(crate) struct LiveRead {
    pub(crate) database: Arc<PgDieselDatabase>,
    pub(crate) tables: RulesByTable,
}

impl LiveRead {
    /// The read of `database`, answering the rules of each `catalog` table from it.
    pub(crate) fn reading(catalog: &PgDieselDatabase, database: Arc<PgDieselDatabase>) -> Self {
        let tables = rules_by_table(catalog, database.as_ref());
        Self { database, tables }
    }
}

/// Why authorization setup could not finish.
#[derive(Debug, thiserror::Error)]
pub enum SetupError {
    /// The served catalog could not be resolved.
    #[error("catalog parse failed {0}")]
    Catalog(String),
    /// A policy could not be planned.
    #[error(transparent)]
    Refused(#[from] JudgeError),
}

/// A policy generation under the served catalog's identifiers.
pub struct Rules {
    catalog: Arc<PgDieselDatabase>,
    deployment: Deployment,
    database: Arc<PgDieselDatabase>,
}

impl Rules {
    /// The policy generation `declared` holds, under the identifiers of
    /// `catalog`, the served one, and the roles and settings the deployment
    /// declares, which [`Authorization::new`] plans.
    ///
    /// # Errors
    /// Returns a catalog refusal.
    pub fn of<Key: CapabilityKey>(
        catalog: Arc<PgDieselDatabase>,
        declared: Arc<PgDieselDatabase>,
        reader_role: &str,
        kind_roles: &KindRoles,
        unset: UnsetSettings,
    ) -> Result<Self, SetupError> {
        let deployment = connetto_translate::deployment::<Key>(reader_role, kind_roles, unset)
            .map_err(|error| SetupError::Catalog(error.to_string()))?;
        warn_outside_policies(&declared, kind_roles);
        Ok(Self {
            catalog,
            deployment,
            database: declared,
        })
    }

    /// The served table and column numbering.
    #[must_use]
    pub fn catalog_arc(&self) -> Arc<PgDieselDatabase> {
        Arc::clone(&self.catalog)
    }

    /// The declared roles and settings.
    #[must_use]
    pub fn deployment(&self) -> &Deployment {
        &self.deployment
    }

    /// The database the policies are read from, the declared or the live one.
    pub(crate) fn database(&self) -> Arc<PgDieselDatabase> {
        Arc::clone(&self.database)
    }

    /// The live rules under the served identifiers, which
    /// [`Authorization::new`] plans.
    #[must_use]
    pub fn follow(&self, database: Arc<PgDieselDatabase>) -> Self {
        Self {
            catalog: Arc::clone(&self.catalog),
            deployment: self.deployment.clone(),
            database,
        }
    }

    /// Hash the access rules `tables` holds for each served table.
    ///
    /// # Errors
    /// Returns a catalog failure when a fact's length does not fit the hash.
    pub(crate) fn fingerprints(
        &self,
        tables: &RulesByTable,
    ) -> Result<BTreeMap<String, String>, SetupError> {
        fingerprints(&self.catalog, tables)
    }

    /// The access rules this generation's database holds for each served
    /// table.
    fn tables(&self) -> RulesByTable {
        rules_by_table(&self.catalog, &self.database)
    }
}

/// A prepared authorization generation installed under the dispatch gate.
pub trait RulesSwap: Send {
    /// Publish the prepared generation.
    fn install(self: Box<Self>);
}

/// Preparing and accepting a live policy generation.
pub trait RulesFollower: Send + Sync {
    /// The tables whose rules in `live` differ from the accepted generation's.
    fn changed(&self, live: &RulesByTable) -> Vec<String>;
    /// Plan a live generation under the served identifiers and prepare its
    /// replacement for installation under the dispatch gate.
    ///
    /// # Errors
    /// Returns a catalog or policy refusal.
    fn translate(
        &self,
        database: Arc<PgDieselDatabase>,
        changed: &[String],
    ) -> Result<(Rules, Box<dyn RulesSwap>), SetupError>;
    /// Remember the installed generation and the rules of each table it was translated from.
    fn accept(&self, rules: Rules, tables: RulesByTable);
}

struct AcceptedRules {
    rules: Rules,
    tables: RulesByTable,
}

pub(crate) struct Coordinator {
    auth: Authorization,
    current: Mutex<AcceptedRules>,
    pool: Pool<AsyncPgConnection>,
}

impl Coordinator {
    pub(crate) fn new(
        auth: Authorization,
        rules: Rules,
        tables: RulesByTable,
        pool: Pool<AsyncPgConnection>,
    ) -> Self {
        Self {
            auth,
            current: Mutex::new(AcceptedRules { rules, tables }),
            pool,
        }
    }
}

/// The rules and refusals a boot settles before delivery.
pub(crate) enum BootRules {
    Followed {
        database: Arc<PgDieselDatabase>,
        fingerprints: BTreeMap<String, String>,
        documents: BTreeMap<String, String>,
    },
    Unplannable {
        changed: Vec<String>,
        database: Arc<PgDieselDatabase>,
    },
}

impl BootRules {
    /// The live rules a boot serves, the authorization judging by them and the rules of each
    /// table that authorization was translated from, falling back to `documents` when the live
    /// policies cannot be planned.
    pub(crate) fn read(
        documents: Rules,
        read: LiveRead,
        pool: Pool<AsyncPgConnection>,
    ) -> Result<(Rules, Authorization, RulesByTable, Self), SetupError> {
        let LiveRead { database, tables } = read;
        let followed = documents.follow(Arc::clone(&database));
        let declared = documents.tables();
        match Authorization::new(&followed, pool.clone()) {
            Ok(auth) => {
                let boot = Self::Followed {
                    fingerprints: followed.fingerprints(&tables)?,
                    documents: documents.fingerprints(&declared)?,
                    database,
                };
                Ok((followed, auth, tables, boot))
            }
            Err(error) => {
                tracing::error!(error = %error, "live authorization rules cannot be planned");
                let changed = changed_tables(&documents.catalog, &declared, &tables);
                let auth = Authorization::new(&documents, pool)?;
                Ok((
                    documents,
                    auth,
                    declared,
                    Self::Unplannable { changed, database },
                ))
            }
        }
    }
}

struct Swap {
    current: Authorization,
    replacement: Authorization,
}

impl RulesSwap for Swap {
    fn install(self: Box<Self>) {
        self.current.replace_from(&self.replacement);
    }
}

impl RulesFollower for Coordinator {
    fn changed(&self, live: &RulesByTable) -> Vec<String> {
        let current = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        changed_tables(&current.rules.catalog, &current.tables, live)
    }

    fn translate(
        &self,
        database: Arc<PgDieselDatabase>,
        _changed: &[String],
    ) -> Result<(Rules, Box<dyn RulesSwap>), SetupError> {
        let rules = self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .rules
            .follow(database);
        let replacement = Authorization::new(&rules, self.pool.clone())?;
        Ok((
            rules,
            Box::new(Swap {
                current: self.auth.clone(),
                replacement,
            }),
        ))
    }

    fn accept(&self, rules: Rules, tables: RulesByTable) {
        *self
            .current
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = AcceptedRules { rules, tables };
    }
}

fn target(table: &impl TableLike) -> TargetName<'_> {
    let target = TargetName::new(table.table_name(), table.table_name_is_quoted());
    match table.table_schema() {
        Some(schema) => target.with_schema(schema, table.table_schema_is_quoted()),
        None => target,
    }
}

/// The `database` table the name of `table`, a table of another catalog,
/// resolves to.
pub(crate) fn named_like<'db>(
    table: &<PgDieselDatabase as DatabaseLike>::Table,
    database: &'db PgDieselDatabase,
) -> Option<&'db <PgDieselDatabase as DatabaseLike>::Table> {
    database
        .resolve_target_table(
            target(table),
            <Postgres as Backend>::WRITTEN_TABLE_NAME_CASE,
        )
        .ok()
        .flatten()
}
/// The rules `database` holds for each `catalog` table it resolves.
fn rules_by_table(catalog: &PgDieselDatabase, database: &PgDieselDatabase) -> RulesByTable {
    (0..)
        .zip(catalog.tables())
        .filter_map(|(id, table)| {
            named_like(table, database).map(|found| (id, TableRules::of(found, database)))
        })
        .collect()
}

/// The names of the `catalog` tables whose rules differ between `baseline` and `live`.
fn changed_tables(
    catalog: &PgDieselDatabase,
    baseline: &RulesByTable,
    live: &RulesByTable,
) -> Vec<String> {
    (0..)
        .zip(catalog.tables())
        .filter(|(id, _)| baseline.get(id) != live.get(id))
        .map(|(_, table)| table.table_name().to_owned())
        .collect()
}

fn fingerprints(
    served: &PgDieselDatabase,
    tables: &RulesByTable,
) -> Result<BTreeMap<String, String>, SetupError> {
    (0..)
        .zip(served.tables())
        .map(|(id, served_table)| {
            let mut digest = Sha256::new();
            if let Some(rules) = tables.get(&id) {
                for fact in rules.facts() {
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

fn warn_outside_policies(catalog: &PgDieselDatabase, kind_roles: &KindRoles) {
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
        let table = policy.table().table_name();
        tracing::warn!(
            subject = %policy.name(),
            table = %table,
            "policy {} on table {table} applies to no role connetto acts as, so it serves none of \
             connetto's callers and the model and the replica leave it out",
            policy.name(),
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
    use super::{changed_tables, rules_by_table};
    use subql::PgDieselDatabase;

    /// The `catalog` tables whose rules `baseline` and `live` answer differently.
    fn changed(
        catalog: &PgDieselDatabase,
        baseline: &PgDieselDatabase,
        live: &PgDieselDatabase,
    ) -> Vec<String> {
        changed_tables(
            catalog,
            &rules_by_table(catalog, baseline),
            &rules_by_table(catalog, live),
        )
    }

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
    fn two_kinds_acting_as_one_role_are_refused() {
        use connetto_core::KindRoles;
        use connetto_core::auth::{CallerKind, UnsetSettings};

        let catalog =
            connetto_test_harness::catalog("CREATE TABLE items (id INTEGER PRIMARY KEY);");
        let shared = KindRoles::defaults().clone().with_role(
            CallerKind::Bot,
            KindRoles::defaults().role(CallerKind::Authenticated),
        );
        let refused = super::Rules::of::<String>(
            std::sync::Arc::clone(&catalog),
            catalog,
            "reader",
            &shared,
            UnsetSettings::ALWAYS_BOUND,
        )
        .err()
        .expect("one role for two kinds is refused");
        assert!(
            matches!(refused, super::SetupError::Catalog(_)),
            "{refused}"
        );
    }

    #[test]
    fn unchanged_rules_have_no_changed_tables() {
        let catalog =
            connetto_test_harness::catalog("CREATE TABLE items (id INTEGER PRIMARY KEY);");
        assert_eq!(changed(&catalog, &catalog, &catalog), Vec::<String>::new());
    }

    #[test]
    fn policy_change_names_only_its_served_table() {
        let documents = "CREATE ROLE reader; CREATE TABLE items (id INTEGER PRIMARY KEY); CREATE TABLE other (id INTEGER PRIMARY KEY); ALTER TABLE items ENABLE ROW LEVEL SECURITY; CREATE POLICY visible ON items TO reader USING (id > 1);";
        let catalog = connetto_test_harness::catalog(documents);
        let live = connetto_test_harness::catalog(&documents.replace("id > 1", "id > 2"));
        assert_eq!(changed(&catalog, &catalog, &live), vec!["items"]);
        assert_eq!(changed(&catalog, &live, &live), Vec::<String>::new());
    }

    #[test]
    fn missing_live_table_is_changed() {
        let catalog =
            connetto_test_harness::catalog("CREATE TABLE items (id INTEGER PRIMARY KEY);");
        let live = connetto_test_harness::catalog("");
        assert_eq!(changed(&catalog, &catalog, &live), vec!["items"]);
    }
}
