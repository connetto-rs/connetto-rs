//! connetto's side of subql's drift guard.
//!
//! The guard judges every table of the catalog against the live database at
//! each connect and at every schema message, drops the events of the tables it
//! refuses, and surfaces one [`DriftSignal`] per refusal. connetto keeps what
//! the guard cannot: a refused set that outlives each guard, so a table stays
//! refused across reconnects until the process ends, and the policy readers a
//! weakened identity refuses with the table (R107 decision 10).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use diesel::Connection as _;
use sqlparser::ast::Statement;
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use subql::backend::Postgres;
use subql::drift::PgLiveCatalog;
use subql::{
    BlockingLiveReader, DatabaseLike, DriftGuard, DriftGuardError, DriftSignal, Incompatibility,
    ParserDB, PgRelation, PgStreamingCdcSource, PgStreamingConfig, RefusalView, RefusedTables,
    TableId, TokioTimer,
};
use thiserror::Error;

use crate::rules::LiveDatabase;

/// The change source every connect builds, the stream behind subql's guard.
pub type GuardedSource =
    DriftGuard<PgStreamingCdcSource, ParserDB, BlockingLiveReader<PgLiveCatalog>, TokioTimer>;

/// Why a guarded source could not be built.
#[derive(Debug, Error)]
pub enum GuardConnectError {
    /// The catalog DDL did not parse.
    #[error("parsing catalog DDL: {0}")]
    Catalog(String),
    /// The CDC stream would not open.
    #[error("opening the CDC stream: {0}")]
    Open(String),
    /// The guard's live read of the database failed, so no table was judged.
    #[error("reading the live schema: {0}")]
    LiveShape(String),
    /// The guard failed in a way this server does not tell apart.
    #[error("building the drift guard: {0}")]
    Guard(String),
}

/// The engine catalog every guard of a server judges, parsed once.
pub struct GuardCatalog {
    catalog: ParserDB,
    judged: BTreeSet<TableId>,
}

impl GuardCatalog {
    /// Parse the engine catalog `ddl`.
    ///
    /// # Errors
    ///
    /// [`GuardConnectError::Catalog`] when `ddl` does not parse.
    pub fn parse(ddl: &str) -> Result<Self, GuardConnectError> {
        let catalog = guard_catalog(ddl)?;
        let judged = judged_tables(&catalog);
        Ok(Self { catalog, judged })
    }

    /// The parsed catalog.
    #[must_use]
    pub const fn catalog(&self) -> &ParserDB {
        &self.catalog
    }
}

/// Open a stream and read its live rules before constructing its drift guard.
///
/// # Errors
///
/// [`GuardConnectError`] naming the step that failed.
pub async fn connect_guarded(
    config: PgStreamingConfig,
    guard: &GuardCatalog,
    database_url: &str,
    publication: &str,
    interval: Option<Duration>,
) -> Result<PendingGuard, GuardConnectError> {
    let inner = PgStreamingCdcSource::connect(config, guard.catalog.clone())
        .await
        .map_err(|err| GuardConnectError::Open(err.to_string()))?;
    let (reader, rules) = read_rules_for(&guard.catalog, database_url, publication).await?;
    Ok(PendingGuard {
        inner,
        catalog: guard.catalog.clone(),
        judged: guard.judged.clone(),
        reader,
        rules,
        interval,
    })
}

/// A connected stream whose live rules must be followed before its guard starts.
pub struct PendingGuard {
    inner: PgStreamingCdcSource,
    catalog: ParserDB,
    judged: BTreeSet<TableId>,
    reader: BlockingLiveReader<PgLiveCatalog>,
    rules: subql::LiveRules<LiveDatabase>,
    interval: Option<Duration>,
}

impl PendingGuard {
    /// The baseline read on this connection.
    #[must_use]
    pub const fn rules(&self) -> &subql::LiveRules<LiveDatabase> {
        &self.rules
    }

    /// Start guarding the stream from its accepted live baseline.
    ///
    /// # Errors
    /// Returns the stream or live schema failure.
    pub async fn start(self) -> Result<GuardedSource, GuardConnectError> {
        let marker = subql::catalog_helpers::table_id::<Postgres, _>(
            &self.catalog,
            crate::epoch::POLICY_CHANGES_TABLE,
        )
        .ok_or_else(|| GuardConnectError::Catalog("rules marker is absent".to_owned()))?;
        DriftGuard::new(
            self.inner,
            self.catalog,
            Some(self.judged),
            self.reader,
            self.interval,
            TokioTimer::new(),
            Some(subql::RulesFollowing::new(self.rules, Some(marker))),
        )
        .await
        .map_err(|error| match error {
            DriftGuardError::Inner(error) => GuardConnectError::Open(error.to_string()),
            DriftGuardError::Shape(error) => GuardConnectError::LiveShape(error.to_string()),
            other => GuardConnectError::Guard(other.to_string()),
        })
    }
}

pub(crate) async fn read_rules(
    guard: &GuardCatalog,
    database_url: &str,
    publication: &str,
) -> Result<subql::LiveRules<LiveDatabase>, GuardConnectError> {
    read_rules_for(&guard.catalog, database_url, publication)
        .await
        .map(|(_, rules)| rules)
}

async fn read_rules_for(
    catalog: &ParserDB,
    database_url: &str,
    publication: &str,
) -> Result<
    (
        BlockingLiveReader<PgLiveCatalog>,
        subql::LiveRules<LiveDatabase>,
    ),
    GuardConnectError,
> {
    let url = database_url.to_owned();
    let connection = tokio::task::spawn_blocking(move || diesel::PgConnection::establish(&url))
        .await
        .map_err(|error| GuardConnectError::LiveShape(error.to_string()))?
        .map_err(|error| GuardConnectError::LiveShape(error.to_string()))?;
    let mut reader = BlockingLiveReader::new(PgLiveCatalog::new(connection, publication));
    let rules = subql::read_live_rules(catalog, &mut reader)
        .await
        .map_err(|error| GuardConnectError::LiveShape(error.to_string()))?;
    Ok((reader, rules))
}

fn guard_catalog(ddl: &str) -> Result<ParserDB, GuardConnectError> {
    ParserDB::parse(&PostgreSqlDialect {}, ddl)
        .map_err(|error| GuardConnectError::Catalog(format!("{error:?}")))
}

/// Every catalog table but the connetto-schema tables its publication leaves
/// out on purpose, which the server writes and never streams.
fn judged_tables(catalog: &ParserDB) -> BTreeSet<TableId> {
    let id = |name: &str| subql::catalog_helpers::table_id::<Postgres, _>(catalog, name);
    let published: BTreeSet<TableId> = connetto_schema_sync::PUBLISHED_TABLES
        .iter()
        .filter_map(|name| id(name))
        .collect();
    let unpublished: BTreeSet<TableId> = schema_table_names()
        .iter()
        .filter_map(|name| id(name))
        .filter(|table| !published.contains(table))
        .collect();
    (0..)
        .zip(catalog.tables())
        .map(|(table, _)| table)
        .filter(|table| !unpublished.contains(table))
        .collect()
}

/// The tables connetto-schema's SQL creates, as it names them.
fn schema_table_names() -> &'static [String] {
    static NAMES: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    NAMES.get_or_init(|| {
        Parser::parse_sql(&PostgreSqlDialect {}, crate::schema::standard_schema())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|statement| match statement {
                Statement::CreateTable(table) => Some(table.name.to_string()),
                _ => None,
            })
            .collect()
    })
}

/// A schema item a change source yields in place of row changes.
///
/// The guarded stream yields [`DriftSignal`]s, and an unguarded source, which
/// only a test drives, yields items connetto has no use for.
pub trait StreamSignal: Send {
    /// The drift signal this item carries, if any.
    fn drift(self) -> Option<DriftSignal<LiveDatabase>>;
}

impl StreamSignal for DriftSignal<LiveDatabase> {
    fn drift(self) -> Option<DriftSignal<LiveDatabase>> {
        Some(self)
    }
}

impl StreamSignal for PgRelation {
    fn drift(self) -> Option<DriftSignal<LiveDatabase>> {
        None
    }
}

impl StreamSignal for core::convert::Infallible {
    fn drift(self) -> Option<DriftSignal<LiveDatabase>> {
        match self {}
    }
}

/// The tables refused while this process runs, shared by the apply path, the
/// subscribe gate and the ingest loop.
///
/// A table enters when its refusal is handled and never leaves, so a schema
/// that reverts serves again only after a restart (2026-11-03). Between a
/// guard's construction and the ingest loop handling its queued refusals, the
/// guard's own handle answers for the tables it refused at boot.
#[derive(Clone, Default)]
pub struct RefusedSet {
    inner: Arc<RwLock<Refused>>,
}

#[derive(Default)]
struct Refused {
    tables: BTreeMap<String, Vec<Incompatibility>>,
    guard: Option<RefusedTables>,
}

impl RefusedSet {
    /// Answer for the tables the current guard refuses, until its refusals are handled.
    pub(crate) fn watch(&self, guard: RefusedTables) {
        self.write().guard = Some(guard);
    }

    /// Record `table` as refused, answering whether it was served until now.
    pub(crate) fn insert(&self, table: &str, reasons: Vec<Incompatibility>) -> bool {
        let mut refused = self.write();
        if refused
            .tables
            .keys()
            .any(|name| name.eq_ignore_ascii_case(table))
        {
            return false;
        }
        refused.tables.insert(table.to_owned(), reasons);
        true
    }

    /// Whether this process refused `table`, whatever the current guard says.
    #[must_use]
    pub fn holds(&self, table: &str) -> bool {
        self.read()
            .tables
            .keys()
            .any(|name| name.eq_ignore_ascii_case(table))
    }

    /// The tables this process refused, whatever the current guard says.
    pub(crate) fn tables(&self) -> Vec<String> {
        self.read().tables.keys().cloned().collect()
    }

    /// Whether this process or the current guard refuses `table`.
    #[must_use]
    pub fn refuses(&self, table: &str) -> bool {
        self.refusal(table).is_some()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Refused> {
        self.inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Refused> {
        self.inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

impl RefusalView for RefusedSet {
    fn refusal(&self, table: &str) -> Option<Vec<Incompatibility>> {
        let refused = self.read();
        refused
            .tables
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(table))
            .map(|(_, reasons)| reasons.clone())
            .or_else(|| refused.guard.as_ref()?.refusal(table))
    }
}

/// Whether `reasons` include a weakened replica identity, which refuses every
/// table whose policy reads the refused one as well (R107 decision 10).
#[must_use]
pub fn weakens_identity(reasons: &[Incompatibility]) -> bool {
    reasons
        .iter()
        .any(|reason| matches!(reason, Incompatibility::IdentityWeakened { .. }))
}

#[cfg(test)]
mod tests {
    use super::{guard_catalog, judged_tables};
    use sqlparser::dialect::PostgreSqlDialect;
    use subql::ParserDB;
    use subql::backend::Postgres;
    use subql::catalog_helpers::table_id;

    #[test]
    fn settled_table_is_known_to_the_guard() {
        let documents = crate::schema::engine_ddl::<crate::defaults::ConnettoDefaults>(
            "CREATE TABLE public.documents (id INTEGER PRIMARY KEY);",
            false,
        );
        let guarded = guard_catalog(&documents).expect("guard catalog");
        assert!(table_id::<Postgres, _>(&guarded, "connetto_settlements").is_some());
    }

    #[test]
    fn configured_settled_table_is_known_to_the_guard() {
        let documents = crate::schema::engine_ddl::<crate::defaults::ConnettoDefaults>(
            "CREATE SCHEMA writer_drift; CREATE TABLE writer_drift.app_settled (writer BIGINT, seq BIGINT, PRIMARY KEY (writer, seq));",
            false,
        );
        let guarded = guard_catalog(&documents).expect("guard catalog");
        assert!(table_id::<Postgres, _>(&guarded, "writer_drift.app_settled").is_some());
    }

    #[test]
    fn the_guard_judges_published_and_deployment_tables_only() {
        let documents = crate::schema::engine_ddl::<crate::defaults::ConnettoDefaults>(
            "CREATE TABLE public.documents (id INTEGER PRIMARY KEY);",
            false,
        );
        let catalog = guard_catalog(&documents).expect("guard catalog");
        let judged = judged_tables(&catalog);
        let id = |name: &str| table_id::<Postgres, _>(&catalog, name).expect(name);
        for table in ["public.documents", "connetto_writers", "app_installations"] {
            assert!(judged.contains(&id(table)), "{table} is published");
        }
        for table in [
            "connetto_epoch",
            "connetto_oplog_entries",
            "connetto_session_writers",
        ] {
            assert!(!judged.contains(&id(table)), "{table} is never published");
        }
    }

    #[test]
    fn marker_uses_shared_engine_table_numbers() {
        let documents = crate::schema::engine_ddl::<crate::defaults::ConnettoDefaults>(
            "CREATE TABLE public.zebra (id INTEGER PRIMARY KEY); CREATE TABLE public.apple (id INTEGER PRIMARY KEY);",
            false,
        );
        let original = ParserDB::parse(&PostgreSqlDialect {}, &documents).expect("catalog");
        let guarded = guard_catalog(&documents).expect("guard catalog");
        for table in [
            "public.zebra",
            "public.apple",
            crate::epoch::POLICY_CHANGES_TABLE,
        ] {
            assert_eq!(
                table_id::<Postgres, _>(&original, table),
                table_id::<Postgres, _>(&guarded, table)
            );
        }
        assert!(table_id::<Postgres, _>(&guarded, crate::epoch::POLICY_CHANGES_TABLE).is_some());
    }
}
