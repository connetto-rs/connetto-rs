//! connetto's side of subql's drift guard.
//!
//! The guard judges every table of the catalog against the live database at
//! each connect and at every schema message, drops the events of the tables it
//! refuses, and surfaces one [`DriftSignal`] per refusal. connetto keeps what
//! the guard cannot: a refused set that outlives each guard, so a table stays
//! refused across reconnects until the process ends, and the policy readers a
//! weakened identity refuses with the table (R107 decision 10).
//!
//! The guard judges the catalog the translation artifact declares, and every
//! other part of the server names tables by the ids of the catalog it read
//! from its own database. [`GuardedSource`] answers with those ids.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use diesel::Connection as _;
use sql_traits::prelude::{DatabaseLike as _, TableLike as _};
use sqlparser::ast::Statement;
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use subql::backend::{CdcEvent, Postgres};
use subql::drift::PgLiveCatalog;
use subql::{
    BlockingLiveReader, BoundedCdcSource, CdcSource, DriftGuard, DriftGuardError, DriftSignal,
    Incompatibility, PgDieselDatabase, PgRelation, PgStreamingCdcSource, PgStreamingConfig,
    RefusalView, RefusedTables, SourceItem, SourceItemOf, TableId, TokioTimer,
};
use thiserror::Error;

type Guard = DriftGuard<PgStreamingCdcSource, BlockingLiveReader<PgLiveCatalog>, TokioTimer>;

/// The served id of each table the artifact declares, by its declared id.
type ServedIds = BTreeMap<TableId, TableId>;

/// The change source every connect builds, the stream behind subql's guard,
/// whose signals name each table by its served id.
pub struct GuardedSource {
    guard: Guard,
    served_ids: Arc<ServedIds>,
}

impl GuardedSource {
    /// The tables the guard refuses, shared with the apply path.
    #[must_use]
    pub fn refusals(&self) -> RefusedTables {
        self.guard.refusals()
    }

    pub(crate) const fn stream(&mut self) -> &mut PgStreamingCdcSource {
        self.guard.inner()
    }
}

/// `signal` naming its tables by their served ids.
fn served_signal(served_ids: &ServedIds, signal: DriftSignal) -> DriftSignal {
    // Every declared table has a served id, or `GuardCatalog::new` refused.
    let served = |table: TableId| served_ids[&table];
    match signal {
        DriftSignal::Refused { table, reasons } => DriftSignal::Refused {
            table: served(table),
            reasons,
        },
        DriftSignal::ChangesLost { table } => DriftSignal::ChangesLost {
            table: served(table),
        },
        DriftSignal::RulesChanged { tables, database } => DriftSignal::RulesChanged {
            tables: tables.into_iter().map(served).collect(),
            database,
        },
        other => other,
    }
}

fn served_item(
    served_ids: &ServedIds,
    item: SourceItemOf<GuardedSource>,
) -> SourceItemOf<GuardedSource> {
    match item {
        SourceItem::Relation(signal) => SourceItem::Relation(served_signal(served_ids, signal)),
        other => other,
    }
}

impl CdcSource for GuardedSource {
    type Event = <Guard as CdcSource>::Event;
    type Commit = <Guard as CdcSource>::Commit;
    type Relation = DriftSignal;
    type Error = <Guard as CdcSource>::Error;

    async fn next_item(&mut self) -> Result<Option<SourceItemOf<Self>>, Self::Error> {
        let item = self.guard.next_item().await?;
        Ok(item.map(|item| served_item(&self.served_ids, item)))
    }

    async fn ack(
        &mut self,
        upto: <Self::Event as CdcEvent>::Checkpoint,
    ) -> Result<(), Self::Error> {
        self.guard.ack(upto).await
    }
}

impl BoundedCdcSource for GuardedSource {
    type Boundary = <Guard as BoundedCdcSource>::Boundary;

    async fn next_item_before(
        &mut self,
        boundary: Self::Boundary,
    ) -> Result<Option<SourceItemOf<Self>>, Self::Error> {
        let item = self.guard.next_item_before(boundary).await?;
        Ok(item.map(|item| served_item(&self.served_ids, item)))
    }

    fn at_or_past<Relation>(
        item: &SourceItem<Self::Event, Self::Commit, Relation>,
        boundary: Self::Boundary,
    ) -> bool {
        Guard::at_or_past(item, boundary)
    }
}

/// Why a guarded source could not be built.
#[derive(Debug, Error)]
pub enum GuardConnectError {
    /// The declared tables could not be listed, or the catalog lacks the rules marker.
    #[error("guard catalog: {0}")]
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

/// The live database lacks a table the artifact declares.
#[derive(Debug, Error)]
#[error("the live database lacks the table {table} the translation artifact declares")]
pub struct MissingTable {
    /// The table's stored name.
    pub table: String,
}

/// The catalog every guard of a server judges, the tables it judges, and the
/// catalog the server read from its own database.
pub struct GuardCatalog {
    declared: Arc<PgDieselDatabase>,
    served: Arc<PgDieselDatabase>,
    judged: BTreeSet<TableId>,
    served_ids: Arc<ServedIds>,
}

impl GuardCatalog {
    /// Judge the tables `declared` holds against the database `served` was
    /// read from, whose further tables stay out of the guard.
    ///
    /// # Errors
    ///
    /// [`MissingTable`] naming the first `declared` table `served` lacks.
    pub fn new(
        declared: Arc<PgDieselDatabase>,
        served: Arc<PgDieselDatabase>,
    ) -> Result<Self, MissingTable> {
        let served_ids = (0..)
            .zip(declared.tables())
            .map(|(id, table)| {
                crate::rules::named_like(table, &served)
                    .and_then(|found| TableId::try_from(served.table_id(found)?).ok())
                    .map(|found| (id, found))
                    .ok_or_else(|| MissingTable {
                        table: table.table_name().to_owned(),
                    })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            judged: judged_tables(&declared),
            served_ids: Arc::new(served_ids),
            declared,
            served,
        })
    }

    /// The catalog the artifact declares.
    #[must_use]
    pub const fn declared(&self) -> &Arc<PgDieselDatabase> {
        &self.declared
    }

    /// The catalog read from the live database.
    #[must_use]
    pub const fn served(&self) -> &Arc<PgDieselDatabase> {
        &self.served
    }

    /// The served id of each declared table no extension owns.
    pub(crate) fn deployment_tables(&self) -> impl Iterator<Item = TableId> + '_ {
        self.served_ids
            .iter()
            .zip(self.declared.tables())
            .filter(|(_, table)| !extension_owns(table, &self.declared))
            .map(|((_, served), _)| *served)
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
    let inner = PgStreamingCdcSource::connect(config, PgDieselDatabase::clone(&guard.declared))
        .await
        .map_err(|err| GuardConnectError::Open(err.to_string()))?;
    let (reader, rules) = read_rules_for(&guard.declared, database_url, publication).await?;
    Ok(PendingGuard {
        inner,
        declared: Arc::clone(&guard.declared),
        served_ids: Arc::clone(&guard.served_ids),
        judged: guard.judged.clone(),
        reader,
        rules,
        interval,
    })
}

/// A connected stream whose live rules must be followed before its guard starts.
pub struct PendingGuard {
    inner: PgStreamingCdcSource,
    declared: Arc<PgDieselDatabase>,
    served_ids: Arc<ServedIds>,
    judged: BTreeSet<TableId>,
    reader: BlockingLiveReader<PgLiveCatalog>,
    rules: subql::LiveRules,
    interval: Option<Duration>,
}

impl PendingGuard {
    /// The baseline read on this connection, under the declared ids.
    #[must_use]
    pub const fn rules(&self) -> &subql::LiveRules {
        &self.rules
    }

    /// Start guarding the stream from its accepted live baseline.
    ///
    /// # Errors
    /// Returns the stream or live schema failure.
    pub async fn start(self) -> Result<GuardedSource, GuardConnectError> {
        let marker = subql::catalog_helpers::table_id::<Postgres>(
            &self.declared,
            crate::epoch::POLICY_CHANGES_TABLE,
        )
        .ok_or_else(|| GuardConnectError::Catalog("rules marker is absent".to_owned()))?;
        let served_ids = self.served_ids;
        DriftGuard::new(
            self.inner,
            Arc::unwrap_or_clone(self.declared),
            Some(self.judged),
            self.reader,
            self.interval,
            TokioTimer::new(),
            Some(subql::RulesFollowing::new(self.rules, Some(marker))),
        )
        .await
        .map(|guard| GuardedSource { guard, served_ids })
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
) -> Result<subql::LiveRules, GuardConnectError> {
    read_rules_for(&guard.declared, database_url, publication)
        .await
        .map(|(_, rules)| rules)
}

async fn read_rules_for(
    catalog: &PgDieselDatabase,
    database_url: &str,
    publication: &str,
) -> Result<(BlockingLiveReader<PgLiveCatalog>, subql::LiveRules), GuardConnectError> {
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

fn extension_owns(
    table: &<PgDieselDatabase as sql_traits::prelude::DatabaseLike>::Table,
    catalog: &PgDieselDatabase,
) -> bool {
    matches!(table.extension(catalog), Ok(Some(_)))
}

/// Every table of the catalog but the ones no publication carries, an
/// extension's own and the connetto-schema tables its publication leaves out
/// on purpose, which the server writes and never streams.
fn judged_tables(catalog: &PgDieselDatabase) -> BTreeSet<TableId> {
    let id = |name: &str| subql::catalog_helpers::table_id::<Postgres>(catalog, name);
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
        .filter(|(id, table)| !unpublished.contains(id) && !extension_owns(table, catalog))
        .map(|(id, _)| id)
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
    fn drift(self) -> Option<DriftSignal>;
}

impl StreamSignal for DriftSignal {
    fn drift(self) -> Option<DriftSignal> {
        Some(self)
    }
}

impl StreamSignal for PgRelation {
    fn drift(self) -> Option<DriftSignal> {
        None
    }
}

impl StreamSignal for core::convert::Infallible {
    fn drift(self) -> Option<DriftSignal> {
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
    use super::{ServedIds, judged_tables, served_signal};
    use subql::backend::Postgres;
    use subql::catalog_helpers::table_id;
    use subql::{DriftSignal, Incompatibility};

    #[test]
    fn every_signal_names_its_tables_by_their_served_ids() {
        let served_ids = ServedIds::from([(0, 5), (1, 3)]);
        let reasons = vec![Incompatibility::TableMissing];
        assert_eq!(
            served_signal(
                &served_ids,
                DriftSignal::Refused {
                    table: 0,
                    reasons: reasons.clone()
                }
            ),
            DriftSignal::Refused { table: 5, reasons }
        );
        assert_eq!(
            served_signal(&served_ids, DriftSignal::ChangesLost { table: 1 }),
            DriftSignal::ChangesLost { table: 3 }
        );
        let database =
            connetto_test_harness::catalog("CREATE TABLE items (id INTEGER PRIMARY KEY);");
        assert_eq!(
            served_signal(
                &served_ids,
                DriftSignal::RulesChanged {
                    tables: vec![0, 1],
                    database: database.clone()
                }
            ),
            DriftSignal::RulesChanged {
                tables: vec![5, 3],
                database
            }
        );
    }

    #[test]
    fn settled_table_is_known_to_the_guard() {
        let documents = crate::schema::engine_ddl::<crate::defaults::ConnettoDefaults>(
            "CREATE TABLE public.documents (id INTEGER PRIMARY KEY);",
        );
        let guarded = connetto_test_harness::catalog(&documents);
        assert!(table_id::<Postgres>(&guarded, "connetto_settlements").is_some());
    }

    #[test]
    fn configured_settled_table_is_known_to_the_guard() {
        let documents = crate::schema::engine_ddl::<crate::defaults::ConnettoDefaults>(
            "CREATE SCHEMA writer_drift; CREATE TABLE writer_drift.app_settled (writer BIGINT, seq BIGINT, PRIMARY KEY (writer, seq));",
        );
        let guarded = connetto_test_harness::catalog(&documents);
        assert!(table_id::<Postgres>(&guarded, "writer_drift.app_settled").is_some());
    }

    #[test]
    fn the_guard_judges_published_and_deployment_tables_only() {
        let documents = crate::schema::engine_ddl::<crate::defaults::ConnettoDefaults>(
            "CREATE TABLE public.documents (id INTEGER PRIMARY KEY);",
        );
        let catalog = connetto_test_harness::catalog(&documents);
        let judged = judged_tables(&catalog);
        let id = |name: &str| table_id::<Postgres>(&catalog, name).expect(name);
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
        );
        let original = connetto_test_harness::catalog(&documents);
        let guarded = connetto_test_harness::catalog(&documents);
        for table in [
            "public.zebra",
            "public.apple",
            crate::epoch::POLICY_CHANGES_TABLE,
        ] {
            assert_eq!(
                table_id::<Postgres>(&original, table),
                table_id::<Postgres>(&guarded, table)
            );
        }
        assert!(table_id::<Postgres>(&guarded, crate::epoch::POLICY_CHANGES_TABLE).is_some());
    }
}
