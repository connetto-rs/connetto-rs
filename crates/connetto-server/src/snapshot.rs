//! Backend-read initial snapshots.
//!
//! Fills the [`SnapshotSource`](crate::session::SnapshotSource) seam with a real
//! Postgres read: run the subscription's `SELECT` on the backend, take each
//! result column as its raw Postgres binary bytes, and encode the rows into an
//! insert-patchset with [`subql::emit::pgbinary_patchset`]. The rows and the LSN
//! are read in one read-only repeatable-read transaction, so the snapshot cursor
//! names a consistent WAL position. The client applies the patchset, then live
//! patches with a greater cursor land on top.
//!
//! Reading binary and lowering it through the same encoder the CDC path uses
//! (`pgbinary_patchset` shares the catalog wire-type source with
//! `pgoutput_patchset`) makes the snapshot and the live stream agree on every
//! value by construction: a `uuid` snapshots as the same 16-byte
//! [`Value::Blob`](sqlite_diff_rs::Value) the replication path emits, so a row
//! present in both a snapshot and a later CDC patch has one identity, not two.
//! connetto carries no per-type wire knowledge of its own: both the catalog walk
//! and the per-column decode live in `subql`.
//!
//! `subql`'s async connector does not implement row reads (`execute_rows` is
//! reserved for total row re-execution), so the materializer owns this read, as
//! the boundary intends. No SQLite lives on the backend: the catalog supplies
//! the column order and primary key for the patchset shape.

use connetto_core::Principal;
use sqlparser::ast::{SelectItem, SetExpr, Statement, TableFactor};
use sqlparser::dialect::PostgreSqlDialect;
use sqlparser::parser::Parser;
use subql::TableId;
use subql::backend::{Postgres, Value};

/// Failure surfaced while producing a snapshot.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    /// The Postgres DDL handed to a `from_ddl` constructor did not parse.
    #[error("catalog parse failed: {0}")]
    Catalog(String),
    /// The subscription SQL could not be parsed to find its table.
    #[error("could not read the subscription table: {0}")]
    Sql(String),
    /// Building the insert-patchset from the binary rows failed.
    #[error("patchset build failed: {0}")]
    Encode(String),
    /// The backend read failed.
    #[error("backend read failed: {0}")]
    Backend(String),
    /// Postgres cancelled the read at the tier's time limit.
    ///
    /// Separate from [`Backend`](Self::Backend) because a read that ran out of
    /// time is a refusal rather than an outage: the replacement path retries a
    /// failure and would meet the same limit every time, so it has to end the
    /// subscription instead (R81 decision 3, applied to the row path R58 built).
    #[error("the read ran past its {0:?} limit")]
    TimedOut(core::time::Duration),
}

/// Extract the single table a `SELECT` reads from, as its bare catalog name.
///
/// The translated SQL quotes identifiers, so this takes the ident value,
/// never its rendering, and the last dotted segment so a schema-qualified
/// table resolves to the name the catalog knows.
///
/// # Errors
///
/// [`SnapshotError::Sql`] when the statement is not a plain single-table
/// `SELECT`.
pub(crate) fn table_from_select(sql: &str) -> Result<String, SnapshotError> {
    let statements = Parser::parse_sql(&PostgreSqlDialect {}, sql)
        .map_err(|err| SnapshotError::Sql(err.to_string()))?;
    let Some(Statement::Query(query)) = statements.into_iter().next() else {
        return Err(SnapshotError::Sql("expected a SELECT statement".into()));
    };
    let SetExpr::Select(select) = *query.body else {
        return Err(SnapshotError::Sql("expected a plain SELECT".into()));
    };
    let Some(from) = select.from.first() else {
        return Err(SnapshotError::Sql("SELECT has no FROM clause".into()));
    };
    match &from.relation {
        TableFactor::Table { name, .. } => name
            .0
            .last()
            .and_then(|part| part.as_ident())
            .map(|ident| ident.value.clone())
            .ok_or_else(|| SnapshotError::Sql("unsupported FROM relation".into())),
        _ => Err(SnapshotError::Sql("unsupported FROM relation".into())),
    }
}

/// Whether the `SELECT`'s own projection returns every column in `columns`,
/// which decides whether a read of it can be paged (R58).
///
/// A page is a wrap around the subscription's query, so the wrap can only
/// name columns the inner query returns. A wildcard returns all of them. An
/// explicit list is compared on the column's own name, taking an alias where
/// one is written and the last segment of a qualified name otherwise, which
/// is the shape the reverse translation emits.
///
/// A query this cannot parse is treated as exposing nothing, so the read
/// stays a single capped page rather than being wrapped in a predicate
/// Postgres would refuse.
pub(crate) fn projection_exposes(sql: &str, columns: &[String]) -> bool {
    if columns.is_empty() {
        return false;
    }
    let Ok(statements) = Parser::parse_sql(&PostgreSqlDialect {}, sql) else {
        return false;
    };
    let Some(Statement::Query(query)) = statements.into_iter().next() else {
        return false;
    };
    let SetExpr::Select(select) = *query.body else {
        return false;
    };
    let mut named = Vec::with_capacity(select.projection.len());
    for item in &select.projection {
        match item {
            SelectItem::Wildcard(_) | SelectItem::QualifiedWildcard(..) => return true,
            SelectItem::ExprWithAlias { alias, .. } => named.push(alias.value.clone()),
            SelectItem::UnnamedExpr(expr) => match expr {
                sqlparser::ast::Expr::Identifier(ident) => named.push(ident.value.clone()),
                sqlparser::ast::Expr::CompoundIdentifier(parts) => {
                    if let Some(last) = parts.last() {
                        named.push(last.value.clone());
                    }
                }
                _ => {}
            },
            // Anything else names no plain column, so it cannot carry a key.
            SelectItem::ExprWithAliases { .. } => {}
        }
    }
    columns
        .iter()
        .all(|column| named.iter().any(|name| name == column))
}

/// The alias the page wrap gives the subscription's own query.
///
/// Long enough that it cannot collide with a deployment's own table name,
/// which would shadow it inside the wrap's `WHERE`.
const PAGE_ALIAS: &str = "connetto_page";

/// Wrap `inner` as one page: at most `cap` rows, ordered by the key the page
/// resumes on, past `after` when a previous page named one.
///
/// Textual rather than an AST rewrite (R58 decision 4): the translation
/// already refuses anything but a single statement, so an inner query is safe
/// to wrap without understanding it, and Postgres flattens the wrap. The
/// predicate is a keyset comparison and never an `OFFSET`, because offset
/// paging costs O(offset) per page: measured at 703 ms for the thousandth
/// page of a two-million-row table against 0.377 ms for a keyset page at any
/// position.
///
/// With no key columns the page carries no ordering and no resume point, so
/// it is one capped read that refuses when it comes back full.
pub(crate) fn page_sql(
    inner: &str,
    key_columns: &[String],
    after: Option<&str>,
    cap: u32,
) -> String {
    if key_columns.is_empty() {
        return format!("SELECT * FROM ({inner}) {PAGE_ALIAS} LIMIT {cap}");
    }
    let order = key_columns
        .iter()
        .map(|name| connetto_core::quote_ident(name))
        .collect::<Vec<_>>()
        .join(", ");
    match after {
        Some(predicate) => format!(
            "SELECT * FROM ({inner}) {PAGE_ALIAS} WHERE {predicate} ORDER BY {order} LIMIT {cap}"
        ),
        None => format!("SELECT * FROM ({inner}) {PAGE_ALIAS} ORDER BY {order} LIMIT {cap}"),
    }
}

/// One row of the source database, read back completely.
pub struct SourceRow {
    /// Catalog id of the table the row belongs to.
    pub table_id: TableId,
    /// The row's values, in catalog column order.
    pub values: Vec<Value<Postgres>>,
    /// The table's primary-key columns, the ones a write naming this row
    /// by its key reads.
    pub key: Vec<subql::ColumnId>,
}

/// Reads one row of the source database, completely, as the caller.
///
/// The minting path is handed a key rather than a row, and the visibility
/// question is about the row, so the row is read before the question is asked.
/// The read runs as the caller, so a row the caller may not see is
/// indistinguishable from one that is not there and minting cannot be turned
/// into a probe for rows.
#[expect(
    async_fn_in_trait,
    reason = "the futures are bound by MaybeSend, which is Send on native, so the auto trait warning does not apply"
)]
pub trait RowSource<Key = String> {
    /// Failure to reach the row, as distinct from not finding one.
    type Error: core::fmt::Display;

    /// The catalog declaring the columns of the rows it reads.
    type Catalog: sql_traits::prelude::DatabaseLike;

    /// The catalog a view of a row it read decodes the row's cells against.
    fn catalog(&self) -> &Self::Catalog;

    /// The row `key` names in `table`, or [`None`] when the caller sees none.
    async fn read_row(
        &self,
        caller: &Principal<Key>,
        table: &str,
        key: &[Value<Postgres>],
    ) -> Result<Option<SourceRow>, Self::Error>;
}

pub use pg::PgSnapshotSource;
pub(crate) use pg::{BinaryRows, attach_binds};

mod pg {
    use diesel::row::{Field, NamedRow, Row};
    use diesel::sql_types::{BigInt, Binary, Double, Nullable, Numeric, Text};
    use diesel::{ExpressionMethods, QueryDsl, QueryableByName, sql_query};
    use diesel_async::pooled_connection::bb8::Pool;
    use diesel_async::{AsyncConnection, AsyncConnectionCore, AsyncPgConnection, RunQueryDsl};
    use sqlite_diff_rs::PatchsetOp;
    use sqlparser::dialect::PostgreSqlDialect;
    use subql::backend::{Postgres, Value};
    use subql::{
        ColumnId, DatabaseLike, ParserDB, PgCommitPosition, PgLsn, TableId, catalog_helpers,
    };

    use connetto_core::{Cursor, Principal};

    use super::{
        RowSource, SnapshotError, SourceRow, page_sql, projection_exposes, table_from_select,
    };
    use crate::capability::{BindingSettings, CallerBinding};
    use crate::catalog_shapes::CatalogShapes;
    use crate::key_filter::KeyFilter;
    use crate::session::{
        PageKey, PageSpec, SnapshotEstimate, SnapshotPage, SnapshotSource, TermSeedRead,
    };
    use connetto_core::auth::CapabilityKey;
    use connetto_core::quote_ident;

    /// A [`SnapshotSource`] that reads initial rows from Postgres over a
    /// bb8-pooled `AsyncPgConnection`.
    pub struct PgSnapshotSource<DB = ParserDB> {
        pool: Pool<AsyncPgConnection>,
        catalog: DB,
        /// Every catalog table's columns, which a row read projects.
        shapes: CatalogShapes,
        /// How a policy reads the caller.
        binding: BindingSettings,
        /// The publication the change stream reads, when the deployment named
        /// it, so a membership term's table can be verified as replicated at
        /// registration (R27). Without one, every membership term is refused.
        publication: Option<std::sync::Arc<str>>,
    }

    impl PgSnapshotSource<ParserDB> {
        /// Build over a connection pool and a Postgres DDL catalog.
        ///
        /// # Errors
        ///
        /// [`SnapshotError::Catalog`] when the DDL does not parse or cannot
        /// name a table's columns.
        pub fn from_ddl(
            pool: Pool<AsyncPgConnection>,
            pg_ddl: &str,
        ) -> Result<Self, SnapshotError> {
            let catalog = ParserDB::parse(&PostgreSqlDialect {}, pg_ddl)
                .map_err(|err| SnapshotError::Catalog(format!("{err:?}")))?;
            Self::new(pool, catalog)
        }
    }

    impl<DB> PgSnapshotSource<DB> {
        /// Read the caller's identity from `setting` rather than the default.
        ///
        /// The share-key setting has been the application's choice since R4; this
        /// is its counterpart, so an application fitting connetto into rules that
        /// already name things its own way can rename both.
        #[must_use]
        pub fn with_user_setting(mut self, setting: impl Into<std::sync::Arc<str>>) -> Self {
            self.binding = self.binding.with_user(setting.into());
            self
        }

        /// Bind `unset` the way the deployment's policies read an absent
        /// caller, `''` for a setting they may find unset.
        #[must_use]
        pub fn with_unset_settings(mut self, unset: connetto_core::auth::UnsetSettings) -> Self {
            self.binding = self.binding.with_unset(unset);
            self
        }

        /// Switch every caller's transaction to the role `kind_roles` names
        /// for the caller's kind. A source on the owner pool names none.
        #[must_use]
        pub fn with_kind_roles(mut self, kind_roles: connetto_core::KindRoles) -> Self {
            self.binding = self.binding.with_kind_roles(kind_roles);
            self
        }

        /// Name the publication the change stream reads, so a membership
        /// term's table can be verified as replicated at registration (R27).
        #[must_use]
        pub fn with_publication(mut self, publication: impl Into<std::sync::Arc<str>>) -> Self {
            self.publication = Some(publication.into());
            self
        }
    }

    /// One page's read, resolved: the table it names, the key it resumes on,
    /// whether it can resume at all, and the query to run.
    struct PagePlan<'a> {
        /// The table the subscription reads, as the catalog names it.
        table: String,
        /// Its catalog id.
        table_id: TableId,
        /// Its primary-key column ordinals, in key order.
        key: Vec<ColumnId>,
        /// Whether the query's own projection carries the key, without which
        /// no wrap can resume past a row.
        pageable: bool,
        /// The wrapped query, binds attached.
        query: Boxed<'a>,
    }

    impl<DB: DatabaseLike> PgSnapshotSource<DB> {
        /// Build over a connection pool and an existing catalog.
        ///
        /// # Errors
        ///
        /// [`SnapshotError::Catalog`] when the catalog cannot name a table's
        /// columns.
        pub fn new(pool: Pool<AsyncPgConnection>, catalog: DB) -> Result<Self, SnapshotError> {
            let shapes = CatalogShapes::of(&catalog)
                .map_err(|err| SnapshotError::Catalog(err.to_string()))?;
            Ok(Self {
                pool,
                catalog,
                shapes,
                binding: BindingSettings::default(),
                publication: None,
            })
        }

        /// Resolve one page's read: the key it orders and resumes on, and the
        /// wrap around the subscription's own query.
        fn plan_page<'a>(
            &self,
            select_sql: &str,
            binds: &[Value<Postgres>],
            page: &PageSpec,
        ) -> Result<PagePlan<'a>, SnapshotError> {
            let table = table_from_select(select_sql)?;
            let table_id = catalog_helpers::table_id::<Postgres, _>(&self.catalog, &table)
                .ok_or_else(|| {
                    SnapshotError::Backend(format!("the catalog does not know table {table}"))
                })?;
            let key =
                catalog_helpers::primary_key_columns(&self.catalog, table_id).unwrap_or_default();
            let names: Vec<String> = key
                .iter()
                .filter_map(|column| {
                    catalog_helpers::column_name::<Postgres, _>(&self.catalog, table_id, *column)
                })
                .collect();
            // A wrap can only name what the inner query returns, so a
            // projection without the key is read as one capped page and
            // refused when it fills (R58).
            let pageable = names.len() == key.len()
                && projection_exposes(select_sql, &names)
                && !key.is_empty();
            let key_columns = if pageable { names } else { Vec::new() };
            let resume = match &page.after {
                Some(after) if pageable => KeyFilter::after(
                    &self.catalog,
                    table_id,
                    &table,
                    binds.len() + 1,
                    |position, _| {
                        Ok(after
                            .values
                            .get(position)
                            .cloned()
                            .unwrap_or(Value::Missing))
                    },
                )
                .map_err(|err| SnapshotError::Backend(err.to_string()))?,
                _ => None,
            };
            // One row past the page, so a page that fills says whether there
            // is a next one without a second query.
            let sql = page_sql(
                select_sql,
                &key_columns,
                resume.as_ref().map(KeyFilter::predicate),
                page.max_rows.max(1).saturating_add(1),
            );
            // The translated query carries `$N` placeholders, so the binds go
            // on first and the resume key takes the numbers after them. A NULL
            // bind has no inherent type and rides as nullable text, which
            // diesel-rendered queries never produce (they render IS NULL
            // instead of binding NULL).
            let mut query = attach_binds(sql_query(sql).into_boxed::<diesel::pg::Pg>(), binds)
                .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            if let Some(resume) = &resume {
                query = resume.bind(query);
            }
            Ok(PagePlan {
                table,
                table_id,
                key,
                pageable,
                query,
            })
        }
    }

    /// One backend result set read in Postgres binary: the column names once,
    /// and the raw wire bytes per row, `None` for a SQL NULL.
    ///
    /// The read is dynamic (the subscription's projection is not known at
    /// compile time), so it walks the diesel [`Row`] API by ordinal rather than
    /// deriving a typed row. `field.value()` hands back the exact bytes
    /// tokio-postgres received in binary format, which is what
    /// [`subql::emit::pgbinary_patchset`] decodes.
    ///
    /// The names live beside the rows rather than inside each one. Every row of
    /// one result carries the same names, so deserializing them per row
    /// allocated a copy per row and read only the first set (R58 review): a
    /// page of a million narrow rows paid a million allocations to say the same
    /// five words.
    #[derive(Default)]
    pub(crate) struct BinaryRows {
        names: Vec<String>,
        rows: Vec<Vec<Option<Vec<u8>>>>,
    }

    impl BinaryRows {
        /// Read every row of `query` as raw Postgres binary.
        ///
        /// Uses diesel-async's own row stream rather than a deserialized row
        /// type, because the column names are on the row and a deserialized
        /// type has nowhere to put them once.
        pub(crate) async fn load(
            conn: &mut AsyncPgConnection,
            query: Boxed<'_>,
        ) -> Result<Self, diesel::result::Error> {
            use futures_util::StreamExt as _;

            let mut stream = Box::pin(AsyncConnectionCore::load(conn, query).await?);
            let mut read = Self::default();
            while let Some(row) = stream.next().await {
                let row = row?;
                let arity = Row::field_count(&row);
                if read.names.is_empty() {
                    read.names = (0..arity)
                        .map(|ordinal| {
                            Row::get(&row, ordinal)
                                .and_then(|field| field.field_name().map(ToOwned::to_owned))
                                .unwrap_or_default()
                        })
                        .collect();
                }
                let mut cells = Vec::with_capacity(arity);
                for ordinal in 0..arity {
                    let field = Row::get(&row, ordinal).ok_or(
                        diesel::result::Error::DeserializationError(Box::new(
                            diesel::result::UnexpectedEndOfRow,
                        )),
                    )?;
                    cells.push(field.value().map(|value| value.as_bytes().to_vec()));
                }
                read.rows.push(cells);
            }
            Ok(read)
        }

        /// The column names as the encoder wants them.
        pub(crate) fn column_names(&self) -> Vec<&str> {
            self.names.iter().map(String::as_str).collect()
        }

        /// The rows as the encoder wants them.
        pub(crate) fn cells(&self) -> Vec<Vec<Option<&[u8]>>> {
            self.rows
                .iter()
                .map(|row| row.iter().map(|cell| cell.as_deref()).collect())
                .collect()
        }

        /// How many rows the read held.
        pub(crate) fn row_count(&self) -> usize {
            self.rows.len()
        }

        /// The raw wire bytes per row, the download's width budget counts these.
        pub(crate) fn row_widths(&self) -> Vec<usize> {
            self.rows
                .iter()
                .map(|row| {
                    row.iter()
                        .map(|cell| cell.as_deref().map_or(0, <[u8]>::len))
                        .sum()
                })
                .collect()
        }
    }

    #[derive(QueryableByName)]
    struct LsnRow {
        #[diesel(sql_type = Text)]
        lsn: String,
    }

    /// A page's cursor: where the read sits, before every commit it did not see, which is ordinal 0 of that commit, then its fence, naming the ones below that position it did not see either. Empty when Postgres printed a position this cannot read.
    fn page_cursor(lsn: &str, fence: &FenceRow) -> Vec<u8> {
        let fence = PgLsn::parse(&fence.lsn)
            .and_then(|insert_lsn| crate::fence::ReadFence::parse(&fence.snapshot, insert_lsn));
        PgLsn::parse(lsn)
            .map(|lsn| {
                crate::fence::snapshot_cursor(PgCommitPosition::before_commit(lsn), fence.as_ref())
            })
            .unwrap_or_default()
    }

    /// A read's snapshot as Postgres prints it, and the WAL insert position read inside it.
    #[derive(QueryableByName)]
    struct FenceRow {
        #[diesel(sql_type = Text)]
        snapshot: String,
        #[diesel(sql_type = Text)]
        lsn: String,
    }

    /// One `EXPLAIN (FORMAT JSON)` row.
    ///
    /// Read by ordinal because the column Postgres names it, `QUERY PLAN`,
    /// carries a space and cannot be a diesel field attribute. The value is
    /// text even under `FORMAT JSON`.
    struct PlanRow {
        plan: String,
    }

    impl QueryableByName<diesel::pg::Pg> for PlanRow {
        fn build<'a>(row: &impl NamedRow<'a, diesel::pg::Pg>) -> diesel::deserialize::Result<Self> {
            let field = Row::get(row, 0).ok_or(diesel::result::UnexpectedEndOfRow)?;
            let bytes = field.value().map_or(&[][..], |value| value.as_bytes());
            Ok(Self {
                plan: String::from_utf8(bytes.to_vec())?,
            })
        }
    }

    /// The table's physical bytes per row, including what is stored out of
    /// line.
    #[derive(QueryableByName)]
    struct WidthRow {
        #[diesel(sql_type = BigInt)]
        bytes: i64,
    }

    /// Read the planner's predicted rows and average row width out of one
    /// `EXPLAIN (FORMAT JSON)` plan.
    ///
    /// One round trip yields both, which is what makes deriving a row cap from
    /// a byte budget free (R58 decision 3). A plan missing either number reads
    /// as zero, and a zero width sizes the first page from the budget alone
    /// (`page_rows` divides by `width.max(1)`), which the physical width below
    /// and then the first page's own measurement correct. Postgres always
    /// reports a width, so this is the shape of the fallback rather than a
    /// path anything takes.
    fn plan_estimate(plan: &str) -> Result<SnapshotEstimate, SnapshotError> {
        let parsed: serde_json::Value = serde_json::from_str(plan)
            .map_err(|err| SnapshotError::Backend(format!("the plan did not parse: {err}")))?;
        let node = parsed
            .get(0)
            .and_then(|entry| entry.get("Plan"))
            .ok_or_else(|| SnapshotError::Backend("the plan carried no root node".into()))?;
        let rows = node
            .get("Plan Rows")
            .and_then(serde_json::Value::as_f64)
            .unwrap_or_default();
        let width = node
            .get("Plan Width")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or_default();
        Ok(SnapshotEstimate {
            rows,
            width: u32::try_from(width).unwrap_or(u32::MAX),
        })
    }

    /// One raw query with its binds still to be attached.
    type Boxed<'a> =
        diesel::query_builder::BoxedSqlQuery<'a, diesel::pg::Pg, diesel::query_builder::SqlQuery>;

    /// Attach `binds` to `query` in placeholder order, each as its Postgres
    /// type.
    ///
    /// # Errors
    ///
    /// [`diesel::result::Error::SerializationError`] for a value with no
    /// parameter form here, which no client bind decodes to.
    pub(crate) fn attach_binds<'a>(
        query: Boxed<'a>,
        binds: &[Value<Postgres>],
    ) -> Result<Boxed<'a>, diesel::result::Error> {
        binds.iter().try_fold(query, |query, bind| {
            Ok(match bind {
                Value::Null => query.bind::<Nullable<Text>, _>(None::<String>),
                Value::Int(value) => query.bind::<BigInt, _>(*value),
                Value::Float(value) => query.bind::<Double, _>(*value),
                Value::String(value) => query.bind::<Text, _>(value.clone()),
                Value::Bytes(value) => query.bind::<Binary, _>(value.clone()),
                Value::Uuid(value) => query
                    .bind::<diesel::sql_types::Uuid, _>(uuid::Uuid::from_bytes(*value.as_bytes())),
                Value::Decimal(value) => {
                    query.bind::<Numeric, _>(bigdecimal::BigDecimal::try_from(value).map_err(
                        |error| diesel::result::Error::SerializationError(Box::new(error)),
                    )?)
                }
                other => {
                    return Err(diesel::result::Error::SerializationError(
                        format!(
                            "a {:?} bind has no Postgres parameter form",
                            other.scalar_kind()
                        )
                        .into(),
                    ));
                }
            })
        })
    }

    impl<DB, Key> RowSource<Key> for PgSnapshotSource<DB>
    where
        DB: DatabaseLike + Send + Sync,
        Key: CapabilityKey,
    {
        type Error = SnapshotError;
        type Catalog = DB;

        fn catalog(&self) -> &DB {
            &self.catalog
        }

        async fn read_row(
            &self,
            caller: &Principal<Key>,
            table: &str,
            key: &[Value<Postgres>],
        ) -> Result<Option<SourceRow>, SnapshotError> {
            let Some(table_id) = catalog_helpers::table_id::<Postgres, _>(&self.catalog, table)
            else {
                return Ok(None);
            };
            let filter = KeyFilter::build(&self.catalog, table_id, table, |position, _| {
                Ok(key.get(position).cloned().unwrap_or(Value::Missing))
            })
            .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            let Some(filter) = filter else {
                return Ok(None);
            };
            // Raw SQL for the same reason the read filter is: the table and its
            // columns come from the deployment's runtime DDL, so no `table!`
            // schema names them. The projection is the catalog's columns.
            let sql = format!(
                "SELECT {} FROM {} WHERE {}",
                self.shapes.select_list(table_id),
                quote_ident(table),
                filter.predicate(),
            );
            let query = filter.bind(sql_query(sql).into_boxed::<diesel::pg::Pg>());
            let binding = CallerBinding::of(caller, &self.binding);
            let mut conn = self
                .pool
                .get()
                .await
                .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            let read = conn
                .transaction::<BinaryRows, diesel::result::Error, _>(async move |c| {
                    sql_query("SET TRANSACTION READ ONLY").execute(c).await?;
                    binding.apply(c).await?;
                    BinaryRows::load(c, query).await
                })
                .await
                .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            let cells = read.cells();
            let Some(row) = cells.into_iter().next() else {
                return Ok(None);
            };
            // Lower through the same encoder the snapshot uses, so a value read
            // here and the same value delivered to a client are one value. The
            // builder's ops are the encoder's own, so nothing is serialized and
            // parsed back to reach them.
            let built = subql::emit::pgbinary_patchset_builder::<Postgres, _>(
                &self.catalog,
                table,
                &read.column_names(),
                &[row],
            )
            .map_err(|err| SnapshotError::Encode(err.to_string()))?;
            let Some(PatchsetOp::Insert { values, .. }) = built.iter().next() else {
                return Err(SnapshotError::Encode(
                    "the row encoder produced no insert".into(),
                ));
            };
            let key = catalog_helpers::primary_key_columns(&self.catalog, table_id)
                .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            Ok(Some(SourceRow {
                table_id,
                values: crate::pk::row_from_wire(&self.catalog, table_id, values),
                key,
            }))
        }
    }

    impl<DB, Key> SnapshotSource<Key> for PgSnapshotSource<DB>
    where
        DB: DatabaseLike + Send + Sync,
        Key: CapabilityKey,
    {
        type Error = SnapshotError;

        async fn estimate(
            &self,
            select_sql: &str,
            binds: &[Value<Postgres>],
            caller: &Principal<Key>,
        ) -> Result<SnapshotEstimate, Self::Error> {
            let table = table_from_select(select_sql)?;
            let binding = CallerBinding::of(caller, &self.binding);
            // The plan is asked for as the caller, because row-level security
            // changes what the planner expects to return.
            let query = attach_binds(
                sql_query(format!("EXPLAIN (FORMAT JSON) {select_sql}"))
                    .into_boxed::<diesel::pg::Pg>(),
                binds,
            )
            .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            // Measured 2026-08-21, and it decides the shape of this method: the
            // planner's own width counts a value stored out of line as its
            // pointer, so a table of four-kilobyte rows predicted 22 bytes a
            // row. Sizing a page from that alone would fetch a thousand times
            // the budget. The table's physical size over its row count includes
            // what is stored out of line, so the wider of the two is used, and
            // a table whose row count is unknown reads as one row wide, which
            // errs towards a small page.
            //
            // The name is bare, because the catalog knows tables by their bare
            // name, so `regclass` resolves it through the reading role's own
            // search path, and a deployment whose tables sit outside that path
            // resolves nothing. So this read is an improvement to the estimate
            // rather than a condition of serving: it runs on its own and its
            // failure costs the physical half, never the subscription.
            let physical = sql_query(
                "SELECT CASE WHEN c.reltuples > 0 \
                 THEN (pg_table_size(c.oid) / c.reltuples)::bigint \
                 ELSE pg_table_size(c.oid)::bigint END AS bytes \
                 FROM pg_class c WHERE c.oid = $1::regclass",
            )
            .into_boxed::<diesel::pg::Pg>()
            .bind::<Text, _>(table.clone());
            let mut conn = self
                .pool
                .get()
                .await
                .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            let plan = conn
                .transaction::<PlanRow, diesel::result::Error, _>(async move |c| {
                    sql_query("SET TRANSACTION READ ONLY").execute(c).await?;
                    binding.apply(c).await?;
                    query.get_result(c).await
                })
                .await
                .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            let physical = conn
                .transaction::<WidthRow, diesel::result::Error, _>(async move |c| {
                    sql_query("SET TRANSACTION READ ONLY").execute(c).await?;
                    physical.get_result(c).await
                })
                .await;
            let mut estimate = plan_estimate(&plan.plan)?;
            match physical {
                Ok(physical) => {
                    estimate.width = estimate
                        .width
                        .max(u32::try_from(physical.bytes.max(0)).unwrap_or(u32::MAX));
                }
                Err(err) => {
                    tracing::debug!(
                        table = %table,
                        error = %err,
                        "the table's physical size is unreadable, so the page is sized from the planner's width alone and then from what the first page measures"
                    );
                }
            }
            Ok(estimate)
        }

        async fn snapshot_page(
            &self,
            select_sql: &str,
            binds: &[Value<Postgres>],
            caller: &Principal<Key>,
            page: &PageSpec,
        ) -> Result<SnapshotPage, Self::Error> {
            let plan = self.plan_page(select_sql, binds, page)?;
            let PagePlan {
                table,
                table_id,
                key,
                pageable,
                query,
            } = plan;
            let max_rows = page.max_rows.max(1);
            let binding = CallerBinding::of(caller, &self.binding);
            // Both ends of this number are traps, so one helper owns them: zero
            // reads as no limit at all, and the setting's own range is a signed
            // 32-bit integer (R81).
            let timeout_ms = crate::reexec::statement_timeout_ms(page.timeout);
            let mut conn = self
                .pool
                .get()
                .await
                .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            // Read before the transaction, so the cursor never counts a change the snapshot below cannot see.
            let lsn: LsnRow = sql_query("SELECT pg_current_wal_lsn()::text AS lsn")
                .get_result(&mut conn)
                .await
                .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            let lsn = lsn.lsn;
            let (read, fence) = conn
                .transaction::<(BinaryRows, FenceRow), diesel::result::Error, _>(async move |c| {
                    // Successive pages are separate moments by design (R58
                    // decision 9): a page is read after every frame already
                    // sent, so it can never carry a value older than one the
                    // client has applied.
                    sql_query("SET TRANSACTION READ ONLY ISOLATION LEVEL REPEATABLE READ")
                        .execute(c)
                        .await?;
                    // The first statement takes the snapshot the page is read under, so this names exactly it.
                    let fence: FenceRow = sql_query(
                        "SELECT pg_current_snapshot()::text AS snapshot, \
                         pg_current_wal_insert_lsn()::text AS lsn",
                    )
                    .get_result(c)
                    .await?;
                    // The row cap bounds connetto's memory and the wire and
                    // not Postgres's work: a sort on an unindexed column
                    // reads the whole table to return a capped page, so the
                    // dimension the cap leaves open is bounded here.
                    sql_query(format!("SET LOCAL statement_timeout = {timeout_ms}"))
                        .execute(c)
                        .await?;
                    // Establish the requesting caller's RLS context so the
                    // read returns only rows it may see.
                    binding.apply(c).await?;
                    Ok((BinaryRows::load(c, query).await?, fence))
                })
                .await
                .map_err(|err| {
                    if crate::reexec::diesel_failure(&err) == crate::reexec::ReadFailure::Timeout {
                        SnapshotError::TimedOut(page.timeout)
                    } else {
                        SnapshotError::Backend(err.to_string())
                    }
                })?;

            // A page that filled is reported as filled whether or not it can
            // resume, so the caller refuses a read it cannot page rather than
            // taking these rows for a complete answer.
            let filled = read.rows.len() > max_rows as usize;
            let rows = &read.rows[..read.rows.len().min(max_rows as usize)];
            let sizes = rows.iter().map(|row| {
                row.iter()
                    .map(|cell| cell.as_ref().map_or(0, |value| value.len() as u64))
                    .sum::<u64>()
            });
            let (widest_row, bytes) = sizes.fold((0, 0), |(widest, total): (u64, u64), size| {
                (widest.max(size), total.saturating_add(size))
            });
            // A zero-row page carries no names either, and the encoder returns
            // an empty patchset for that, which is correct (nothing to insert).
            let row_cells: Vec<Vec<Option<&[u8]>>> = rows
                .iter()
                .map(|row| row.iter().map(|cell| cell.as_deref()).collect())
                .collect();
            let built = subql::emit::pgbinary_patchset_builder::<Postgres, _>(
                &self.catalog,
                &table,
                &read.column_names(),
                &row_cells,
            )
            .map_err(|err| SnapshotError::Encode(err.to_string()))?;
            let next = if filled && pageable {
                let Some(PatchsetOp::Insert { values, .. }) = built.iter().last() else {
                    return Err(SnapshotError::Encode(
                        "a filled page produced no insert to resume from".into(),
                    ));
                };
                let row = crate::pk::row_from_wire(&self.catalog, table_id, values);
                Some(PageKey {
                    values: key
                        .iter()
                        .map(|column| {
                            row.get(usize::from(*column))
                                .cloned()
                                .unwrap_or(Value::Missing)
                        })
                        .collect(),
                })
            } else {
                None
            };
            let cursor = page_cursor(&lsn, &fence);
            Ok(SnapshotPage {
                patchset: built.build(),
                cursor: Cursor::new(cursor),
                next,
                filled,
                widest_row,
                rows: u32::try_from(rows.len()).unwrap_or(u32::MAX),
                bytes,
            })
        }

        async fn term_seed(
            &self,
            seed_sql: &str,
            member_table: &str,
            member_subject: &str,
            member_keys: &[String],
            caller: &Principal<Key>,
        ) -> Result<Option<TermSeedRead>, SnapshotError> {
            let binding = CallerBinding::of(caller, &self.binding);
            let seed = seed_sql.to_owned();
            let probe_table = member_table.to_owned();
            let publication = self.publication.clone();
            let mut conn = self
                .pool
                .get()
                .await
                .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            let (read, published) = conn
                .transaction::<(BinaryRows, Option<bool>), diesel::result::Error, _>(
                    async move |c| {
                        sql_query("SET TRANSACTION READ ONLY").execute(c).await?;
                        // The caller's own binding, so the seed and the
                        // snapshot answer from the same identity by
                        // construction.
                        binding.apply(c).await?;
                        // Raw SQL for the same reason the snapshot read is:
                        // the query text and the table it reads come from the
                        // deployment's runtime DDL, so no `table!` schema can
                        // name them at compile time.
                        let read =
                            BinaryRows::load(c, sql_query(seed).into_boxed::<diesel::pg::Pg>())
                                .await?;
                        // The publication probe is typed against preflight's
                        // modelled catalog view, in the same transaction as
                        // the seed so the two answers name one moment.
                        let published = match publication {
                            Some(publication) => {
                                use crate::preflight::pg_publication_tables as pubs;
                                let present: bool = diesel::select(diesel::dsl::exists(
                                    pubs::table
                                        .filter(pubs::pubname.eq(&*publication))
                                        .filter(pubs::tablename.eq(&probe_table)),
                                ))
                                .get_result(c)
                                .await?;
                                Some(present)
                            }
                            None => None,
                        };
                        Ok((read, published))
                    },
                )
                .await
                .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            // Lower through the same encoder the snapshot uses, so a seed
            // cell and the same value delivered on the change path are one
            // value, and the term lookup keyed by it matches. The encoder
            // writes each cell at its catalog ordinal and leaves every column
            // the seed did not project absent, so each projected column is
            // found by name and never by result position.
            let column_names = read.column_names();
            let cells = read.cells();
            let mut rows = Vec::with_capacity(cells.len());
            if !cells.is_empty() {
                let member_table_id =
                    catalog_helpers::table_id::<Postgres, _>(&self.catalog, member_table)
                        .ok_or_else(|| {
                            SnapshotError::Encode(format!(
                                "the membership table {member_table} is not in the catalog"
                            ))
                        })?;
                // The subject is projected first and resolved the same way,
                // because the row it grants has to name which of the caller's
                // subjects admits it.
                let mut ordinals = Vec::with_capacity(1 + member_keys.len());
                for projected in
                    core::iter::once(member_subject).chain(member_keys.iter().map(String::as_str))
                {
                    let ordinal = catalog_helpers::column_id::<Postgres, _>(
                        &self.catalog,
                        member_table_id,
                        projected,
                    )
                    .ok_or_else(|| {
                        SnapshotError::Encode(format!(
                            "the seed projects {projected}, which {member_table} does \
                                     not have"
                        ))
                    })?;
                    ordinals.push((projected.to_owned(), usize::from(ordinal)));
                }
                let built = subql::emit::pgbinary_patchset_builder::<Postgres, _>(
                    &self.catalog,
                    member_table,
                    &column_names,
                    &cells,
                )
                .map_err(|err| SnapshotError::Encode(err.to_string()))?;
                for op in built.iter() {
                    let PatchsetOp::Insert { values: cells, .. } = op else {
                        return Err(SnapshotError::Encode(
                            "the seed encoder produced something other than an insert".into(),
                        ));
                    };
                    let row = crate::pk::row_from_wire(&self.catalog, member_table_id, cells);
                    let mut projected = Vec::with_capacity(ordinals.len());
                    for (name, ordinal) in &ordinals {
                        projected.push(row.get(*ordinal).cloned().ok_or_else(|| {
                            SnapshotError::Encode(format!(
                                "the decoded membership row has no column at {name}'s \
                                 ordinal"
                            ))
                        })?);
                    }
                    let mut projected = projected.into_iter();
                    let subject = projected.next().expect("the subject is projected first");
                    rows.push((subject, projected.collect()));
                }
            }
            Ok(Some(TermSeedRead { rows, published }))
        }

        async fn stored_rows(
            &self,
            table: &str,
            rows: &[&[Value<Postgres>]],
            timeout: core::time::Duration,
        ) -> Result<Vec<Vec<Value<Postgres>>>, SnapshotError> {
            let Some(table_id) = catalog_helpers::table_id::<Postgres, _>(&self.catalog, table)
            else {
                return Ok(Vec::new());
            };
            let Some(filter) = KeyFilter::any_of(&self.catalog, table_id, table, rows)
                .map_err(|err| SnapshotError::Backend(err.to_string()))?
            else {
                return Ok(Vec::new());
            };
            // Raw SQL because the table and its columns come from the
            // deployment's runtime DDL, so no `table!` schema names them, and
            // the key filter casts each placeholder to the column's declared
            // type.
            let sql = format!(
                "SELECT {} FROM {} WHERE {}",
                self.shapes.select_list(table_id),
                quote_ident(table),
                filter.predicate(),
            );
            let query = filter.bind(sql_query(sql).into_boxed::<diesel::pg::Pg>());
            let timeout_ms = crate::reexec::statement_timeout_ms(timeout);
            let mut conn = self
                .pool
                .get()
                .await
                .map_err(|err| SnapshotError::Backend(err.to_string()))?;
            let read = conn
                .transaction::<BinaryRows, diesel::result::Error, _>(async move |c| {
                    sql_query("SET TRANSACTION READ ONLY").execute(c).await?;
                    sql_query(format!("SET LOCAL statement_timeout = {timeout_ms}"))
                        .execute(c)
                        .await?;
                    BinaryRows::load(c, query).await
                })
                .await
                .map_err(|err| {
                    if crate::reexec::diesel_failure(&err) == crate::reexec::ReadFailure::Timeout {
                        SnapshotError::TimedOut(timeout)
                    } else {
                        SnapshotError::Backend(err.to_string())
                    }
                })?;
            let built = subql::emit::pgbinary_patchset_builder::<Postgres, _>(
                &self.catalog,
                table,
                &read.column_names(),
                &read.cells(),
            )
            .map_err(|err| SnapshotError::Encode(err.to_string()))?;
            Ok(built
                .iter()
                .filter_map(|op| match op {
                    PatchsetOp::Insert { values, .. } => {
                        Some(crate::pk::row_from_wire(&self.catalog, table_id, values))
                    }
                    _ => None,
                })
                .collect())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{page_sql, projection_exposes};

    /// A page is cut by a keyset comparison, never by an offset, because the
    /// cost of an offset grows with the page's position: measured at 703 ms for
    /// the thousandth page of a two-million-row table against 0.377 ms for a
    /// keyset page anywhere in it.
    #[test]
    fn a_page_never_uses_an_offset() {
        let first = page_sql("SELECT * FROM orders", &["id".to_owned()], None, 100);
        let next = page_sql(
            "SELECT * FROM orders",
            &["id".to_owned()],
            Some("(\"id\") > ($1)"),
            100,
        );
        for sql in [&first, &next] {
            assert!(
                !sql.to_uppercase().contains("OFFSET"),
                "a page must not offset: {sql}"
            );
        }
        assert!(
            next.contains("(\"id\") > ($1)") && next.contains("ORDER BY \"id\""),
            "a resumed page carries the keyset predicate and its ordering: {next}"
        );
        assert!(
            first.contains("ORDER BY \"id\"") && first.contains("LIMIT 100"),
            "the first page orders by the resume key and caps its rows: {first}"
        );
    }

    /// A composite key orders and resumes on every column, in key order.
    #[test]
    fn a_composite_key_orders_on_every_column() {
        let sql = page_sql(
            "SELECT * FROM lines",
            &["order_id".to_owned(), "line".to_owned()],
            Some("(\"order_id\", \"line\") > ($1, $2)"),
            10,
        );
        assert!(
            sql.contains("ORDER BY \"order_id\", \"line\""),
            "both key columns order the page: {sql}"
        );
    }

    /// With no key there is nothing to resume from, so the read is one capped
    /// page and the wrap carries no ordering.
    #[test]
    fn a_keyless_read_is_one_capped_page() {
        let sql = page_sql("SELECT * FROM audit", &[], None, 50);
        assert!(
            !sql.contains("ORDER BY") && sql.contains("LIMIT 50"),
            "a keyless page is capped and unordered: {sql}"
        );
    }

    /// A page can only name what the inner query returns, so the projection
    /// decides whether a read is pageable at all.
    #[test]
    fn only_a_projection_carrying_the_key_can_be_paged() {
        let key = vec!["id".to_owned()];
        assert!(projection_exposes("SELECT * FROM orders", &key));
        assert!(projection_exposes("SELECT t.* FROM orders t", &key));
        assert!(projection_exposes(
            "SELECT \"t\".\"id\", \"t\".\"total\" FROM \"orders\" \"t\"",
            &key
        ));
        assert!(projection_exposes("SELECT id AS id FROM orders", &key));
        assert!(
            !projection_exposes("SELECT total FROM orders", &key),
            "a projection without the key cannot be resumed"
        );
        assert!(
            !projection_exposes("SELECT COUNT(*) FROM orders", &key),
            "an expression is not a key column"
        );
        assert!(
            !projection_exposes("SELECT ((( FROM", &key),
            "an unparseable query exposes nothing"
        );
    }
}
