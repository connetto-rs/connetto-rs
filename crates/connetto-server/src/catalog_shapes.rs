//! Every catalog table's shape, resolved once when a catalog is loaded.

use std::collections::HashMap;
use std::sync::Arc;

use connetto_core::{CallerKind, KindRoles, quote_ident};
use sql_traits::prelude::RoleLike;
use sqlite_diff_rs::SimpleTable;
use subql::backend::Postgres;
use subql::{CatalogError, ColumnId, DatabaseLike, TableId, catalog_helpers};

use crate::kind_grants::KindGrants;
use crate::materializer::MaterializerError;

/// Every table of one catalog, by table id: its column names and primary key
/// in catalog order, and the `SELECT` list a read of it projects.
///
/// A catalog that cannot name one of a table's columns refuses here, when it
/// is loaded, so a read site holding an id of the same catalog finds the
/// table's columns without a lookup that can fail.
#[derive(Debug)]
pub(crate) struct CatalogShapes {
    tables: Box<[TableShape]>,
    /// The tables a kind's client copy shows only in part (R108 decision P10).
    partial: HashMap<(CallerKind, TableId), PartialCopy>,
}

/// One table's shape and the `SELECT` list naming its catalog columns.
#[derive(Debug)]
struct TableShape {
    shape: SimpleTable,
    /// The quoted column names, comma separated, which a read projects so a
    /// column the live table gained under the running server never reaches
    /// the client. Shared, so a planned write carries it without a copy.
    select_list: Arc<str>,
}

/// The columns one kind's client copy shows of one table.
#[derive(Debug)]
struct PartialCopy {
    /// Sorted.
    columns: Arc<[ColumnId]>,
    /// The table's catalog columns, each one the copy hides read as `NULL`.
    select_list: Arc<str>,
}

impl CatalogShapes {
    /// Resolve every table of `catalog`.
    ///
    /// # Errors
    ///
    /// [`CatalogError`] when the catalog cannot name one of a table's columns.
    pub(crate) fn of<DB: DatabaseLike>(catalog: &DB) -> Result<Self, CatalogError> {
        let tables = (0..)
            .zip(catalog.tables())
            .map(|(table_id, _)| {
                let shape = catalog_helpers::simple_table::<Postgres, _>(catalog, table_id)?;
                let select_list = shape
                    .column_names()
                    .iter()
                    .map(|name| quote_ident(name.as_str()))
                    .collect::<Vec<_>>()
                    .join(", ")
                    .into();
                Ok(TableShape { shape, select_list })
            })
            .collect::<Result<_, CatalogError>>()?;
        Ok(Self {
            tables,
            partial: HashMap::new(),
        })
    }

    /// These shapes, knowing the columns each kind's client copy shows, as
    /// [`shown_columns`] reads them from `catalog`.
    #[must_use]
    pub(crate) fn showing<DB: DatabaseLike>(mut self, catalog: &DB, roles: &KindRoles) -> Self {
        for ((kind, table_id), columns) in shown_columns(catalog, roles) {
            let Some(table) = usize::try_from(table_id)
                .ok()
                .and_then(|at| self.tables.get(at))
            else {
                continue;
            };
            let select_list = table
                .shape
                .column_names()
                .iter()
                .zip(0..)
                .map(|(name, column)| {
                    if columns.binary_search(&column).is_ok() {
                        quote_ident(name.as_str())
                    } else {
                        format!("NULL AS {}", quote_ident(name.as_str()))
                    }
                })
                .collect::<Vec<_>>()
                .join(", ")
                .into();
            self.partial.insert(
                (kind, table_id),
                PartialCopy {
                    columns,
                    select_list,
                },
            );
        }
        self
    }

    /// The columns `kind`'s client copy shows of `table_id`, sorted, or
    /// [`None`] when it shows every column.
    pub(crate) fn shown(&self, kind: CallerKind, table_id: TableId) -> Option<&Arc<[ColumnId]>> {
        self.partial
            .get(&(kind, table_id))
            .map(|partial| &partial.columns)
    }

    /// Whether `kind`'s client copy shows some table only in part.
    pub(crate) fn shows_part(&self, kind: CallerKind) -> bool {
        self.partial.keys().any(|(partial, _)| *partial == kind)
    }

    /// The `SELECT` list a read of `table_id` for `kind` projects: the
    /// catalog's columns, each one `kind`'s client copy hides read as `NULL`.
    ///
    /// # Panics
    ///
    /// When `table_id` is not an id of the catalog these shapes were built
    /// from.
    pub(crate) fn select_list_for(&self, kind: CallerKind, table_id: TableId) -> &Arc<str> {
        self.partial.get(&(kind, table_id)).map_or_else(
            || self.select_list(table_id),
            |partial| &partial.select_list,
        )
    }

    /// The column names and primary key of `table_id`.
    ///
    /// # Panics
    ///
    /// When `table_id` is not an id of the catalog these shapes were built
    /// from.
    pub(crate) fn shape(&self, table_id: TableId) -> &SimpleTable {
        &self.table(table_id).shape
    }

    /// The `SELECT` list naming the catalog columns of `table_id`.
    ///
    /// # Panics
    ///
    /// When `table_id` is not an id of the catalog these shapes were built
    /// from.
    pub(crate) fn select_list(&self, table_id: TableId) -> &Arc<str> {
        &self.table(table_id).select_list
    }

    /// The `SELECT` list of the table `catalog` names `table`, as
    /// [`Self::select_list_for`] narrows it for `kind`, or every catalog
    /// column without one.
    ///
    /// For a name that did not come out of this catalog by id, such as a
    /// stored record's table, which may name a table a later deployment
    /// dropped.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::SchemaMismatch`] when the catalog holds no such
    /// table.
    pub(crate) fn select_list_named<DB: DatabaseLike>(
        &self,
        catalog: &DB,
        table: &str,
        kind: Option<CallerKind>,
    ) -> Result<&Arc<str>, MaterializerError> {
        catalog_helpers::table_id::<Postgres, _>(catalog, table)
            .map(|table_id| match kind {
                Some(kind) => self.select_list_for(kind, table_id),
                None => self.select_list(table_id),
            })
            .ok_or_else(|| MaterializerError::SchemaMismatch(table.to_owned()))
    }

    fn table(&self, table_id: TableId) -> &TableShape {
        let index = usize::try_from(table_id).expect("a table id fits in a usize");
        &self.tables[index]
    }
}

/// The columns each kind's client copy shows of each table it shows only in
/// part, sorted, by kind and table (R108 decision P10).
pub(crate) type ShownColumns = HashMap<(CallerKind, TableId), Arc<[ColumnId]>>;

/// The columns `roles`' role for each kind may read of each table of
/// `catalog`, whose roles document the client copies are translated from,
/// where it may read some columns and not all. A kind whose role the catalog
/// does not declare shows every column.
pub(crate) fn shown_columns<DB: DatabaseLike>(catalog: &DB, roles: &KindRoles) -> ShownColumns {
    let grants = KindGrants::of(catalog, catalog, roles);
    let mut shown = ShownColumns::new();
    for kind in CallerKind::ALL {
        if !catalog
            .roles()
            .any(|declared| declared.stored_name() == roles.role(kind))
        {
            continue;
        }
        for (table_id, _) in (0..).zip(catalog.tables()) {
            if let Some(columns) = grants.shown(kind, table_id) {
                shown.insert((kind, table_id), columns.into());
            }
        }
    }
    shown
}

/// A table of 65,537 columns keyed by its last, one past the last ordinal a
/// column id holds, which parses as a catalog whose key cannot be resolved.
#[cfg(test)]
pub(crate) fn unresolvable_key_ddl() -> String {
    let last = usize::from(u16::MAX) + 1;
    let columns = (0..last)
        .map(|ordinal| format!("c{ordinal} INT"))
        .collect::<Vec<_>>()
        .join(", ");
    format!("CREATE TABLE wide ({columns}, c{last} INT PRIMARY KEY);")
}

/// The cause a catalog of [`unresolvable_key_ddl`] refuses to load with,
/// rendered: the key ordinal no column id holds.
#[cfg(test)]
pub(crate) fn unresolvable_key_column() -> String {
    CatalogError::UnknownColumn {
        table_id: 0,
        ordinal: usize::from(u16::MAX) + 1,
    }
    .to_string()
}

/// A pool whose every connection attempt fails within 100 ms, for the
/// refusals a catalog makes before any connection is taken.
#[cfg(test)]
pub(crate) fn unconnected_pool()
-> diesel_async::pooled_connection::bb8::Pool<diesel_async::AsyncPgConnection> {
    let manager = diesel_async::pooled_connection::AsyncDieselConnectionManager::<
        diesel_async::AsyncPgConnection,
    >::new("postgres://nobody@127.0.0.1:9/none");
    diesel_async::pooled_connection::bb8::Pool::builder()
        .connection_timeout(core::time::Duration::from_millis(100))
        .build_unchecked(manager)
}
