//! Every catalog table's shape, resolved once when a catalog is loaded.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;

use connetto_core::{CallerKind, KindRoles, quote_ident};
use sql_traits::prelude::RoleLike;
use sqlite_diff_rs::{
    ChangeDelete, ChangeSet, ChangesetFormat, ChangesetOp, DiffOps as _, DynTable, Indirect as _,
    Insert, ParsedDiffSet, PatchDelete, PatchSet, PatchsetFormat, PatchsetOp, SchemaWithPK,
    SimpleTable, TableSchema, Update, Value,
};
use subql::backend::{Pg18, Postgres};
use subql::{
    CatalogError, ColumnId, ColumnLike as _, DatabaseLike as _, PgDieselDatabase, TableId,
    catalog_helpers,
};

use crate::kind_grants::KindGrants;
use crate::materializer::MaterializerError;

/// Every table of one catalog, by table id: its column names and primary key
/// in catalog order, the `SELECT` list a read of it projects, and the shape
/// it travels in.
///
/// A catalog that cannot name one of a table's columns refuses here, when it
/// is loaded, so a read site holding an id of the same catalog finds the
/// table's columns without a lookup that can fail.
///
/// The wire carries a table's stored, non-generated columns only, in both
/// directions, and each side computes the generated ones itself. The server
/// works in the catalog's shape and turns a patch into the wire's shape as it
/// leaves, and an upload into the catalog's shape as it arrives.
#[derive(Debug)]
pub(crate) struct CatalogShapes {
    tables: Box<[TableShape]>,
    /// The tables generating a column, by the name a patch carries.
    generating: HashMap<String, TableId>,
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
    /// The table as the wire carries it.
    wire: TableSchema<String>,
    /// Where the wire's columns sit among the catalog's, when the table
    /// generates a column.
    stored: Option<StoredColumns>,
}

/// The columns of a table generating some of them that the wire carries.
#[derive(Debug)]
struct StoredColumns {
    /// The catalog position of each wire column, ascending.
    positions: Box<[usize]>,
    /// The catalog positions of the generated columns, ascending.
    generated: Box<[usize]>,
    /// The table in the catalog's shape, which an upload is widened to.
    catalog: TableSchema<String>,
}

impl StoredColumns {
    /// The wire shape and stored columns of `shape`, whose columns at
    /// `generated` are generated, [`None`] for a table generating none.
    fn of(shape: &SimpleTable, generated: Vec<usize>) -> (TableSchema<String>, Option<Self>) {
        let arity = shape.number_of_columns();
        let mut flags = vec![0; arity];
        shape.write_pk_flags(&mut flags);
        let name = shape.name().to_owned();
        if generated.is_empty() {
            return (TableSchema::new(name, arity, flags), None);
        }
        let positions: Box<[usize]> = (0..arity)
            .filter(|position| generated.binary_search(position).is_err())
            .collect();
        let wire = TableSchema::new(
            name.clone(),
            positions.len(),
            positions.iter().map(|&position| flags[position]).collect(),
        );
        let stored = Self {
            positions,
            generated: generated.into(),
            catalog: TableSchema::new(name, arity, flags),
        };
        (wire, Some(stored))
    }
}

/// Rebuild failures of a patch changing shape, as the materializer reports
/// them.
fn reshape_error(err: &sqlite_diff_rs::Error) -> MaterializerError {
    MaterializerError::Emit(err.to_string())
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
    pub(crate) fn of(catalog: &PgDieselDatabase) -> Result<Self, CatalogError> {
        let tables = (0..)
            .zip(catalog.tables())
            .map(|(table_id, _)| {
                let shape = catalog_helpers::simple_table::<Pg18>(catalog, table_id)?;
                let select_list = shape
                    .column_names()
                    .iter()
                    .map(|name| quote_ident(name.as_str()))
                    .collect::<Vec<_>>()
                    .join(", ")
                    .into();
                let generated = catalog_helpers::table_columns(catalog, table_id)?
                    .enumerate()
                    .filter(|(_, column)| column.generation_expression().is_some())
                    .map(|(position, _)| position)
                    .collect();
                let (wire, stored) = StoredColumns::of(&shape, generated);
                Ok(TableShape {
                    shape,
                    select_list,
                    wire,
                    stored,
                })
            })
            .collect::<Result<Box<[TableShape]>, CatalogError>>()?;
        let generating = (0..)
            .zip(&tables)
            .filter(|(_, table)| table.stored.is_some())
            .map(|(table_id, table): (TableId, _)| (table.shape.name().to_owned(), table_id))
            .collect();
        Ok(Self {
            tables,
            generating,
            partial: HashMap::new(),
        })
    }

    /// These shapes, knowing the columns each kind's client copy shows, as
    /// [`shown_columns`] reads them from `declared` under the ids of
    /// `served`.
    #[must_use]
    pub(crate) fn showing(
        mut self,
        served: &PgDieselDatabase,
        declared: &PgDieselDatabase,
        roles: &KindRoles,
    ) -> Self {
        for ((kind, table_id), columns) in shown_columns(served, declared, roles) {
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
    pub(crate) fn select_list_named(
        &self,
        catalog: &PgDieselDatabase,
        table: &str,
        kind: Option<CallerKind>,
    ) -> Result<&Arc<str>, MaterializerError> {
        catalog_helpers::table_id::<Postgres>(catalog, table)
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

    /// The table a patch op naming `table` is rebuilt onto, in the wire's
    /// shape or with `widen` in the catalog's, beside the catalog position of
    /// each wire column. A table generating nothing keeps its own shape.
    fn reshaping(
        &self,
        table: &impl DynTable,
        widen: bool,
    ) -> (TableSchema<String>, Cow<'_, [usize]>) {
        let generating = self.generating.get(table.name()).and_then(|&table_id| {
            let shape = self.table(table_id);
            Some((&shape.wire, shape.stored.as_ref()?))
        });
        if let Some((wire, stored)) = generating {
            let schema = if widen { &stored.catalog } else { wire };
            return (schema.clone(), Cow::Borrowed(&stored.positions));
        }
        let arity = table.number_of_columns();
        let mut flags = vec![0; arity];
        table.write_pk_flags(&mut flags);
        (
            TableSchema::new(table.name().to_owned(), arity, flags),
            Cow::Owned((0..arity).collect()),
        )
    }

    /// The catalog positions of the columns `table_id` generates, ascending.
    ///
    /// # Panics
    ///
    /// When `table_id` is not an id of the catalog these shapes were built
    /// from.
    pub(crate) fn generated(&self, table_id: TableId) -> &[usize] {
        self.table(table_id)
            .stored
            .as_ref()
            .map_or(&[], |stored| &stored.generated)
    }

    /// Whether `uploaded` is `table_id` as the wire carries it, one arity and
    /// one key.
    ///
    /// # Panics
    ///
    /// When `table_id` is not an id of the catalog these shapes were built
    /// from.
    pub(crate) fn fits_wire(&self, table_id: TableId, uploaded: &TableSchema<String>) -> bool {
        let wire = &self.table(table_id).wire;
        uploaded.number_of_columns() == wire.number_of_columns()
            && uploaded.pk_flags() == wire.pk_flags()
    }

    /// The bytes of `built`, a patchset in the catalog's shape, as the wire
    /// carries it.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Emit`] when an op does not fit its table.
    pub(crate) fn wire_patch<T: SchemaWithPK>(
        &self,
        built: &PatchSet<T, String, Vec<u8>>,
    ) -> Result<Vec<u8>, MaterializerError> {
        Ok(self
            .to_wire(|| built.iter())?
            .unwrap_or_else(|| built.build()))
    }

    /// `bytes`, a patchset in the catalog's shape, as the wire carries it.
    /// A page holding no rows is empty and stays so.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Parse`] when the bytes are no patchset, and
    /// [`MaterializerError::Emit`] when an op does not fit its table.
    pub(crate) fn wire_bytes(&self, bytes: Vec<u8>) -> Result<Vec<u8>, MaterializerError> {
        if self.generating.is_empty() || bytes.is_empty() {
            return Ok(bytes);
        }
        let parsed = ParsedDiffSet::parse(&bytes)
            .map_err(|err| MaterializerError::Parse(err.to_string()))?;
        let ParsedDiffSet::Patchset(set) = &parsed else {
            return Err(MaterializerError::Parse(
                "a patch for the wire is a changeset".to_owned(),
            ));
        };
        let wire = self.to_wire(|| set.iter())?;
        Ok(wire.unwrap_or(bytes))
    }

    /// The ops `ops` yields rebuilt as the wire carries them, [`None`] when
    /// none names a table generating a column, so the caller's bytes stand.
    fn to_wire<'op, T, I>(&self, ops: impl Fn() -> I) -> Result<Option<Vec<u8>>, MaterializerError>
    where
        T: SchemaWithPK + 'op,
        I: Iterator<Item = PatchsetOp<'op, T, String, Vec<u8>>>,
    {
        if !ops().any(|op| self.generating.contains_key(op.table().name())) {
            return Ok(None);
        }
        let mut wire = PatchSet::<TableSchema<String>, String, Vec<u8>>::new();
        for op in ops() {
            let table = op.table();
            let (schema, positions) = self.reshaping(table, false);
            wire = match op {
                PatchsetOp::Insert {
                    values, indirect, ..
                } => {
                    let insert = positions
                        .iter()
                        .enumerate()
                        .try_fold(Insert::from(schema), |insert, (at, &position)| {
                            insert.set(at, values[position].clone())
                        })
                        .map_err(|err| reshape_error(&err))?;
                    wire.insert(insert.indirect(indirect))
                }
                PatchsetOp::Update {
                    pk,
                    entries,
                    indirect,
                    ..
                } => {
                    let mut update = Update::<_, PatchsetFormat, String, Vec<u8>>::from(schema);
                    for (at, &position) in positions.iter().enumerate() {
                        let key = table
                            .primary_key_index(position)
                            .and_then(|ordinal| pk.get(ordinal));
                        if let Some(value) = key.or(entries[position].1.as_ref()) {
                            update = update
                                .set(at, value.clone())
                                .map_err(|err| reshape_error(&err))?;
                        }
                    }
                    wire.update(update.indirect(indirect))
                }
                PatchsetOp::Delete { pk, indirect, .. } => {
                    wire.delete(PatchDelete::new(schema, pk.to_vec()).indirect(indirect))
                }
            };
        }
        Ok(Some(wire.build()))
    }

    /// `parsed`, an upload in the wire's shape, rebuilt with each table
    /// generating a column in the catalog's shape, every generated column
    /// left out of every op, `NULL` in an insert or a delete and untouched in
    /// an update. [`None`] when no op names such a table, so the upload
    /// stands as it is.
    ///
    /// Every table of `parsed` already fits the wire, as [`Self::fits_wire`]
    /// judges it. Each op keeps its place, so a plan made from the rebuilt
    /// bytes holds the uploaded ops in upload order.
    ///
    /// # Errors
    ///
    /// [`MaterializerError::Emit`] when an op does not fit its table.
    pub(crate) fn catalog_upload(
        &self,
        parsed: &ParsedDiffSet,
    ) -> Result<Option<Vec<u8>>, MaterializerError> {
        if self.generating.is_empty() {
            return Ok(None);
        }
        let generating = |name: &str| self.generating.contains_key(name);
        match parsed {
            ParsedDiffSet::Changeset(set) if set.iter().any(|op| generating(op.table().name())) => {
                self.widen_changeset(set.iter()).map(Some)
            }
            ParsedDiffSet::Patchset(set) if set.iter().any(|op| generating(op.table().name())) => {
                self.widen_patchset(set.iter()).map(Some)
            }
            ParsedDiffSet::Changeset(_) | ParsedDiffSet::Patchset(_) => Ok(None),
        }
    }

    /// The changeset `ops` rebuilt as [`Self::catalog_upload`] rebuilds it.
    fn widen_changeset<'op>(
        &self,
        ops: impl Iterator<Item = ChangesetOp<'op, TableSchema<String>, String, Vec<u8>>>,
    ) -> Result<Vec<u8>, MaterializerError> {
        let mut widened = ChangeSet::<TableSchema<String>, String, Vec<u8>>::new();
        for op in ops {
            let (schema, positions) = self.reshaping(op.table(), true);
            widened = match op {
                ChangesetOp::Insert {
                    values, indirect, ..
                } => widened.insert(
                    widen_values(Insert::from(schema), &positions, values, Insert::set)?
                        .indirect(indirect),
                ),
                ChangesetOp::Update {
                    values, indirect, ..
                } => {
                    let mut update = Update::<_, ChangesetFormat, String, Vec<u8>>::from(schema);
                    for (pair, &position) in values.iter().zip(positions.iter()) {
                        update = match pair {
                            (Some(old), Some(new)) => {
                                update.set(position, old.clone(), new.clone())
                            }
                            (Some(old), None) => update.set_old(position, old.clone()),
                            (None, Some(new)) => update.set_new(position, new.clone()),
                            (None, None) => Ok(update),
                        }
                        .map_err(|err| reshape_error(&err))?;
                    }
                    widened.update(update.indirect(indirect))
                }
                ChangesetOp::Delete {
                    old_values,
                    indirect,
                    ..
                } => widened.delete(
                    widen_values(
                        ChangeDelete::from(schema),
                        &positions,
                        old_values,
                        ChangeDelete::set,
                    )?
                    .indirect(indirect),
                ),
            };
        }
        Ok(widened.build())
    }

    /// The patchset `ops` rebuilt as [`Self::catalog_upload`] rebuilds it.
    fn widen_patchset<'op>(
        &self,
        ops: impl Iterator<Item = PatchsetOp<'op, TableSchema<String>, String, Vec<u8>>>,
    ) -> Result<Vec<u8>, MaterializerError> {
        let mut widened = PatchSet::<TableSchema<String>, String, Vec<u8>>::new();
        for op in ops {
            let (schema, positions) = self.reshaping(op.table(), true);
            widened = match op {
                PatchsetOp::Insert {
                    values, indirect, ..
                } => widened.insert(
                    widen_values(Insert::from(schema), &positions, values, Insert::set)?
                        .indirect(indirect),
                ),
                PatchsetOp::Update {
                    table,
                    pk,
                    entries,
                    indirect,
                } => {
                    let mut update = Update::<_, PatchsetFormat, String, Vec<u8>>::from(schema);
                    for (at, ((), new)) in entries.iter().enumerate() {
                        let key = table
                            .primary_key_index(at)
                            .and_then(|ordinal| pk.get(ordinal));
                        if let Some(value) = key.or(new.as_ref()) {
                            update = update
                                .set(positions[at], value.clone())
                                .map_err(|err| reshape_error(&err))?;
                        }
                    }
                    widened.update(update.indirect(indirect))
                }
                PatchsetOp::Delete { pk, indirect, .. } => {
                    widened.delete(PatchDelete::new(schema, pk.to_vec()).indirect(indirect))
                }
            };
        }
        Ok(widened.build())
    }
}

/// `op` with each of `values` set at its catalog position in `positions`.
fn widen_values<O>(
    op: O,
    positions: &[usize],
    values: &[Value<String, Vec<u8>>],
    set: impl Fn(O, usize, Value<String, Vec<u8>>) -> Result<O, sqlite_diff_rs::Error>,
) -> Result<O, MaterializerError> {
    values
        .iter()
        .zip(positions)
        .try_fold(op, |op, (value, &position)| {
            set(op, position, value.clone())
        })
        .map_err(|err| reshape_error(&err))
}

/// The columns each kind's client copy shows of each table it shows only in
/// part, sorted, by kind and table (R108 decision P10).
pub(crate) type ShownColumns = HashMap<(CallerKind, TableId), Arc<[ColumnId]>>;

/// The columns `roles`' role for each kind may read of each table of
/// `declared`, whose grants the replica schema is translated from, where it
/// may read some columns and not all, under the ids of `served`. A kind whose
/// role `declared` lacks shows every column.
pub(crate) fn shown_columns(
    served: &PgDieselDatabase,
    declared: &PgDieselDatabase,
    roles: &KindRoles,
) -> ShownColumns {
    let grants = KindGrants::of(served, declared, roles);
    let mut shown = ShownColumns::new();
    for kind in CallerKind::ALL {
        if !declared
            .roles()
            .any(|declared| declared.stored_name() == roles.role(kind))
        {
            continue;
        }
        for (table_id, _) in (0..).zip(served.tables()) {
            if let Some(columns) = grants.shown(kind, table_id) {
                shown.insert((kind, table_id), columns.into());
            }
        }
    }
    shown
}

#[cfg(test)]
mod tests {
    /// A page holding no rows reaches the wire as it is, even where a table
    /// generates a column.
    #[test]
    fn an_empty_page_crosses_a_catalog_generating_a_column() {
        let catalog = connetto_test_harness::catalog(
            "CREATE TABLE totals (id INT PRIMARY KEY, amount INT, doubled INT GENERATED ALWAYS AS (amount * 2) STORED);",
        );
        let shapes = super::CatalogShapes::of(&catalog).expect("shapes");
        assert_eq!(
            shapes.wire_bytes(Vec::new()).expect("an empty page"),
            Vec::<u8>::new()
        );
    }
}
