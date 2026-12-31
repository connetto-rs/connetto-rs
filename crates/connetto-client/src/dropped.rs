//! Which tables a drop of provisional writes changed, so the relay hub resyncs
//! the tabs whose snapshot held the dropped rows.

use core::ops::RangeInclusive;
use std::collections::{HashMap, HashSet};

use diesel::prelude::*;
use diesel::sql_types::{Nullable, Text};
use sqlite_diff_rs::{PatchsetOp, Value};

use crate::derived::_connetto_derived;
use crate::derived_composition::parse_capture;
use crate::holdings::{ParsedPatch, key_literal};
use crate::overlay::_connetto_overlay_tags;
use crate::{ClientConfig, ClientError, SHARED_SCHEMA, is_shared, outbox, quote_ident};

pub(crate) const EVERY_ENTRY: RangeInclusive<i64> = i64::MIN..=i64::MAX;

/// A table as the account reads it.
struct ReadTable {
    /// The lowercased name a patch and a subscription use.
    logical: String,
    /// The quoted relation the account's rows are read from.
    source: String,
    columns: Vec<outbox::Column>,
}

impl ReadTable {
    /// The table that `name`, a logical, stored or overlay name, belongs to.
    fn of(
        db: &mut SqliteConnection,
        config: &ClientConfig,
        name: &str,
    ) -> Result<Self, ClientError> {
        let overlay = config
            .shared_layout
            .iter()
            .flat_map(|layout| layout.overlays())
            .find(|entry| {
                [entry.logical(), entry.physical(), entry.overlay()]
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(name))
            });
        if let Some(entry) = overlay {
            let mut columns = outbox::columns(db, "main", entry.overlay())?;
            // The translator appends the tombstone flag to the table's own columns.
            columns.pop();
            return Ok(Self {
                logical: entry.logical().to_lowercase(),
                source: quote_ident(entry.logical()),
                columns,
            });
        }
        let schema = if is_shared(&config.shared_tables, name) {
            SHARED_SCHEMA
        } else {
            "main"
        };
        Ok(Self {
            logical: config
                .policy_tables
                .logical(name)
                .unwrap_or(name)
                .to_lowercase(),
            source: format!("{schema}.{}", quote_ident(name)),
            columns: outbox::columns(db, schema, name)?,
        })
    }

    /// The clause naming the row under `key`, spelled as an overlay tag spells it.
    fn clause(&self, key: &[Value<String, Vec<u8>>]) -> String {
        let parts: Vec<String> = outbox::key_columns(&self.columns)
            .into_iter()
            .zip(key)
            .map(|(column, value)| {
                format!("{} IS {}", quote_ident(&column.name), key_literal(value))
            })
            .collect();
        format!("({})", parts.join(" AND "))
    }

    /// The row `clause` names, each cell as its SQL literal.
    fn row(
        &self,
        db: &mut SqliteConnection,
        clause: &str,
    ) -> Result<Option<Vec<String>>, ClientError> {
        let cells: Vec<String> = self
            .columns
            .iter()
            .map(|column| format!("json_quote(quote({}))", quote_ident(&column.name)))
            .collect();
        // The table is known only at run time, which the typed DSL cannot name.
        let row = diesel::dsl::sql::<Nullable<Text>>(&format!(
            "(SELECT '[' || {} || ']' FROM {} WHERE {clause})",
            cells.join(" || ',' || "),
            self.source,
        ));
        let row: Option<String> = diesel::select(row).get_result(db)?;
        row.map(|cells| serde_json::from_str(&cells))
            .transpose()
            .map_err(|error| ClientError::Apply(error.to_string()))
    }
}

/// The rows a drop is about to touch, as the account read them before it.
#[derive(Default)]
pub(crate) struct ProvisionalRows {
    tables: Vec<ReadTable>,
    rows: HashMap<(usize, String), Option<Vec<String>>>,
}

impl ProvisionalRows {
    /// Read every row the provisional effects of `entries` touch, each a
    /// writer and its sequences, and every row `undone` touches, the changeset
    /// of a write undone with them. Reads nothing unless `tracked`.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when an entry or a row cannot be read.
    pub(crate) fn read(
        db: &mut SqliteConnection,
        config: &ClientConfig,
        tracked: bool,
        entries: impl IntoIterator<Item = (String, RangeInclusive<i64>)>,
        undone: &[u8],
    ) -> Result<Option<Self>, ClientError> {
        if !tracked {
            return Ok(None);
        }
        let mut read = Self::default();
        read.note_changeset(db, config, undone)?;
        for (writer, sequences) in entries {
            let (first, last) = sequences.into_inner();
            let changesets: Vec<Vec<u8>> = _connetto_derived::table
                .filter(_connetto_derived::writer.eq(&writer))
                .filter(_connetto_derived::seq.between(first, last))
                .select(_connetto_derived::changeset)
                .load(db)?;
            for changeset in &changesets {
                read.note_changeset(db, config, changeset)?;
            }
            let tags: Vec<(String, String)> = _connetto_overlay_tags::table
                .filter(_connetto_overlay_tags::writer.eq(&writer))
                .filter(_connetto_overlay_tags::seq.between(first, last))
                .select((_connetto_overlay_tags::tbl, _connetto_overlay_tags::key))
                .load(db)?;
            for (name, clause) in tags {
                let table = read.table(db, config, &name)?;
                read.note(db, table, clause)?;
            }
        }
        Ok(Some(read))
    }

    /// Read every row `changeset` touches.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the changeset or a row cannot be read.
    pub(crate) fn note_changeset(
        &mut self,
        db: &mut SqliteConnection,
        config: &ClientConfig,
        changeset: &[u8],
    ) -> Result<(), ClientError> {
        let set = parse_capture(changeset)?;
        let mut known: HashMap<String, usize> = HashMap::new();
        for op in set.iter() {
            let name = op.table().name();
            let table = if let Some(table) = known.get(name) {
                *table
            } else {
                let table = self.table(db, config, name)?;
                known.insert(name.to_owned(), table);
                table
            };
            let clause = self.tables[table].clause(&op.primary_key());
            self.note(db, table, clause)?;
        }
        Ok(())
    }

    /// Read the row `clause` names in `name`, a logical, stored or overlay
    /// table.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the row cannot be read.
    pub(crate) fn note_row(
        &mut self,
        db: &mut SqliteConnection,
        config: &ClientConfig,
        name: &str,
        clause: &str,
    ) -> Result<(), ClientError> {
        let table = self.table(db, config, name)?;
        self.note(db, table, clause.to_owned())
    }

    fn table(
        &mut self,
        db: &mut SqliteConnection,
        config: &ClientConfig,
        name: &str,
    ) -> Result<usize, ClientError> {
        let table = ReadTable::of(db, config, name)?;
        if let Some(index) = self
            .tables
            .iter()
            .position(|known| known.logical == table.logical)
        {
            return Ok(index);
        }
        self.tables.push(table);
        Ok(self.tables.len() - 1)
    }

    fn note(
        &mut self,
        db: &mut SqliteConnection,
        table: usize,
        clause: String,
    ) -> Result<(), ClientError> {
        let row = (table, clause);
        if !self.rows.contains_key(&row) {
            let cells = self.tables[table].row(db, &row.1)?;
            self.rows.insert(row, cells);
        }
        Ok(())
    }

    /// The logical names of the tables where a replica holding the rows as
    /// read, and applying `patch` over them, differs from this one now.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a row cannot be read.
    pub(crate) fn stale_tables(
        self,
        db: &mut SqliteConnection,
        patch: Option<&ParsedPatch>,
    ) -> Result<HashSet<String>, ClientError> {
        let mut patched: HashMap<(usize, String), Patched> = HashMap::new();
        for op in patch.into_iter().flat_map(ParsedPatch::iter) {
            let name = op.table().name();
            let Some(index) = self
                .tables
                .iter()
                .position(|table| table.logical.eq_ignore_ascii_case(name))
            else {
                continue;
            };
            let clause = self.tables[index].clause(&op.primary_key());
            let effect = match op {
                PatchsetOp::Insert { .. } | PatchsetOp::Delete { .. } => Patched::Whole,
                PatchsetOp::Update { entries, .. } => {
                    Patched::Columns(entries.iter().map(|((), new)| new.is_some()).collect())
                }
            };
            patched.insert((index, clause), effect);
        }
        let mut stale = HashSet::new();
        for (row, before) in &self.rows {
            let table = &self.tables[row.0];
            let effect = patched.get(row);
            if stale.contains(&table.logical) || matches!(effect, Some(Patched::Whole)) {
                continue;
            }
            let after = table.row(db, &row.1)?;
            let same = match (before, &after, effect) {
                (Some(before), Some(after), Some(Patched::Columns(set))) => before
                    .iter()
                    .zip(after)
                    .enumerate()
                    .all(|(column, (old, new))| {
                        old == new || set.get(column).copied().unwrap_or(false)
                    }),
                _ => *before == after,
            };
            if !same {
                stale.insert(table.logical.clone());
            }
        }
        Ok(stale)
    }
}

/// What a patch leaves of a provisional row it lands on.
enum Patched {
    /// Nothing, the row was replaced or deleted.
    Whole,
    /// Every column but those set.
    Columns(Vec<bool>),
}
