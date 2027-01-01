//! Row holdings (R11 Part B): which holder keeps which replica row.
//!
//! A holding names a holder, a table and one row's key. A holder is the
//! subscription a server frame was addressed to, or a hidden membership
//! subscription's label (R27). The key is the clause the outbox triggers
//! render a written row under, `("a" IS 1 AND "b" IS 'x')`, each value
//! through `quote()` over the stored row, so one computed text matches a row
//! to its holdings.
//!
//! A table the build does not share keeps its holdings in `main`. A shared
//! table keeps them in the shared store, under the identity holding the row,
//! where an identity's unsent writes hold their rows too (O3), so every
//! identity on the device sees what every other one keeps. A pass deletes
//! every row of its tables no holding names and no unsent write of the
//! passing identity keeps.

use core::fmt::Write as _;
use std::collections::{BTreeSet, HashMap, HashSet};

use diesel::prelude::*;
use diesel::sql_types::{Bool, Text};
use sqlite_diff_rs::{DiffSet, DynTable, PatchsetFormat, PatchsetOp, TableSchema};

use crate::outbox;
use crate::{
    ClientConfig, ClientError, MEMBERSHIP_LABEL_PREFIX, SHARED_SCHEMA, is_shared, pk_ordinals,
    quote_ident,
};

/// A server patch as the parser reads it.
pub(crate) type ParsedPatch = DiffSet<PatchsetFormat, TableSchema<String>, String, Vec<u8>>;

/// The holdings table, keyed so one holder's holdings delete by prefix and
/// indexed so a row's holdings are found by table and key.
pub(crate) const HOLDING_DDL: &str = "CREATE TABLE IF NOT EXISTS _connetto_holding \
    (holder TEXT NOT NULL, tbl TEXT NOT NULL, key TEXT NOT NULL, \
    PRIMARY KEY (holder, tbl, key)) WITHOUT ROWID; \
    CREATE INDEX IF NOT EXISTS _connetto_holding_row ON _connetto_holding (tbl, key)";

/// The shared store's holdings table, the same with the identity holding.
/// Its own name, since a `TEMP` trigger writing it may not qualify it and
/// an unqualified `_connetto_holding` resolves to `main`'s.
pub(crate) const SHARED_HOLDING_DDL: &str = "CREATE TABLE IF NOT EXISTS \
    connetto_shared._connetto_shared_holding \
    (identity TEXT NOT NULL, holder TEXT NOT NULL, tbl TEXT NOT NULL, key TEXT NOT NULL, \
    PRIMARY KEY (identity, holder, tbl, key)) WITHOUT ROWID; \
    CREATE INDEX IF NOT EXISTS connetto_shared._connetto_shared_holding_row \
    ON _connetto_shared_holding (tbl, key)";

/// The holder of an identity's unsent writes to a shared table (O3), in the
/// reserved `connetto-` namespace a membership label also uses.
pub(crate) const UNSENT_HOLDER: &str = "connetto-unsent";

/// The holder of every peer-applied row while its provenance record is
/// provisional (R77 decision 14), reserved like the unsent marker, so no
/// subscription release takes it.
pub(crate) const PROVISIONAL_HOLDER: &str = "connetto-provisional";

/// The holders no subscription release takes, since their holdings end with
/// the write the server has not answered and the record not yet ruled on.
const RESERVED_HOLDERS: [&str; 2] = [UNSENT_HOLDER, PROVISIONAL_HOLDER];

/// The shared store's holdings table, qualified.
const SHARED_HOLDINGS: &str = "connetto_shared._connetto_shared_holding";

/// Keys matched per statement, under SQLite's expression depth and
/// compound-select limits.
const CHUNK: usize = 200;

diesel::table! {
    /// One holder's claim on one replica row.
    #[sql_name = "_connetto_holding"]
    holding (holder, tbl, key) {
        /// The subscription or membership label holding the row.
        holder -> Text,
        /// The lowercased physical table.
        tbl -> Text,
        /// The row's key clause.
        key -> Text,
    }
}

diesel::table! {
    /// One identity's claim on one shared row.
    connetto_shared._connetto_shared_holding (identity, holder, tbl, key) {
        /// The identity's client id, its replica name when signed in.
        identity -> Text,
        /// The subscription, membership label or unsent-write marker holding
        /// the row.
        holder -> Text,
        /// The lowercased physical table.
        tbl -> Text,
        /// The row's key clause.
        key -> Text,
    }
}

use _connetto_shared_holding as shared_holding;

/// `value` as an SQL text literal.
fn text_literal(value: &str) -> String {
    format!("'{}'", value.replace('\'', "''"))
}

/// One key value as the SQL literal matching it in the stored row. An
/// infinity is `9e999`, which SQLite reads back as the infinity it stores,
/// and a `NaN` is `NULL`, which is what SQLite stores for one.
pub(crate) fn key_literal(value: &sqlite_diff_rs::Value<String, Vec<u8>>) -> String {
    use sqlite_diff_rs::Value;
    match value {
        Value::Null => "NULL".to_owned(),
        Value::Integer(integer) => integer.to_string(),
        Value::Real(real) if real.is_nan() => "NULL".to_owned(),
        Value::Real(real) if real.is_infinite() => if real.is_sign_positive() {
            "9e999"
        } else {
            "-9e999"
        }
        .to_owned(),
        Value::Real(real) => format!("{real:?}"),
        Value::Text(text) => text_literal(text),
        Value::Blob(bytes) => {
            let mut literal = String::with_capacity(bytes.len() * 2 + 3);
            literal.push_str("X'");
            for byte in bytes {
                let _ = write!(literal, "{byte:02X}");
            }
            literal.push('\'');
            literal
        }
    }
}

/// The keys one server patch names in one table, each key as the SQL
/// literals of its key columns in key order.
struct TableKeys {
    /// The lowercased physical table, as holdings name it.
    table: String,
    /// Whether the table lives in the shared store.
    shared: bool,
    /// The quoted key columns, in key order.
    columns: Vec<String>,
    /// The SQL computing a row's key from the row aliased `r`.
    key: String,
    /// Rows the patch inserts or updates.
    written: Vec<Vec<String>>,
    /// Rows that left the addressed subscription (R44).
    left: Vec<Vec<String>>,
    /// Rows deleted upstream.
    gone: Vec<Vec<String>>,
}

impl TableKeys {
    /// `table`'s keys, empty, read from the replica's own columns, or `None`
    /// when the table is gone or has no key a holding could name.
    #[cfg(feature = "peer")]
    fn of(
        db: &mut SqliteConnection,
        config: &ClientConfig,
        table: &str,
    ) -> Result<Option<Self>, ClientError> {
        let shared = is_shared(&config.shared_tables, table);
        let place = if shared { SHARED_SCHEMA } else { "main" };
        let columns = outbox::columns(db, place, table)?;
        if !columns.iter().any(|column| column.pk > 0) {
            return Ok(None);
        }
        Ok(Some(Self::new(table.to_owned(), shared, &columns)))
    }

    fn new(table: String, shared: bool, columns: &[outbox::Column]) -> Self {
        Self {
            key: outbox::key_clause("r", columns),
            columns: outbox::key_columns(columns)
                .into_iter()
                .map(|column| quote_ident(&column.name))
                .collect(),
            table,
            shared,
            written: Vec::new(),
            left: Vec::new(),
            gone: Vec::new(),
        }
    }

    /// The table's rows, qualified by the schema holding them.
    fn rows(&self) -> String {
        let schema = if self.shared { SHARED_SCHEMA } else { "main" };
        format!("{schema}.{}", quote_ident(&self.table))
    }

    /// The holdings table this table's rows are held in, and the column
    /// list and value prefix an insert names this identity's holdings by.
    fn holdings(&self, identity: &str) -> (&'static str, &'static str, String) {
        if self.shared {
            (
                SHARED_HOLDINGS,
                "identity, holder, tbl, key",
                format!("{identity}, "),
            )
        } else {
            ("_connetto_holding", "holder, tbl, key", String::new())
        }
    }

    /// The filter naming this identity's holdings, empty in `main`.
    fn mine(&self, identity: &str) -> String {
        if self.shared {
            format!("identity = {identity} AND ")
        } else {
            String::new()
        }
    }

    /// `r."a" IS 1 AND r."b" IS 'x'` for each key in `keys`, joined by `OR`.
    fn matching(&self, keys: &[Vec<String>]) -> String {
        keys.iter()
            .map(|literals| {
                let parts: Vec<String> = self
                    .columns
                    .iter()
                    .zip(literals)
                    .map(|(column, literal)| format!("r.{column} IS {literal}"))
                    .collect();
                format!("({})", parts.join(" AND "))
            })
            .collect::<Vec<_>>()
            .join(" OR ")
    }

    /// The keys of `keys` as text, computed from the stored rows and, for a
    /// row no longer stored, from the literals, so a key the replica's
    /// column affinity converted still matches its holding.
    fn keys_of(&self, keys: &[Vec<String>]) -> String {
        let literal_rows: Vec<String> = keys
            .iter()
            .map(|literals| {
                let parts: Vec<String> = self
                    .columns
                    .iter()
                    .zip(literals)
                    .map(|(column, literal)| format!("{literal} AS {column}"))
                    .collect();
                format!("SELECT {}", parts.join(", "))
            })
            .collect();
        format!(
            "SELECT {key} FROM {rows} AS r WHERE {matching} \
             UNION SELECT {key} FROM ({literals}) AS r",
            key = self.key,
            rows = self.rows(),
            matching = self.matching(keys),
            literals = literal_rows.join(" UNION ALL "),
        )
    }

    /// `holder` holds every row of `keys` the replica stores, for the
    /// identity `identity` names when the table is shared.
    fn hold(
        &self,
        db: &mut SqliteConnection,
        identity: &str,
        holder: &str,
        keys: &[Vec<String>],
    ) -> Result<(), ClientError> {
        let (holdings, columns, mine) = self.holdings(identity);
        for chunk in keys.chunks(CHUNK) {
            diesel::sql_query(format!(
                "INSERT OR IGNORE INTO {holdings} ({columns}) \
                 SELECT {mine}?, ?, {} FROM {} AS r WHERE {}",
                self.key,
                self.rows(),
                self.matching(chunk)
            ))
            .bind::<Text, _>(holder)
            .bind::<Text, _>(&self.table)
            .execute(db)?;
        }
        Ok(())
    }

    /// Release `holder`'s holding of every row of `keys`, for the identity
    /// `identity` names when the table is shared.
    fn release(
        &self,
        db: &mut SqliteConnection,
        identity: &str,
        holder: &str,
        keys: &[Vec<String>],
    ) -> Result<(), ClientError> {
        let (holdings, _, _) = self.holdings(identity);
        let mine = self.mine(identity);
        for chunk in keys.chunks(CHUNK) {
            diesel::sql_query(format!(
                "DELETE FROM {holdings} WHERE {mine}holder = ? AND tbl = ? AND key IN ({})",
                self.keys_of(chunk)
            ))
            .bind::<Text, _>(holder)
            .bind::<Text, _>(&self.table)
            .execute(db)?;
        }
        Ok(())
    }
}

/// What one server patch does to its holder's holdings, read once from the
/// patch and applied on either side of it.
pub(crate) struct PatchHoldings {
    tables: Vec<TableKeys>,
    /// The identity holding the shared rows, as an SQL literal.
    identity: String,
}

impl PatchHoldings {
    /// Read the keys of `set`, a patch in the wire's logical names. A table
    /// whose columns or key differ from the replica's is left out, as
    /// SQLite's apply skips it too.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the catalog cannot be read.
    pub(crate) fn read(
        db: &mut SqliteConnection,
        config: &ClientConfig,
        set: &ParsedPatch,
    ) -> Result<Self, ClientError> {
        let mut tables: Vec<TableKeys> = Vec::new();
        let mut skipped: HashSet<String> = HashSet::new();
        for op in set.iter() {
            let schema = op.table();
            let physical = config
                .policy_tables
                .physical(schema.name())
                .unwrap_or(schema.name())
                .to_lowercase();
            if skipped.contains(&physical) {
                continue;
            }
            let index = if let Some(index) = tables.iter().position(|keys| keys.table == physical) {
                index
            } else {
                let shared = is_shared(&config.shared_tables, &physical);
                let place = if shared { SHARED_SCHEMA } else { "main" };
                let columns = outbox::columns(db, place, &physical)?;
                if !keyed_alike(&columns, schema) {
                    skipped.insert(physical);
                    continue;
                }
                tables.push(TableKeys::new(physical, shared, &columns));
                tables.len() - 1
            };
            let keys = &mut tables[index];
            let literals: Vec<String> = op.primary_key().iter().map(key_literal).collect();
            match op {
                PatchsetOp::Delete { .. } if op.indirect() => keys.left.push(literals),
                PatchsetOp::Delete { .. } => keys.gone.push(literals),
                PatchsetOp::Insert { .. } | PatchsetOp::Update { .. } => {
                    keys.written.push(literals);
                }
            }
        }
        Ok(Self {
            tables,
            identity: text_literal(&config.client_id),
        })
    }

    /// Before the apply, while the deleted rows are still stored: release
    /// `holder`'s holding of every row that left it, and every holding of
    /// every row deleted upstream, whichever identity holds it and whether
    /// or not for an unsent write.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a holding cannot be deleted.
    pub(crate) fn release(
        &self,
        db: &mut SqliteConnection,
        holder: &str,
    ) -> Result<(), ClientError> {
        for keys in &self.tables {
            keys.release(db, &self.identity, holder, &keys.left)?;
            let (holdings, _, _) = keys.holdings(&self.identity);
            for chunk in keys.gone.chunks(CHUNK) {
                diesel::sql_query(format!(
                    "DELETE FROM {holdings} WHERE tbl = ? AND key IN ({})",
                    keys.keys_of(chunk)
                ))
                .bind::<Text, _>(&keys.table)
                .execute(db)?;
            }
        }
        Ok(())
    }

    /// After the apply: `holder` holds every row the patch wrote and the
    /// replica now stores.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a holding cannot be written.
    pub(crate) fn take(&self, db: &mut SqliteConnection, holder: &str) -> Result<(), ClientError> {
        for keys in &self.tables {
            keys.hold(db, &self.identity, holder, &keys.written)?;
        }
        Ok(())
    }

    /// The holders of this identity besides `holder` holding a row that left it.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when the holdings cannot be read.
    pub(crate) fn left_to_others(
        &self,
        db: &mut SqliteConnection,
        config: &ClientConfig,
        holder: &str,
    ) -> Result<BTreeSet<String>, ClientError> {
        let mut holders = BTreeSet::new();
        for keys in &self.tables {
            for chunk in keys.left.chunks(CHUNK) {
                // The key clause depends on the table's key columns, which only
                // the catalog knows.
                let left = diesel::dsl::sql::<Bool>(&format!("key IN ({})", keys.keys_of(chunk)));
                holders.extend(if keys.shared {
                    shared_holding::table
                        .filter(shared_holding::identity.eq(&config.client_id))
                        .filter(shared_holding::holder.ne(holder))
                        .filter(shared_holding::tbl.eq(&keys.table))
                        .filter(left)
                        .select(shared_holding::holder)
                        .distinct()
                        .load::<String>(db)?
                } else {
                    holding::table
                        .filter(holding::holder.ne(holder))
                        .filter(holding::tbl.eq(&keys.table))
                        .filter(left)
                        .select(holding::holder)
                        .distinct()
                        .load::<String>(db)?
                });
            }
        }
        Ok(holders)
    }

    /// For a departure batch, after [`release`](Self::release): delete each
    /// departed row no holding names and no clause of `keep` matches, which
    /// is what the departure means once no other holder wants the row. The
    /// batch itself is not applied. Returns the rows removed.
    ///
    /// # Errors
    ///
    /// [`ClientError`] when a row cannot be deleted.
    pub(crate) fn delete_departed(
        &self,
        db: &mut SqliteConnection,
        keep: &HashMap<String, Vec<String>>,
    ) -> Result<usize, ClientError> {
        let mut removed = 0;
        for keys in &self.tables {
            let holdings = if keys.shared {
                SHARED_HOLDINGS
            } else {
                "main._connetto_holding"
            };
            let condition = unheld(
                holdings,
                &keys.key,
                keep.get(&keys.table).map(Vec::as_slice),
            );
            for chunk in keys.left.chunks(CHUNK) {
                removed += diesel::sql_query(format!(
                    "DELETE FROM {} AS r WHERE ({}) AND {condition}",
                    keys.rows(),
                    keys.matching(chunk)
                ))
                .bind::<Text, _>(&keys.table)
                .execute(db)?;
            }
        }
        Ok(removed)
    }
}

/// Whether the replica's `columns` can take the patch's `schema` as SQLite's
/// apply decides before it writes a table: at least as many columns, and key
/// columns at the same positions in the same order. A table the replica
/// lacks has no columns and fails it.
fn keyed_alike(columns: &[outbox::Column], schema: &TableSchema<String>) -> bool {
    let mut keyed: Vec<(i64, usize)> = columns
        .iter()
        .enumerate()
        .filter(|(_, column)| column.pk > 0)
        .map(|(position, column)| (column.pk, position))
        .collect();
    keyed.sort_unstable();
    columns.len() >= schema.number_of_columns()
        && !keyed.is_empty()
        && keyed
            .into_iter()
            .map(|(_, position)| position)
            .eq(pk_ordinals(schema))
}

/// Whether `holder` may hold rows: a subscription on record, or a hidden
/// membership subscription, which the server declares on the client's
/// behalf. A frame still in flight past its unsubscribe names neither.
///
/// # Errors
///
/// [`ClientError`] when the subscription record cannot be read.
pub(crate) fn is_holder(db: &mut SqliteConnection, holder: &str) -> Result<bool, ClientError> {
    if holder.starts_with(MEMBERSHIP_LABEL_PREFIX) {
        return Ok(true);
    }
    crate::subscriptions::is_declared(db, holder)
}

/// The tables whose holdings a release took, which the next pass reads.
#[derive(Debug, Default)]
pub(crate) struct Released {
    /// Every synced table, as a session-wide release leaves them.
    every: bool,
    /// The lowercased physical tables, when not every one.
    tables: BTreeSet<String>,
}

impl Released {
    /// Every synced table.
    pub(crate) fn every() -> Self {
        Self {
            every: true,
            tables: BTreeSet::new(),
        }
    }

    /// The lowercased physical `tables`.
    pub(crate) fn of(tables: impl IntoIterator<Item = String>) -> Self {
        Self {
            every: false,
            tables: tables.into_iter().collect(),
        }
    }

    /// Add `other`'s tables to these.
    pub(crate) fn absorb(&mut self, other: Self) {
        self.every |= other.every;
        if !self.every {
            self.tables.extend(other.tables);
        }
    }

    /// Whether no table was released.
    pub(crate) fn is_empty(&self) -> bool {
        !self.every && self.tables.is_empty()
    }
}

/// Release every holding of `holder`, this identity's in the shared store
/// included, and name the tables they held rows of.
///
/// # Errors
///
/// [`ClientError`] when the holdings cannot be read or deleted.
pub(crate) fn release_holder(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    holder: &str,
) -> Result<Released, ClientError> {
    let replaying = crate::subscriptions::drop_snapshot(db, holder)?;
    let mut tables: BTreeSet<String> = holding::table
        .filter(holding::holder.eq(holder))
        .select(holding::tbl)
        .distinct()
        .load::<String>(db)?
        .into_iter()
        .collect();
    diesel::delete(holding::table.filter(holding::holder.eq(holder))).execute(db)?;
    if !config.shared_tables.is_empty() {
        let mine = shared_holding::table
            .filter(shared_holding::identity.eq(&config.client_id))
            .filter(shared_holding::holder.eq(holder));
        tables.extend(
            mine.select(shared_holding::tbl)
                .distinct()
                .load::<String>(db)?,
        );
        diesel::delete(mine).execute(db)?;
    }
    if replaying {
        // The replay stopped short of what the others already received, so a
        // row they hold too may be older than their position says.
        for beside in holders_of(db, config, &tables)? {
            crate::subscriptions::invalidate_snapshot(db, &beside)?;
        }
    }
    Ok(Released {
        every: false,
        tables,
    })
}

/// The holders of this identity holding a row of one of `tables`.
fn holders_of(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    tables: &BTreeSet<String>,
) -> Result<Vec<String>, ClientError> {
    let mut holders = holding::table
        .filter(holding::tbl.eq_any(tables))
        .select(holding::holder)
        .distinct()
        .load::<String>(db)?;
    if !config.shared_tables.is_empty() {
        holders.extend(
            shared_holding::table
                .filter(shared_holding::identity.eq(&config.client_id))
                .filter(shared_holding::tbl.eq_any(tables))
                .select(shared_holding::holder)
                .distinct()
                .load::<String>(db)?,
        );
    }
    Ok(holders)
}

/// Release every subscription's holding of a row of `table`, a lowercased
/// physical name. A shared table's go for every identity, and only an unsent
/// write still holds its row (O5).
///
/// # Errors
///
/// [`ClientError`] when the holdings cannot be deleted.
pub(crate) fn release_table(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    table: &str,
) -> Result<(), ClientError> {
    for label in crate::subscriptions::membership_snapshots(db, false)? {
        let reads = label
            .strip_prefix(MEMBERSHIP_LABEL_PREFIX)
            .is_some_and(|name| {
                config
                    .policy_tables
                    .physical(name)
                    .unwrap_or(name)
                    .eq_ignore_ascii_case(table)
            });
        if reads {
            crate::subscriptions::invalidate_snapshot(db, &label)?;
        }
    }
    if is_shared(&config.shared_tables, table) {
        diesel::delete(
            shared_holding::table
                .filter(shared_holding::tbl.eq(table))
                .filter(shared_holding::holder.ne(UNSENT_HOLDER)),
        )
        .execute(db)?;
    } else {
        diesel::delete(holding::table.filter(holding::tbl.eq(table))).execute(db)?;
    }
    Ok(())
}

/// Release every subscription's holding of this identity, leaving its
/// unsent writes and its provisional rows held.
///
/// # Errors
///
/// [`ClientError`] when the holdings cannot be deleted.
pub(crate) fn release_all(
    db: &mut SqliteConnection,
    config: &ClientConfig,
) -> Result<Released, ClientError> {
    release_account(db)?;
    if !config.shared_tables.is_empty() {
        diesel::delete(
            shared_holding::table
                .filter(shared_holding::identity.eq(&config.client_id))
                .filter(shared_holding::holder.ne_all(RESERVED_HOLDERS)),
        )
        .execute(db)?;
    }
    Ok(Released::every())
}

/// Release every subscription's holding in `main`, as a new shared store
/// generation's replays deliver every subscription's rows again, leaving
/// the provisional rows held.
///
/// # Errors
///
/// [`ClientError`] when the holdings cannot be deleted.
pub(crate) fn release_account(db: &mut SqliteConnection) -> Result<(), ClientError> {
    crate::subscriptions::invalidate_all(db)?;
    diesel::delete(holding::table.filter(holding::holder.ne_all(RESERVED_HOLDERS))).execute(db)?;
    Ok(())
}

/// Group `rows`, lowercased physical tables and keys in key order, into the
/// written keys of each table that has a key a holding could name.
#[cfg(feature = "peer")]
fn provisional_keys(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    rows: &[(String, Vec<crate::KeyValue>)],
) -> Result<Vec<TableKeys>, ClientError> {
    let mut tables: Vec<TableKeys> = Vec::new();
    for (table, key) in rows {
        let literals: Vec<String> = key
            .iter()
            .map(|value| key_literal(&crate::provisional::value_of(value)))
            .collect();
        if let Some(keys) = tables.iter_mut().find(|keys| keys.table == *table) {
            keys.written.push(literals);
        } else if let Some(mut keys) = TableKeys::of(db, config, table)? {
            keys.written.push(literals);
            tables.push(keys);
        }
    }
    Ok(tables)
}

/// Hold every stored row of `rows`, the keys of provisional records, under
/// [`PROVISIONAL_HOLDER`] for this identity (R77 decision 14).
///
/// # Errors
///
/// [`ClientError`] when the catalog cannot be read or a holding written.
#[cfg(feature = "peer")]
pub(crate) fn hold_provisional(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    rows: &[(String, Vec<crate::KeyValue>)],
) -> Result<(), ClientError> {
    let identity = text_literal(&config.client_id);
    for table in provisional_keys(db, config, rows)? {
        table.hold(db, &identity, PROVISIONAL_HOLDER, &table.written)?;
    }
    Ok(())
}

/// Release this identity's [`PROVISIONAL_HOLDER`] holding of `rows`, the
/// keys of records no longer provisional (R77 decision 14).
///
/// # Errors
///
/// [`ClientError`] when the catalog cannot be read or a holding deleted.
#[cfg(feature = "peer")]
pub(crate) fn release_provisional(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    rows: &[(String, Vec<crate::KeyValue>)],
) -> Result<(), ClientError> {
    let identity = text_literal(&config.client_id);
    for table in provisional_keys(db, config, rows)? {
        table.release(db, &identity, PROVISIONAL_HOLDER, &table.written)?;
    }
    Ok(())
}

/// Release every holding `identity` has in the shared store, its unsent
/// writes' included, as it leaves the store (decision 7).
///
/// # Errors
///
/// [`ClientError`] when the holdings cannot be deleted.
pub(crate) fn release_identity(
    db: &mut SqliteConnection,
    identity: &str,
) -> Result<(), ClientError> {
    diesel::delete(shared_holding::table.filter(shared_holding::identity.eq(identity)))
        .execute(db)?;
    Ok(())
}

/// Rewrite the holdings of this identity's unsent shared writes from
/// `unsent`, the key clauses of its unacknowledged writes by lowercased
/// physical table, so an acknowledged or rolled back write holds nothing
/// more and a moved key is held where it now is. Only a stored row is held.
///
/// # Errors
///
/// [`ClientError`] when the catalog cannot be read or the holdings written.
pub(crate) fn rewrite_unsent(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    unsent: &HashMap<String, Vec<String>>,
) -> Result<(), ClientError> {
    diesel::delete(
        shared_holding::table
            .filter(shared_holding::identity.eq(&config.client_id))
            .filter(shared_holding::holder.eq(UNSENT_HOLDER)),
    )
    .execute(db)?;
    let identity = text_literal(&config.client_id);
    for (table, clauses) in unsent
        .iter()
        .filter(|(table, _)| is_shared(&config.shared_tables, table))
    {
        let columns = outbox::columns(db, SHARED_SCHEMA, table)?;
        let key = outbox::key_clause("r", &columns);
        for chunk in clauses.chunks(CHUNK) {
            diesel::sql_query(format!(
                "INSERT OR IGNORE INTO {SHARED_HOLDINGS} (identity, holder, tbl, key) \
                 SELECT {identity}, ?, ?, {key} FROM {SHARED_SCHEMA}.{} AS r WHERE {}",
                quote_ident(table),
                chunk.join(" OR ")
            ))
            .bind::<Text, _>(UNSENT_HOLDER)
            .bind::<Text, _>(table)
            .execute(db)?;
        }
    }
    Ok(())
}

/// Release the holdings no live holder of this identity keeps any longer:
/// those of a subscription ended, forgotten or past its grace. A membership
/// label's go when the server ends that membership, and an unsent write's
/// holdings are the queue's.
///
/// # Errors
///
/// [`ClientError`] when the records or the holdings cannot be read, or a
/// holding cannot be deleted.
pub(crate) fn prune(
    db: &mut SqliteConnection,
    config: &ClientConfig,
) -> Result<Released, ClientError> {
    let mut released = Released::default();
    let mut holders = subscription_holders(db, config)?;
    holders.extend(crate::subscriptions::abandoned_replays(db)?);
    holders.retain(|holder| !holder.starts_with(MEMBERSHIP_LABEL_PREFIX));
    if holders.is_empty() {
        return Ok(released);
    }
    let live: HashSet<String> = crate::subscriptions::declared(db)?
        .into_iter()
        .filter(|record| record.live)
        .map(|record| record.sub_id)
        .collect();
    for holder in holders {
        if !live.contains(&holder) {
            released.absorb(release_holder(db, config, &holder)?);
        }
    }
    Ok(released)
}

/// The hidden membership labels holding rows for this identity or recording
/// a snapshot, which an empty membership does without holding a row.
///
/// # Errors
///
/// [`ClientError`] when the holdings cannot be read.
pub(crate) fn membership_holders(
    db: &mut SqliteConnection,
    config: &ClientConfig,
) -> Result<Vec<String>, ClientError> {
    let mut holders = subscription_holders(db, config)?;
    holders.retain(|holder| holder.starts_with(MEMBERSHIP_LABEL_PREFIX));
    holders.extend(crate::subscriptions::membership_snapshots(db, false)?);
    holders.sort_unstable();
    holders.dedup();
    Ok(holders)
}

/// Every subscription and membership label holding rows for this identity,
/// one holding in both `main` and the shared store named twice.
///
/// # Errors
///
/// [`ClientError`] when the holdings cannot be read.
fn subscription_holders(
    db: &mut SqliteConnection,
    config: &ClientConfig,
) -> Result<Vec<String>, ClientError> {
    let mut holders: Vec<String> = holding::table
        .filter(holding::holder.ne_all(RESERVED_HOLDERS))
        .select(holding::holder)
        .distinct()
        .load(db)?;
    if !config.shared_tables.is_empty() {
        holders.extend(
            shared_holding::table
                .filter(shared_holding::identity.eq(&config.client_id))
                .filter(shared_holding::holder.ne_all(RESERVED_HOLDERS))
                .select(shared_holding::holder)
                .distinct()
                .load::<String>(db)?,
        );
    }
    Ok(holders)
}

/// The lowercased physical tables a pass reads (O8): every keyed application
/// table in `main` and every shared table in the store. The tier lives in
/// its own schema, and a rowid-only table has no key a holding could name.
///
/// # Errors
///
/// [`ClientError`] when a catalog cannot be read.
pub(crate) fn synced_tables(
    db: &mut SqliteConnection,
    config: &ClientConfig,
) -> Result<BTreeSet<String>, ClientError> {
    let mut tables: BTreeSet<String> = outbox::keyed_table_names(db, "main")?
        .into_iter()
        .map(|table| table.to_lowercase())
        .collect();
    if !config.shared_tables.is_empty() {
        tables.extend(
            outbox::keyed_table_names(db, SHARED_SCHEMA)?
                .into_iter()
                .map(|table| table.to_lowercase())
                .filter(|table| is_shared(&config.shared_tables, table)),
        );
    }
    Ok(tables)
}

/// The tables `released` names, resolving a session-wide release to every
/// synced table.
///
/// # Errors
///
/// [`ClientError`] when a catalog cannot be read.
pub(crate) fn tables_of(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    released: &Released,
) -> Result<BTreeSet<String>, ClientError> {
    if released.every {
        synced_tables(db, config)
    } else {
        Ok(released.tables.clone())
    }
}

/// The schema storing `table` and the holdings naming its rows.
fn holding_store(config: &ClientConfig, table: &str) -> (&'static str, &'static str) {
    if is_shared(&config.shared_tables, table) {
        (SHARED_SCHEMA, SHARED_HOLDINGS)
    } else {
        ("main", "main._connetto_holding")
    }
}

/// The schema, the qualified holdings table and the key SQL of `table`'s
/// stored row aliased `r`, or `None` when the table has no key or is gone.
fn holdable(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    table: &str,
) -> Result<Option<(&'static str, &'static str, String)>, ClientError> {
    let (schema, holdings) = holding_store(config, table);
    let columns = outbox::columns(db, schema, table)?;
    if !columns.iter().any(|column| column.pk > 0) {
        return Ok(None);
    }
    Ok(Some((schema, holdings, outbox::key_clause("r", &columns))))
}

/// The condition that no holding names the row aliased `r`, whose key `key`
/// computes, and no clause of `keep` matches it.
fn unheld(holdings: &str, key: &str, keep: Option<&[String]>) -> String {
    let mut condition = format!("{key} NOT IN (SELECT key FROM {holdings} WHERE tbl = ?)");
    if let Some(keep) = keep.filter(|keep| !keep.is_empty()) {
        let _ = write!(condition, " AND NOT ({})", keep.join(" OR "));
    }
    condition
}

/// Delete the `restored` rows of `table` when no holding names them and no
/// clause of `keep` matches them while a holding names another row of
/// `table`.
///
/// # Errors
///
/// [`ClientError`] when a row cannot be deleted.
pub(crate) fn delete_unheld_rows(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    table: &str,
    restored: &crate::derived::Restored,
    keep: &HashMap<String, Vec<String>>,
) -> Result<(), ClientError> {
    let (schema, holdings) = holding_store(config, table);
    diesel::sql_query(format!(
        "DELETE FROM {schema}.{} AS r WHERE ({}) AND {} \
         AND EXISTS (SELECT 1 FROM {holdings} WHERE tbl = ?)",
        quote_ident(table),
        restored.rows.join(" OR "),
        unheld(holdings, &restored.key, keep.get(table).map(Vec::as_slice))
    ))
    .bind::<Text, _>(table)
    .bind::<Text, _>(table)
    .execute(db)?;
    Ok(())
}

/// Delete every row of `tables` no holding names and no clause of `keep`
/// matches, `keep` holding this identity's own unsent writes by lowercased
/// physical table. A shared table reads every identity's holdings. Returns
/// the rows removed.
///
/// # Errors
///
/// [`ClientError`] when a catalog cannot be read or a row deleted.
pub(crate) fn delete_unheld(
    db: &mut SqliteConnection,
    config: &ClientConfig,
    tables: &BTreeSet<String>,
    keep: &HashMap<String, Vec<String>>,
) -> Result<usize, ClientError> {
    let mut removed = 0;
    for table in tables {
        let Some((schema, holdings, key)) = holdable(db, config, table)? else {
            continue;
        };
        removed += diesel::sql_query(format!(
            "DELETE FROM {schema}.{} AS r WHERE {}",
            quote_ident(table),
            unheld(holdings, &key, keep.get(table).map(Vec::as_slice))
        ))
        .bind::<Text, _>(table)
        .execute(db)?;
    }
    Ok(removed)
}
