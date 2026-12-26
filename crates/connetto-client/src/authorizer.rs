//! The one SQLite authorizer of a replica connection.
//!
//! SQLite keeps one authorizer per connection, so every judgement a replica
//! makes while SQLite prepares a statement, and every read it records, goes
//! through the closure [`install`] registers.

use core::sync::atomic::AtomicBool;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use connetto_core::quote_ident;
use diesel::connection::SimpleConnection as _;
use diesel::sql_types::{Nullable, Text};
use diesel::sqlite::{AuthorizerContext, AuthorizerDecision, Sqlite, SqliteConnection, authorizer};
use diesel::{Connection as _, QueryResult, RunQueryDsl};
pub(crate) use pg2sqlite_runtime::statement_refusals::Authorizer as Refusals;
use pg2sqlite_runtime::statement_refusals::StatementRefusals;

use crate::outbox::SchemaGuard;
use crate::{ClientError, SqlFunctions};

/// A relation a statement reads, as SQLite's authorizer names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Read {
    /// The database holding it, `None` where SQLite names none, as it does
    /// for a read of no column of a table in `main` or `temp`.
    pub(crate) database: Option<String>,
    /// The relation, ASCII letters lowercased.
    pub(crate) relation: String,
    /// Whether the read takes a column, `false` for a read of none such as
    /// `count(*)` makes.
    pub(crate) column: bool,
    /// The inner-most view or trigger SQLite names as making the read, ASCII
    /// letters lowercased, `None` where it names none.
    pub(crate) accessor: Option<String>,
}

impl Read {
    /// Whether SQLite makes this read through a view, `views` holding the
    /// lowercased name of every view of the connection.
    fn through_view(&self, views: &HashSet<String>) -> bool {
        self.accessor
            .as_ref()
            .is_some_and(|accessor| views.contains(accessor))
    }
}

/// The lowercased relations a statement whose reads are `reads` names
/// itself, `views` holding the lowercased name of every view of the
/// connection.
///
/// A relation counts as read through a view when a read of it has a view as
/// accessor, or when a read of no column with no accessor is of a relation
/// another read reaches through a view, since SQLite drops the accessor of a
/// table a view reads under `IN`, `EXISTS` or a scalar subquery. Every other
/// relation read counts as named.
pub(crate) fn named_relations(reads: &[Read], views: &HashSet<String>) -> HashSet<String> {
    let viewed: HashSet<&str> = reads
        .iter()
        .filter(|read| read.through_view(views))
        .map(|read| read.relation.as_str())
        .collect();
    reads
        .iter()
        .filter(|read| {
            !read.through_view(views)
                && (read.column
                    || read.accessor.is_some()
                    || !viewed.contains(read.relation.as_str()))
        })
        .map(|read| read.relation.clone())
        .collect()
}

/// The relations SQLite reports reading while it prepares a statement.
#[derive(Clone, Default)]
pub(crate) struct ReadCapture {
    /// The reads of the statement being captured, `None` between captures.
    reads: Arc<Mutex<Option<Vec<Read>>>>,
}

impl ReadCapture {
    /// The relations SQLite reads to answer `sql` on `db`, through every
    /// view it expands, each once. `sql` is prepared and never run, with
    /// `NULL` bound to each of its `parameters`. A function `db` lacks is no
    /// error where SQLite was built with
    /// `SQLITE_ENABLE_UNKNOWN_SQL_FUNCTION`, unless its call carries a
    /// `FILTER` or an `ORDER BY`.
    ///
    /// # Errors
    ///
    /// The error SQLite answers preparing `sql`.
    pub(crate) fn reads(
        &self,
        db: &mut SqliteConnection,
        sql: &str,
        parameters: usize,
    ) -> QueryResult<Vec<Read>> {
        self.replace(Some(Vec::new()));
        // `EXPLAIN` prepares `sql` and lists its program without running it,
        // and no typed query takes arbitrary SQL. A `sql_query` statement is
        // never cached, so SQLite prepares it afresh and calls the authorizer.
        let prepared = (0..parameters)
            .fold(
                diesel::sql_query(format!("EXPLAIN {sql}")).into_boxed::<Sqlite>(),
                |query, _| query.bind::<Nullable<Text>, _>(None::<String>),
            )
            .execute(db);
        let reads = self.replace(None).unwrap_or_default();
        prepared.map(|_| reads)
    }

    /// Put `reads` in place of the reads held, answering those.
    fn replace(&self, reads: Option<Vec<Read>>) -> Option<Vec<Read>> {
        core::mem::replace(
            &mut *self.reads.lock().unwrap_or_else(PoisonError::into_inner),
            reads,
        )
    }

    /// Record `read` while a capture runs.
    fn record(&self, read: &authorizer::Read<'_>) {
        let Some(table) = read.table else { return };
        let mut held = self.reads.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(reads) = held.as_mut() else { return };
        let read = Read {
            database: read.database.map(str::to_owned),
            relation: table.to_ascii_lowercase(),
            column: read.column.is_some_and(|column| !column.is_empty()),
            accessor: read.accessor.map(str::to_ascii_lowercase),
        };
        if !reads.contains(&read) {
            reads.push(read);
        }
    }
}

/// Install the authorizer of `db`, recording its reads into `capture`.
/// `refusals` deny a write or a read the acting kind may not make, and the
/// [`SchemaGuard`] over `schema_open` judges every action.
///
/// Installing it makes SQLite prepare every statement again, so a statement
/// diesel cached keeps no verdict another authorizer gave it.
pub(crate) fn install(
    db: &mut SqliteConnection,
    schema_open: &Arc<AtomicBool>,
    refusals: &Arc<Refusals>,
    capture: &ReadCapture,
) {
    let recorder = capture.clone();
    let mut guard = SchemaGuard::new(schema_open);
    let refusals = Arc::clone(refusals);
    db.on_authorize(move |action| {
        if let AuthorizerContext::Read(read) = &action {
            recorder.record(read);
        }
        let refused = refusals.decide(&action) == AuthorizerDecision::Deny;
        let judged = guard.judge(action);
        if refused {
            AuthorizerDecision::Deny
        } else {
            judged
        }
    });
}

/// What `role` may not write or read on the replica `db`, nothing for a
/// replica translated for no role.
///
/// # Errors
///
/// [`diesel::result::Error::NotFound`] when the replica records no refusals
/// for `role`, and the error SQLite answers reading them.
pub(crate) fn own_refusals(db: &mut SqliteConnection, role: Option<&str>) -> QueryResult<Refusals> {
    role.map_or_else(
        || Ok(Refusals::new(StatementRefusals::default())),
        |role| Refusals::load(db, role),
    )
}

/// What `role` may not write or read on the replica `live`, as the
/// translated replica DDL `ddl` of its own copy records it, read from a
/// scratch database in memory with `functions` installed.
///
/// The refusals know the triggers of `live`, since they judge its statements.
///
/// # Errors
///
/// [`ClientError`] when the scratch database cannot be opened, `ddl` cannot
/// run on it or records nothing for `role`, or the triggers of `live` cannot
/// be read.
pub(crate) fn colleague_refusals(
    live: &mut SqliteConnection,
    role: Option<&str>,
    ddl: &str,
    functions: &SqlFunctions,
) -> Result<Refusals, ClientError> {
    let Some(role) = role else {
        return Ok(Refusals::new(StatementRefusals::default()));
    };
    let mut scratch = SqliteConnection::establish(":memory:")
        .map_err(|err| ClientError::Session(format!("opening a scratch database: {err}")))?;
    functions.install(&mut scratch)?;
    scratch.batch_execute(ddl)?;
    let mut refusals = StatementRefusals::load(&mut scratch, role)?;
    for database in crate::database_names(live)? {
        // The typed DSL cannot name a schema known only at run time.
        let triggers = diesel::dsl::sql::<diesel::sql_types::Text>(&format!(
            "SELECT name FROM {}.sqlite_schema WHERE type = 'trigger'",
            quote_ident(&database)
        ))
        .load::<String>(live)?;
        for trigger in triggers {
            refusals.insert_trigger(trigger);
        }
    }
    Ok(Refusals::new(refusals))
}

/// The authorizer of a connection judging by another kind's `refusals`
/// while it lives, the connection's own installed again when it drops.
pub(crate) struct JudgedAs<'s> {
    pub(crate) db: &'s mut SqliteConnection,
    schema_open: &'s Arc<AtomicBool>,
    own: &'s Arc<Refusals>,
    capture: &'s ReadCapture,
}

impl<'s> JudgedAs<'s> {
    /// Judge the statements on `db` by `refusals` until the guard drops, then by
    /// `own`.
    pub(crate) fn new(
        db: &'s mut SqliteConnection,
        schema_open: &'s Arc<AtomicBool>,
        refusals: &Arc<Refusals>,
        own: &'s Arc<Refusals>,
        capture: &'s ReadCapture,
    ) -> Self {
        install(db, schema_open, refusals, capture);
        Self {
            db,
            schema_open,
            own,
            capture,
        }
    }
}

impl Drop for JudgedAs<'_> {
    fn drop(&mut self) {
        install(self.db, self.schema_open, self.own, self.capture);
    }
}
