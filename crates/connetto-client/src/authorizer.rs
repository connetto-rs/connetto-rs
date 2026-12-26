//! The one SQLite authorizer of a replica connection.
//!
//! SQLite keeps one authorizer per connection, so every judgement a replica
//! makes while SQLite prepares a statement, and every read it records, goes
//! through the closure [`install`] registers.

use core::sync::atomic::AtomicBool;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};

use connetto_core::schema::register_acting_role;
use diesel::sql_types::{Nullable, Text};
use diesel::sqlite::{AuthorizerContext, AuthorizerDecision, Sqlite, SqliteConnection, authorizer};
use diesel::{QueryResult, RunQueryDsl};
pub(crate) use pg2sqlite_runtime::statement_refusals::Authorizer as Refusals;
use pg2sqlite_runtime::statement_refusals::StatementRefusals;

use crate::outbox::SchemaGuard;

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

/// A role a replica connection acts as, with what it may not write or read.
#[derive(Clone)]
pub(crate) struct ActingRole {
    /// The name the role function answers, `None` for a replica translated
    /// for no role.
    name: Option<Arc<str>>,
    pub(crate) refusals: Arc<Refusals>,
}

impl ActingRole {
    /// The role `name` as the replica `db` records its refusals, refused
    /// nothing when it is `None`.
    ///
    /// # Errors
    ///
    /// [`diesel::result::Error::NotFound`] when the replica records no
    /// refusals for `name`, and the error SQLite answers reading them.
    pub(crate) fn load(db: &mut SqliteConnection, name: Option<Arc<str>>) -> QueryResult<Self> {
        let refusals = name.as_deref().map_or_else(
            || Ok(Refusals::new(StatementRefusals::default())),
            |name| Refusals::load(db, name),
        )?;
        Ok(Self {
            name,
            refusals: Arc::new(refusals),
        })
    }

    /// The same role, refused nothing.
    pub(crate) fn unrefused(&self) -> Self {
        Self {
            name: self.name.clone(),
            refusals: Arc::new(Refusals::new(StatementRefusals::default())),
        }
    }
}

/// A connection acting as another role while it lives, and as its own again
/// when it drops.
pub(crate) struct JudgedAs<'s> {
    pub(crate) db: &'s mut SqliteConnection,
    schema_open: &'s Arc<AtomicBool>,
    own: &'s ActingRole,
    capture: &'s ReadCapture,
}

impl<'s> JudgedAs<'s> {
    /// Act as `role` on `db` until the guard drops, then as `own`.
    ///
    /// # Errors
    ///
    /// SQLite's refusal of the role function's registration.
    pub(crate) fn new(
        db: &'s mut SqliteConnection,
        schema_open: &'s Arc<AtomicBool>,
        role: &ActingRole,
        own: &'s ActingRole,
        capture: &'s ReadCapture,
    ) -> QueryResult<Self> {
        register_acting_role(db, role.name.as_deref())?;
        install(db, schema_open, &role.refusals, capture);
        Ok(Self {
            db,
            schema_open,
            own,
            capture,
        })
    }
}

impl Drop for JudgedAs<'_> {
    fn drop(&mut self) {
        if let Err(err) = register_acting_role(self.db, self.own.name.as_deref()) {
            tracing::warn!(%err, "restoring the replica's acting role");
        }
        install(self.db, self.schema_open, &self.own.refusals, self.capture);
    }
}
