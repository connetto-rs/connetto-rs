//! The SQLite hardening applied to every replica connection connetto opens.
//!
//! One module holds the values, so a knob and the reason it carries that value
//! stay together. The table of values and what the pass does not promise are in
//! `docs/architecture/13-client-connection.md`.
//!
//! A hardened connection can attach nothing at rest. Every connetto-owned
//! attach goes through [`attach_in_window`], which opens exactly what that site
//! needs, attaches, and seals the connection again.

use crate::cipher::{ReplicaKey, raw_key_literal, reset_default_format};
use diesel::RunQueryDsl;
use diesel::result::QueryResult;
use diesel::sql_types::Text;
use diesel::sqlite::{SqliteConnection, SqliteLimit};

/// What an attach window allows while it is open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttachPermits {
    /// The attached database may be written, and a missing file is refused.
    Write,
    /// The attached database may be written, and a missing file is created.
    CreateAndWrite,
}

/// Harden a freshly opened replica connection.
///
/// Runs once per open, after the cipher unlock (the header is ciphertext until
/// then) and after the journal mode. Both the native and the browser path reach
/// it through the same open, so the two agree on every value by construction.
///
/// Only three of SQLite's recommended limits are set. The rest of that table is
/// written for a process running nothing but untrusted SQL, and this connection
/// also runs the application's own diesel queries: measured against the full
/// set, a four-row batch insert, an eleven-key lookup, a twelve-term filter
/// chain, a 1.5 MB value and a twelve-level foreign-key cascade are all
/// refused. The three kept here are the ones no application shape reached.
///
/// `function_args` is the widest function call the replica's own statements
/// make, as the build counted it. The function argument ceiling admits it
/// and never drops below SQLite's recommended eight.
///
/// # Errors
///
/// The first setting SQLite refuses. The attach configuration needs core 3.49
/// or later, and defensive mode 3.26.
pub fn harden_replica_connection(
    conn: &mut SqliteConnection,
    function_args: usize,
) -> QueryResult<()> {
    conn.set_defensive(true)?;
    conn.set_trusted_schema(false)?;
    // Eight arguments covers every function an application registers here
    // (the caller function takes none). Only the schema's own calls, which
    // the build counted, widen it.
    conn.set_limit(
        SqliteLimit::FunctionArg,
        u32::try_from(function_args)
            .unwrap_or(u32::MAX)
            .max(SqliteLimit::SAFE_FUNCTION_ARG_LIMIT),
    )?;
    // Bounds one statement's compiled program, which is what a giant expression
    // inside an attached database's view would otherwise buy cheaply. Measured
    // to accept a five-thousand-bind key list and a three-way join with a
    // subquery, a group by and an order by.
    conn.set_limit(SqliteLimit::VdbeOp, SqliteLimit::SAFE_VDBE_OP_LIMIT)?;
    // SQLite's default too, set rather than inherited so the value is pinned.
    conn.set_limit(
        SqliteLimit::WorkerThreads,
        SqliteLimit::SAFE_WORKER_THREADS_LIMIT,
    )?;
    seal_attaches(conn)
}

/// Attach `path` as `schema` through the smallest window that admits it.
///
/// The window raises the attached-database ceiling by one, enables what
/// `permits` names, attaches, and seals the connection again, so the state
/// after this call refuses every further attach. Sealing happens even when the
/// attach fails.
///
/// # Errors
///
/// The attach's own error, or a failure to seal afterwards.
pub fn attach_in_window(
    conn: &mut SqliteConnection,
    path: &str,
    schema: &str,
    permits: AttachPermits,
) -> QueryResult<()> {
    let attached = open_window(conn, permits).and_then(|()| conn.attach_database(path, schema));
    let sealed = seal_attaches(conn);
    attached.and(sealed)
}

/// Attach `path` as `schema` under its own `key` through the smallest window
/// that admits it, as [`attach_in_window`] does.
///
/// For a database another connection's key must also open, which is the shared
/// public store every identity attaches (R11). A bare attach applies the
/// connection's own derived key, so it cannot reach a database keyed for the
/// whole device. The key travels as the text form of its raw literal, which
/// `SQLCipher` applies to the attached database alone, and SQLite reads the
/// attached schema during the `ATTACH`, so a key the file does not decrypt
/// under fails here rather than at the first query. In the browser `path` is a
/// `file:` URI naming the storage VFS, as a tier's is.
///
/// # Errors
///
/// The attach's own error, a key the file does not decrypt under among them,
/// or a failure to seal afterwards.
pub fn attach_keyed_in_window(
    conn: &mut SqliteConnection,
    path: &str,
    schema: &str,
    permits: AttachPermits,
    key: &ReplicaKey,
) -> QueryResult<()> {
    let attached = open_window(conn, permits).and_then(|()| {
        let literal = raw_key_literal(key);
        // Raw SQL because the `KEY` clause belongs to the page codecs rather
        // than to SQLite, so diesel's `attach_database` has no form for it.
        diesel::sql_query("ATTACH DATABASE ? AS ? KEY ?")
            .bind::<Text, _>(path)
            .bind::<Text, _>(schema)
            .bind::<Text, _>(literal.as_str())
            .execute(conn)
            .map(drop)
    });
    let sealed = seal_attaches(conn);
    attached.and(sealed)
}

/// Open the window: enable what `permits` names, make room for one attach and
/// have it apply the declared cipher format.
fn open_window(conn: &mut SqliteConnection, permits: AttachPermits) -> QueryResult<()> {
    if permits == AttachPermits::CreateAndWrite {
        conn.set_attach_create_enabled(true)?;
    }
    conn.set_attach_write_enabled(true)?;
    let room = attached_count(conn)?.saturating_add(1);
    conn.set_limit(SqliteLimit::Attached, room)?;
    reset_default_format(conn)
}

/// Seal the connection: no attach may create or write, and the ceiling equals
/// what is already attached, so no further attach fits at all.
///
/// The two enables are attach-time settings, so sealing leaves the databases
/// already attached readable and writable. That is what keeps the local tier
/// usable at rest.
pub(crate) fn seal_attaches(conn: &mut SqliteConnection) -> QueryResult<()> {
    conn.set_attach_create_enabled(false)?;
    conn.set_attach_write_enabled(false)?;
    let live = attached_count(conn)?;
    conn.set_limit(SqliteLimit::Attached, live)?;
    Ok(())
}

/// How many databases besides `main` and `temp` the connection holds.
///
/// Read back from SQLite rather than tracked in Rust, so the ceiling cannot
/// drift from what is actually attached, and so a caller holding only the
/// connection (the browser relay) needs no bookkeeping of its own.
fn attached_count(conn: &mut SqliteConnection) -> QueryResult<u32> {
    #[derive(diesel::QueryableByName)]
    struct Entry {
        /// One schema name from `PRAGMA database_list`.
        #[diesel(sql_type = diesel::sql_types::Text)]
        name: String,
    }
    let entries: Vec<Entry> = diesel::sql_query("PRAGMA database_list").load(conn)?;
    let attached = entries
        .iter()
        .filter(|entry| entry.name != "main" && entry.name != "temp")
        .count();
    // SQLite refuses to attach beyond 125 databases, so the count fits and the
    // saturating arm is unreachable.
    debug_assert!(
        attached <= 125,
        "more attached databases than SQLite permits"
    );
    Ok(u32::try_from(attached).unwrap_or(u32::MAX))
}
