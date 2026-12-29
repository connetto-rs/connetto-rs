//! The SQL capability set every connetto build compiles into SQLite.
//!
//! The flags are the ones in the repository's `.cargo/config.toml`, which an
//! application copies. SQLite answers which of them it was compiled with, so a
//! build without them is refused at its first open rather than at the first
//! query that needs one.

use std::sync::OnceLock;

use diesel::prelude::*;
use diesel::sqlite::SqliteConnection;

use crate::ClientError;

/// The listed compile flags.
const FLAGS: [&str; 10] = [
    "SQLITE_ENABLE_MATH_FUNCTIONS",
    "SQLITE_ENABLE_FTS3",
    "SQLITE_ENABLE_FTS3_PARENTHESIS",
    "SQLITE_SOUNDEX",
    "SQLITE_ENABLE_STAT4",
    "SQLITE_ENABLE_OFFSET_SQL_FUNC",
    "SQLITE_ENABLE_BYTECODE_VTAB",
    "SQLITE_ENABLE_DBPAGE_VTAB",
    "SQLITE_ENABLE_STMTVTAB",
    "SQLITE_ENABLE_UNKNOWN_SQL_FUNCTION",
];

#[diesel::declare_sql_function]
extern "SQL" {
    /// Whether SQLite was compiled with the named flag.
    fn sqlite_compileoption_used(flag: diesel::sql_types::Text) -> diesel::sql_types::Bool;
}

/// Refuse a SQLite compiled without one of the listed flags.
///
/// The linked library cannot change while the process runs, so it is asked
/// once. SQLite reads the database header to answer, so an encrypted database
/// is unlocked before this call.
///
/// # Errors
///
/// [`ClientError::CapabilityMissing`] naming the missing flags, and the
/// failure of the query that asks for them.
pub(crate) fn require(conn: &mut SqliteConnection) -> Result<(), ClientError> {
    static MISSING: OnceLock<Vec<&'static str>> = OnceLock::new();
    let missing = if let Some(missing) = MISSING.get() {
        missing
    } else {
        let missing = missing(conn, &FLAGS)?;
        MISSING.get_or_init(|| missing)
    };
    refuse(missing)
}

/// The flags of `flags` SQLite was compiled without.
fn missing(conn: &mut SqliteConnection, flags: &[&'static str]) -> QueryResult<Vec<&'static str>> {
    let mut missing = Vec::new();
    for &flag in flags {
        if !diesel::select(sqlite_compileoption_used(flag)).get_result::<bool>(conn)? {
            missing.push(flag);
        }
    }
    Ok(missing)
}

/// The refusal of a build missing `missing`, when it misses any.
fn refuse(missing: &[&'static str]) -> Result<(), ClientError> {
    if missing.is_empty() {
        Ok(())
    } else {
        Err(ClientError::CapabilityMissing(missing.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::{FLAGS, missing, refuse};
    use crate::ClientError;
    use diesel::{Connection as _, sqlite::SqliteConnection};

    #[test]
    fn a_missing_flag_is_refused_by_name() {
        let mut conn = SqliteConnection::establish(":memory:").expect("open");
        let absent = missing(&mut conn, &["SQLITE_SOUNDEX", "SQLITE_ENABLE_ABSENT"]).expect("ask");
        let refusal = refuse(&absent).expect_err("one flag is missing");
        assert!(
            matches!(&refusal, ClientError::CapabilityMissing(flags) if *flags == ["SQLITE_ENABLE_ABSENT"]),
            "got {refusal:?}"
        );
        assert!(refusal.to_string().contains("SQLITE_ENABLE_ABSENT"));
    }

    #[test]
    fn a_file_that_is_no_database_is_an_error_and_misses_no_flag() {
        let file = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(file.path(), [0x5a; 4096]).expect("write the file");
        let mut conn =
            SqliteConnection::establish(file.path().to_str().expect("utf-8")).expect("open");
        let error = missing(&mut conn, &FLAGS).expect_err("the header is unreadable");
        assert_eq!(error.to_string(), "file is not a database");
    }

    #[test]
    fn the_flags_are_the_ones_the_build_configuration_lists() {
        let config = include_str!("../../../.cargo/config.toml");
        for variable in ["LIBSQLITE3_FLAGS", "SQLITE_WASM_RS_FLAGS"] {
            let line = config
                .lines()
                .find_map(|line| line.strip_prefix(variable))
                .expect("the variable is set");
            let listed: Vec<&str> = line.trim_matches([' ', '=', '"']).split(' ').collect();
            assert_eq!(listed, FLAGS, "{variable}");
        }
    }
}
