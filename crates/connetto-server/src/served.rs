//! The served catalog, read from the live database once per process.

use diesel::{Connection as _, PgConnection, RunQueryDsl as _};
use pg_diesel::database::{PgDatabaseBuildError, PgDieselDatabaseBuilder};
use subql::PgDieselDatabase;

/// The schemas a deployment serves unless it names its own: its tables, and
/// connetto-schema's access functions, which its policies call.
pub const DEFAULT_SCHEMAS: [&str; 4] = ["public", "authz", "authz_private", "authz_write"];

/// Why the served catalog could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ServedCatalogError {
    /// The database could not be reached.
    #[error("connecting to read the served catalog: {0}")]
    Connect(#[from] diesel::ConnectionError),
    /// The catalog read failed.
    #[error("reading the served catalog: {0}")]
    Read(#[from] PgDatabaseBuildError),
    /// The task running the read did not finish.
    #[error("the served catalog read did not finish: {0}")]
    Task(#[from] tokio::task::JoinError),
}

/// Read `schemas` of the database `connection` reaches, in one
/// `REPEATABLE READ READ ONLY` transaction.
///
/// # Errors
///
/// [`ServedCatalogError::Read`] when the transaction or the read fails.
pub fn read_catalog(
    connection: &mut PgConnection,
    schemas: &[impl AsRef<str>],
) -> Result<PgDieselDatabase, ServedCatalogError> {
    connection
        .build_transaction()
        .repeatable_read()
        .read_only()
        .run(|connection| {
            let database: String = diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(
                "current_database()::text",
            ))
            .get_result(connection)?;
            PgDieselDatabase::try_from(
                PgDieselDatabaseBuilder::default()
                    .connection(connection)
                    .catalog(database)
                    .schemas(schemas.iter().map(AsRef::as_ref)),
            )
        })
        .map_err(ServedCatalogError::Read)
}

/// The live database a server serves, as one connection read it at boot.
pub struct ServedDatabase {
    /// The served catalog.
    pub catalog: PgDieselDatabase,
    /// The major version of the PostgreSQL server.
    pub server_major: u32,
}

/// Read `schemas` of the database at `database_url`, off the async threads.
///
/// # Errors
///
/// [`ServedCatalogError`] naming the step that failed.
pub async fn read_catalog_at(
    database_url: &str,
    schemas: &[String],
) -> Result<ServedDatabase, ServedCatalogError> {
    let (url, schemas) = (database_url.to_owned(), schemas.to_vec());
    tokio::task::spawn_blocking(move || {
        let mut connection = PgConnection::establish(&url)?;
        let version: i32 = diesel::select(diesel::dsl::sql::<diesel::sql_types::Integer>(
            "current_setting('server_version_num')::integer",
        ))
        .get_result(&mut connection)
        .map_err(PgDatabaseBuildError::from)?;
        Ok(ServedDatabase {
            catalog: read_catalog(&mut connection, &schemas)?,
            server_major: version.unsigned_abs() / 10_000,
        })
    })
    .await?
}
