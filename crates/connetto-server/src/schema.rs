//! One contract for every deployment-owned table connetto reads through a
//! trait (R98).
//!
//! [`ConnettoSchema`] names every table set with `rosetta_uuid::Uuid` user identities. [`connetto_schema!`](crate::connetto_schema) emits the default tables and implementation.
//!
//! ```
//! connetto_server::connetto_schema! {
//!     pub struct AppSchema;
//! }
//! ```
//!
//! Every member must be named, so a schema missing one is refused:
//!
//! ```compile_fail
//! struct NoPush;
//!
//! impl connetto_server::schema::ConnettoSchema for NoPush {
//!     type Bots = connetto_server::defaults::ConnettoBots;
//! #   #[cfg(feature = "content")]
//! #   type Files = connetto_file_server::DefaultFileSchema;
//! }
//! ```
//!
//! Naming it compiles:
//!
//! ```
//! use connetto_server::defaults::ConnettoBots;
//!
//! struct Complete;
//!
//! impl connetto_server::schema::ConnettoSchema for Complete {
//!     type Bots = ConnettoBots;
//!     type Push = connetto_server::defaults::ConnettoPush;
//! #   #[cfg(feature = "content")]
//! #   type Files = connetto_file_server::DefaultFileSchema;
//! }
//! ```

use crate::bots::ConnettoBotSchema;

/// Every deployment-owned table set.
pub trait ConnettoSchema: Send + Sync + 'static {
    /// The push bindings and foreground leases.
    type Push: crate::push::ConnettoPushSchema;
    /// The bot registry: the registration codes, the bots, their list
    /// versions and the installations (R91).
    type Bots: ConnettoBotSchema;
    /// The file server's manifests and chunk registry.
    #[cfg(feature = "content")]
    type Files: connetto_file_server::ConnettoFileSchema;
}

/// connetto-schema's core SQL followed by its connetto layer, as the two
/// synql crates embed them at the locked revision.
#[must_use]
pub fn standard_schema() -> &'static str {
    static SQL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    SQL.get_or_init(|| format!("{}\n{}", connetto_schema::SQL, connetto_schema_sync::SQL))
}

/// Composes the core, layer, application and registry catalog.
#[must_use]
pub fn engine_ddl(pg_ddl: &str) -> String {
    let mut ddl = standard_schema().to_owned();
    ddl.push('\n');
    ddl.push_str(&connetto_translate::with_registry(pg_ddl));
    ddl
}

/// The one Postgres catalog the engine classifies and the authorization model
/// is translated from: [`engine_ddl`], then the roles, the policies and the
/// cap they generate, in the order a migration applies them, so a role exists
/// before a policy names it and a grant follows the tables it names. A role
/// connetto-schema creates already is not created twice.
///
/// # Errors
///
/// As [`connetto_translate::cap_policies`], or when the roles document does
/// not parse.
pub fn catalog(
    documents: connetto_translate::Documents<'_>,
) -> Result<String, connetto_translate::SchemaError> {
    let cap = connetto_translate::cap_policies(documents.schema(), documents.policies())?;
    let roles = connetto_translate::roles_beside(standard_schema(), documents.roles())?;
    let mut sql = engine_ddl(documents.schema());
    for document in [roles.as_str(), documents.policies(), cap.as_str()] {
        if document.trim().is_empty() {
            continue;
        }
        if !sql.trim_end().ends_with(';') {
            sql.push(';');
        }
        sql.push('\n');
        sql.push_str(document);
    }
    Ok(sql)
}

/// Generates the deployment-owned table contracts.
#[macro_export]
macro_rules! connetto_schema {
    (
        $vis:vis struct $name:ident;
    ) => {
        $crate::connetto_push_table!();
        $crate::connetto_bots_tables!();

        /// The deployment's tables, every member named.
        #[derive(Debug, Clone, Copy, Default)]
        $vis struct $name;

        impl $crate::schema::ConnettoSchema for $name {
            type Push = ConnettoPush;
            type Bots = ConnettoBots;
            $crate::__connetto_schema_files!();
        }
    };
}

/// The file member of [`connetto_schema!`], present when this crate serves files.
#[cfg(feature = "content")]
#[doc(hidden)]
#[macro_export]
macro_rules! __connetto_schema_files {
    () => {
        type Files = $crate::__files::DefaultFileSchema;
    };
}

/// The file member of [`connetto_schema!`], absent when this crate serves no files.
#[cfg(not(feature = "content"))]
#[doc(hidden)]
#[macro_export]
macro_rules! __connetto_schema_files {
    () => {};
}
