//! One contract for every deployment-owned table connetto reads through a
//! trait (R98).
//!
//! [`ConnettoSchema`] names every table set with `rosetta_uuid::Uuid` user identities. [`connetto_schema!`](crate::connetto_schema) emits the default tables and implementation.
//!
//! ```
//! connetto_server::connetto_schema! {
//!     pub struct AppSchema;
//!     audit_row_key: uuid::Uuid => diesel::sql_types::Uuid,
//!     audit_ddl: connetto_server::connetto_audit_ddl!("UUID"),
//! }
//! ```
//!
//! A deployment with device identity maps its own descriptor type, defined
//! once where its client and its server both see it, onto the enrolment
//! table's columns:
//!
//! ```
//! #[derive(Clone, serde::Serialize, serde::Deserialize)]
//! pub struct AppDevice {
//!     pub name: String,
//!     pub model: Option<String>,
//! }
//!
//! connetto_server::connetto_schema! {
//!     pub struct AppSchema;
//!     audit_row_key: uuid::Uuid => diesel::sql_types::Uuid,
//!     audit_ddl: connetto_server::connetto_audit_ddl!("UUID"),
//!     device_descriptor: AppDevice {
//!         name: diesel::sql_types::Text,
//!         model: diesel::sql_types::Nullable<diesel::sql_types::Text>,
//!     },
//! }
//! ```
//!
//! A session carries the application's own description of where its sign-in
//! came from, which the server's describe callback returns and the session
//! table holds one column per field:
//!
//! ```
//! #[derive(Clone)]
//! pub struct AppSession {
//!     pub place: String,
//! }
//!
//! connetto_server::connetto_schema! {
//!     pub struct AppSchema;
//!     audit_row_key: uuid::Uuid => diesel::sql_types::Uuid,
//!     audit_ddl: connetto_server::connetto_audit_ddl!("UUID"),
//!     session_descriptor: AppSession { place: diesel::sql_types::Text },
//! }
//! ```
//!
//! A field list that disagrees with the type does not compile:
//!
//! ```compile_fail
//! #[derive(Clone, serde::Serialize, serde::Deserialize)]
//! pub struct AppDevice {
//!     pub name: String,
//! }
//!
//! connetto_server::connetto_schema! {
//!     pub struct AppSchema;
//!     audit_row_key: uuid::Uuid => diesel::sql_types::Uuid,
//!     audit_ddl: connetto_server::connetto_audit_ddl!("UUID"),
//!     device_descriptor: AppDevice { nickname: diesel::sql_types::Text },
//! }
//! ```
//!
//! Every member must be named, so a schema missing one is refused:
//!
//! ```compile_fail
//! use connetto_server::defaults::{
//!     ConnettoAudit, ConnettoAuthSchema, ConnettoEnrolments,
//! };
//!
//! struct NoBans;
//!
//! impl connetto_server::schema::ConnettoSchema for NoBans {
//!     type Auth = ConnettoAuthSchema;
//!     type Audit = ConnettoAudit;
//!     type Enrolments = ConnettoEnrolments;
//!     type Push = connetto_server::defaults::ConnettoPush;
//!     type Bots = connetto_server::defaults::ConnettoBots;
//! #   #[cfg(feature = "content")]
//! #   type Files = connetto_file_server::DefaultFileSchema;
//! }
//! ```
//!
//! Naming it compiles:
//!
//! ```
//! use connetto_server::defaults::{
//!     ConnettoAudit, ConnettoAuthSchema, ConnettoBans, ConnettoBots, ConnettoEnrolments,
//! };
//!
//! struct Complete;
//!
//! impl connetto_server::schema::ConnettoSchema for Complete {
//!     type Auth = ConnettoAuthSchema;
//!     type Audit = ConnettoAudit;
//!     type Bans = ConnettoBans;
//!     type Enrolments = ConnettoEnrolments;
//!     type Bots = ConnettoBots;
//!     type Push = connetto_server::defaults::ConnettoPush;
//! #   #[cfg(feature = "content")]
//! #   type Files = connetto_file_server::DefaultFileSchema;
//! }
//! ```

use crate::audit::ConnettoAuditSchema;
use crate::authn::ConnettoStoreSchema;
use crate::ban::ConnettoBanSchema;
use crate::bots::ConnettoBotSchema;
use crate::device_cert::ConnettoEnrolmentSchema;

/// Every deployment-owned table set.
pub trait ConnettoSchema: Send + Sync + 'static {
    /// The login sessions and provider tokens.
    type Auth: ConnettoStoreSchema;
    /// The audit log of access changes.
    type Audit: ConnettoAuditSchema;
    /// The ban list.
    type Bans: ConnettoBanSchema;
    /// The push bindings and foreground leases.
    type Push: crate::push::ConnettoPushSchema;
    /// The device enrolments, their certificates and the revocation-list
    /// numbers (R74).
    type Enrolments: ConnettoEnrolmentSchema;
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
    SQL.get_or_init(|| {
        let mut sql = connetto_schema::SQL.trim_end().to_owned();
        if !sql.ends_with(';') {
            sql.push(';');
        }
        sql.push('\n');
        sql.push_str(connetto_schema_sync::SQL);
        sql
    })
}

/// Composes the core, layer, application, registry, optional device enrolment and audit catalog.
#[must_use]
pub fn engine_ddl<D: ConnettoSchema>(pg_ddl: &str, devices: bool) -> String {
    let mut ddl = standard_schema().to_owned();
    if !ddl.trim_end().ends_with(';') {
        ddl.push(';');
    }
    ddl.push('\n');
    ddl.push_str(&connetto_translate::with_device_enrolment(
        &connetto_translate::with_registry(pg_ddl),
        devices,
    ));
    ddl.push('\n');
    ddl.push_str(D::Audit::CATALOG_DDL);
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
pub fn catalog<D: ConnettoSchema>(
    documents: connetto_translate::Documents<'_>,
    devices: bool,
) -> Result<String, connetto_translate::SchemaError> {
    let cap = connetto_translate::cap_policies(documents.schema(), documents.policies())?;
    let roles = connetto_translate::roles_beside(standard_schema(), documents.roles())?;
    let mut sql = engine_ddl::<D>(documents.schema(), devices);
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

/// Generates the deployment schema from identity types and `audit_ddl`, with optional device and session descriptors.
///
/// Invoked at module scope with `diesel` and `diesel_async` in scope. The
/// member structs it emits are `ConnettoAuthSchema`,
/// `ConnettoAudit`, `ConnettoBans`, `ConnettoPush`, `ConnettoEnrolments` and `ConnettoBots`,
/// and the file member is the file server's `_cfs_` tables. Each descriptor is
/// the application's own type, destructured field by field, so a field list
/// that disagrees with it does not compile, and without one it is `()`.
#[macro_export]
macro_rules! connetto_schema {
    (
        $vis:vis struct $name:ident;
        audit_row_key: $pk:ty => $pk_sql:ty,
        audit_ddl: $ddl:expr
        $(, device_descriptor: $($desc:ident)::+ { $($field:ident : $field_sql:ty),* $(,)? })?
        $(, session_descriptor: $($sdesc:ident)::+ { $($sfield:ident : $sfield_sql:ty),* $(,)? })?
        $(,)?
    ) => {
        $crate::connetto_auth_tables!($($($sdesc)::+ { $($sfield : $sfield_sql),* })?);
        $crate::connetto_audit_table!($pk, $pk_sql, $ddl);
        $crate::connetto_ban_table!();
        $crate::connetto_push_table!();
        $crate::connetto_enrolment_tables!($($($desc)::+ { $($field : $field_sql),* })?);
        $crate::connetto_bots_tables!();

        /// The deployment's tables, every member named.
        #[derive(Debug, Clone, Copy, Default)]
        $vis struct $name;

        impl $crate::schema::ConnettoSchema for $name {
            type Auth = ConnettoAuthSchema;
            type Audit = ConnettoAudit;
            type Bans = ConnettoBans;
            type Push = ConnettoPush;
            type Enrolments = ConnettoEnrolments;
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
