//! The deployment table types the reference server runs on.

crate::connetto_schema! {
    pub struct ConnettoDefaults;
    audit_row_key: uuid::Uuid => diesel::sql_types::Uuid,
    audit_ddl: crate::connetto_audit_ddl!("UUID"),
}
