//! `connetto_schema!` expands beside a caller that imports and uses diesel's
//! `query_dsl::methods` traits, which is what a hand-written schema module
//! does.
//!
//! A missing import is already covered, because each generated body imports the
//! traits it needs anonymously. A colliding one was not: the anonymous import
//! and the caller's named one both offer `filter`, so the call was ambiguous.

mod colliding {
    use connetto_schema::login_sessions;
    use diesel::query_dsl::methods::{FilterDsl, SelectDsl};

    connetto_server::connetto_schema! {
        pub struct HygieneSchema;

        audit_row_key: uuid::Uuid => diesel::sql_types::Uuid,
        audit_ddl: connetto_server::connetto_audit_ddl!("UUID"),
    }

    /// A query the caller builds through its own named imports.
    pub fn revoked_session_ids()
    -> impl diesel::query_builder::QueryFragment<diesel::pg::Pg> + diesel::query_builder::QueryId
    {
        SelectDsl::select(
            FilterDsl::filter(
                login_sessions::table,
                diesel::ExpressionMethods::is_not_null(login_sessions::revoked_at),
            ),
            login_sessions::id,
        )
    }
}

fn sql_of<Q>(query: &Q) -> String
where
    Q: diesel::query_builder::QueryFragment<diesel::pg::Pg> + diesel::query_builder::QueryId,
{
    diesel::debug_query::<diesel::pg::Pg, _>(query).to_string()
}

/// A core session query builds beside the deployment macro.
#[test]
fn the_schema_macro_survives_a_colliding_import() {
    let caller = sql_of(&colliding::revoked_session_ids());
    assert!(caller.contains("login_sessions"), "{caller}");
}
