use connetto_server::Materializer;
use connetto_server::defaults::ConnettoDefaults;
use connetto_server::rules::SetupError;
use connetto_test_harness::{FIXTURE_READER, FIXTURE_ROLES, artifact, artifact_over};
use connetto_translate::{Documents, SchemaError};

use super::lifecycle::BOUND;
use connetto_test_harness::server_fixture::PG_DDL;

mod unterminated {
    const AUDIT_DDL: &str = connetto_server::connetto_audit_ddl!("UUID");

    connetto_server::connetto_schema! {
        pub struct Deployment;

        audit_row_key: uuid::Uuid => diesel::sql_types::Uuid,
        audit_ddl: AUDIT_DDL.split_at(AUDIT_DDL.len() - 1).0,
    }
}

mod malformed {
    connetto_server::connetto_schema! {
        pub struct Deployment;

        audit_row_key: uuid::Uuid => diesel::sql_types::Uuid,
        audit_ddl: "CREATE TABLE auth_events (",
    }
}

#[test]
fn an_audit_declaration_without_a_final_delimiter_registers_receipts() {
    let catalog = connetto_server::schema::catalog::<unterminated::Deployment>(documents(""))
        .expect("the deployment catalog is valid");
    let mut materializer = Materializer::builder(connetto_test_harness::catalog(&catalog))
        .with_audit_schema::<unterminated::ConnettoAudit>()
        .build()
        .expect("the catalog builds");
    materializer
        .register_courier_receipt(1, 7, 8, connetto_server::reexec::ReadBudget::new(BOUND))
        .expect("the private receipt query registers");
    connetto_test_harness::document_rules::<unterminated::Deployment>(documents(""))
        .expect("authorization accepts the same audit declaration");
}

#[test]
fn malformed_documents_refuse_catalog_and_authorization_translation() {
    for (ddl, policies) in [
        ("CREATE TABLE orders (", ""),
        (PG_DDL, "CREATE POLICY orders_p ON orders USING ("),
    ] {
        let documents = Documents::new(ddl, policies, FIXTURE_ROLES, FIXTURE_READER);
        assert!(matches!(
            artifact::<ConnettoDefaults>(documents),
            Err(SchemaError::Translate(_))
        ));
        assert!(matches!(
            connetto_test_harness::document_rules::<ConnettoDefaults>(documents),
            Err(SetupError::Catalog(_))
        ));
    }
}

/// The fixture's tables under `policies`.
fn documents(policies: &str) -> Documents<'_> {
    Documents::new(PG_DDL, policies, FIXTURE_ROLES, FIXTURE_READER)
}

#[test]
fn a_malformed_audit_declaration_refuses_the_translation_step() {
    let refused = artifact::<malformed::Deployment>(documents(""))
        .expect_err("the malformed audit declaration refuses the step");
    assert!(matches!(refused, SchemaError::Translate(_)), "{refused:?}");
}

/// Named schemas replace the default ones, so a set without `public` leaves
/// the served tables out of the catalog.
#[test]
fn a_schema_set_without_the_served_tables_refuses_the_translation_step() {
    let refused = artifact_over::<ConnettoDefaults>(documents(""), &["authz", "authz_private"])
        .expect_err("a catalog without the served tables refuses the step");
    assert!(
        matches!(&refused, SchemaError::MissingTable { table } if table == "namespaces"),
        "{refused:?}"
    );
}

#[test]
fn malformed_policies_refuse_the_translation_step() {
    let refused =
        artifact::<ConnettoDefaults>(documents("CREATE POLICY orders_p ON orders USING ("))
            .expect_err("malformed policies refuse the step");
    assert!(matches!(refused, SchemaError::Translate(_)), "{refused:?}");
}

#[test]
fn an_unsupported_policy_refuses_the_translation_step() {
    let refused = artifact::<ConnettoDefaults>(documents(
        "ALTER TABLE orders ENABLE ROW LEVEL SECURITY; \
         CREATE FUNCTION mystery_function(what TEXT) RETURNS BOOLEAN LANGUAGE plpgsql \
         AS $$ BEGIN RETURN what IS NOT NULL; END $$; \
         CREATE POLICY orders_p ON orders FOR ALL USING (mystery_function(status));",
    ))
    .expect_err("an unsupported policy refuses the step");
    assert!(
        matches!(&refused, SchemaError::Translate(message) if message.contains("mystery_function")),
        "{refused:?}"
    );
}
