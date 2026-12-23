use std::sync::Arc;

use connetto_server::builder::{
    BuildError, Database, OidcProvider, ServerBuilder, ServerSchema, TokenKeys,
};
use connetto_server::defaults::ConnettoDefaults;
use connetto_server::rules::SetupError;
use connetto_server::{DefaultAuthHooks, Materializer, OidcProviderConfig};
use connetto_test_harness::{
    FIXTURE_READER, FIXTURE_ROLES, Fixture, MOCK_OAUTH_CLIENT_ID, MOCK_OAUTH_CLIENT_SECRET,
    MOCK_OAUTH_PROVIDER, MockOauth, PUBLICATION, SLOT, isolated_session_keyring,
};
use tempfile::TempDir;

use super::lifecycle::BOUND;
use connetto_test_harness::server_fixture::{
    PG_DDL, PG_SERIAL, reset_fixture, signing_keys, with_user_url,
};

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
    let schema = ServerSchema::new(PG_DDL, "", FIXTURE_ROLES, FIXTURE_READER);
    let catalog = schema
        .catalog::<unterminated::Deployment>()
        .expect("the deployment catalog is valid");
    let mut materializer = Materializer::builder(connetto_test_harness::catalog(&catalog))
        .with_audit_schema::<unterminated::ConnettoAudit>()
        .build()
        .expect("the catalog builds");
    materializer
        .register_courier_receipt(1, 7, 8, connetto_server::reexec::ReadBudget::new(BOUND))
        .expect("the private receipt query registers");
    connetto_test_harness::document_rules::<unterminated::Deployment>(schema.documents())
        .expect("authorization accepts the same audit declaration");
}

#[test]
fn malformed_documents_refuse_catalog_and_authorization_translation() {
    for (ddl, policies) in [
        ("CREATE TABLE orders (", ""),
        (PG_DDL, "CREATE POLICY orders_p ON orders USING ("),
    ] {
        let schema = ServerSchema::new(ddl, policies, FIXTURE_ROLES, FIXTURE_READER);
        assert!(matches!(
            schema.catalog::<ConnettoDefaults>(),
            Err(connetto_translate::SchemaError::Translate(_))
        ));
        assert!(matches!(
            connetto_test_harness::document_rules::<ConnettoDefaults>(schema.documents()),
            Err(SetupError::Catalog(_))
        ));
    }
}

/// The fixture's tables under `policies`.
fn schema(policies: &str) -> ServerSchema {
    ServerSchema::new(PG_DDL, policies, FIXTURE_ROLES, FIXTURE_READER)
}

async fn refusal_builder(fixture: &Fixture, schema: ServerSchema) -> (ServerBuilder, MockOauth) {
    reset_fixture(fixture.admin(), fixture).await;
    fixture.provision_auth_tables().await;
    let idp = MockOauth::start().await;
    let keys = TempDir::new().expect("a key directory");
    let (private, public) = signing_keys(&keys);
    let token = TokenKeys::from_pem(
        std::fs::read(private).expect("the private key"),
        std::fs::read(public).expect("the public key"),
    );
    let provider = OidcProvider::Generic(
        OidcProviderConfig::new(
            MOCK_OAUTH_PROVIDER,
            MOCK_OAUTH_CLIENT_ID,
            idp.issuer().to_owned(),
            "http://127.0.0.1:1/auth/callback",
        )
        .with_client_secret(Some(MOCK_OAUTH_CLIENT_SECRET.to_owned())),
    );
    let mut builder = ServerBuilder::new(
        Database::new(
            fixture.admin_url(),
            with_user_url(fixture.admin_url(), "app_reader", "app_reader"),
        ),
        schema,
        token,
    )
    .slot(SLOT)
    .publication(PUBLICATION)
    .oidc_providers(vec![provider]);
    if let Some(certificate) = idp.root_certificate() {
        builder = builder.identity_provider_root_certificate(certificate.to_vec());
    }
    (builder, idp)
}

#[tokio::test]
async fn a_malformed_audit_declaration_refuses_server_startup() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let (builder, _idp) = refusal_builder(&fixture, schema("")).await;
    let refused = tokio::time::timeout(
        BOUND,
        builder
            .deployment_schema::<malformed::Deployment>(Arc::new(DefaultAuthHooks))
            .build(),
    )
    .await
    .expect("the build answers")
    .err()
    .expect("the malformed audit declaration refuses startup");
    assert!(
        matches!(
            refused,
            BuildError::LiveRules(connetto_server::drift::GuardConnectError::Catalog(_))
        ),
        "{refused:?}"
    );
}

/// Named schemas replace the default ones, so a set without `public` leaves
/// the served tables out of the catalog.
#[tokio::test]
async fn a_schema_set_without_the_served_tables_refuses_server_startup() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let (builder, _idp) = refusal_builder(
        &fixture,
        schema("").with_schemas(["authz", "authz_private"]),
    )
    .await;
    let refused = tokio::time::timeout(BOUND, builder.build())
        .await
        .expect("the build answers")
        .err()
        .expect("a catalog without the served tables refuses startup");
    assert!(
        matches!(&refused, BuildError::CatalogMismatch { table } if table == "namespaces"),
        "{refused:?}"
    );
}

#[tokio::test]
async fn malformed_policies_refuse_server_startup() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let (builder, _idp) =
        refusal_builder(&fixture, schema("CREATE POLICY orders_p ON orders USING (")).await;
    let refused = tokio::time::timeout(BOUND, builder.build())
        .await
        .expect("the build answers")
        .err()
        .expect("malformed policies refuse startup");
    assert!(
        matches!(
            refused,
            BuildError::Schema(connetto_translate::SchemaError::Translate(_))
        ),
        "{refused:?}"
    );
}

#[tokio::test]
async fn an_unsupported_policy_refuses_server_startup() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let (builder, _idp) = refusal_builder(
        &fixture,
        schema(
            "ALTER TABLE orders ENABLE ROW LEVEL SECURITY; \
             CREATE FUNCTION mystery_function(what TEXT) RETURNS BOOLEAN LANGUAGE plpgsql \
             AS $$ BEGIN RETURN what IS NOT NULL; END $$; \
             CREATE POLICY orders_p ON orders FOR ALL USING (mystery_function(status));",
        ),
    )
    .await;
    let refused = tokio::time::timeout(BOUND, builder.build())
        .await
        .expect("the build answers")
        .err()
        .expect("an unsupported policy refuses startup");
    assert!(matches!(
        refused,
        BuildError::Schema(connetto_translate::SchemaError::Translate(message))
            if message.contains("mystery_function")
    ));
}
