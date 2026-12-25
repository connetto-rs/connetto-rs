//! Needs Docker: the fixture starts its own Postgres.
//!
//! A deployment schema serves UUID identities through the builder.

use std::sync::Arc;

use connetto_core::messages::{BulkMessage, ControlMessage, MutationHeader, MutationPatch};
use connetto_core::traits::Transport;
use connetto_server::{AuthHooks, HookFuture, VerifiedClaims};
use connetto_test_harness::{Fixture, RowValue, insert_changeset, isolated_session_keyring};
use diesel::QueryDsl;
use diesel_async::AsyncPgConnection;
use diesel_async::RunQueryDsl as _;
use diesel_async::pooled_connection::bb8::Pool;
use tokio::net::TcpListener;

use super::lifecycle::{admin_pool, builder_over, live_session, next_control, wait_ready};
use connetto_test_harness::server_fixture::{PG_SERIAL, exec, mint_tokens, reset_fixture};

/// The deployment's schema.
mod app {
    use connetto_server::schema::ConnettoSchema;

    connetto_server::connetto_schema! {
        pub struct UuidDefaults;

        audit_row_key: uuid::Uuid => diesel::sql_types::Uuid,
        audit_ddl: connetto_server::connetto_audit_ddl!("UUID"),
    }

    pub struct AppSchema;

    impl ConnettoSchema for AppSchema {
        type Audit = ConnettoAudit;
        type Push = ConnettoPush;
        type Bots = ConnettoBots;
        type Files = connetto_file_server::DefaultFileSchema;
    }
}

/// A fixed namespace for the deployment's `(issuer, subject)` to `Uuid` map.
const NS: uuid::Uuid = uuid::Uuid::from_u128(0x7c1e_0a52_93d4_4b8f_a6e1_5d2c_0f9b_3e47);

/// The deployment's hooks, a deterministic `Uuid` per verified identity.
struct UuidHooks;

impl AuthHooks<app::AppSchema> for UuidHooks {
    fn user_for<'a>(
        &'a self,
        transaction: &'a mut AsyncPgConnection,
        claims: &'a VerifiedClaims,
    ) -> HookFuture<'a, rosetta_uuid::Uuid> {
        let id = uuid::Uuid::new_v5(
            &NS,
            format!("{}|{}", claims.issuer, claims.subject).as_bytes(),
        );
        Box::pin(async move {
            let id = id.into();
            connetto_test_harness::ensure_core_user(transaction, &id)
                .await
                .map_err(|error| connetto_server::HookError::Backend(error.to_string()))?;
            Ok(id)
        })
    }
}

/// Recreate the bot registry tables over the deployment's `UUID` ids, with
/// what a deployment's migration gives them, the cap rules, the reader grant
/// and the publication.
async fn recreate_registry_over_uuid(pool: &Pool<AsyncPgConnection>) {
    for statement in app::BOTS_DDL.split(';') {
        if !statement.trim().is_empty() {
            exec(pool, statement).await;
        }
    }
    let registry_cap =
        connetto_translate::cap_policies("", "").expect("the registry's own cap document");
    connetto_test_harness::exec(pool, &registry_cap).await;
    let registry = connetto_core::bots::REGISTRY_TABLES.join(", ");
    exec(pool, &format!("GRANT SELECT ON {registry} TO PUBLIC")).await;
    for table in connetto_core::bots::REGISTRY_TABLES {
        exec(pool, &format!("ALTER TABLE {table} REPLICA IDENTITY FULL")).await;
    }
    exec(
        pool,
        &format!(
            "ALTER PUBLICATION {} ADD TABLE {registry}",
            connetto_test_harness::PUBLICATION
        ),
    )
    .await;
}

#[tokio::test]
async fn a_deployment_schema_of_its_own_serves_through_the_builder() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let pool = admin_pool(&fixture).await;
    reset_fixture(&pool, &fixture).await;
    for stmt in [
        "DROP TABLE connetto_installation_optional_tables",
        "DROP TABLE connetto_installations",
        "DROP TABLE connetto_bot_lists",
        "DROP TABLE connetto_registration_codes",
        "DROP TABLE connetto_bots",
    ] {
        exec(&pool, stmt).await;
    }
    recreate_registry_over_uuid(&pool).await;
    fixture
        .setup_roles(connetto_test_harness::FIXTURE_ROLES)
        .await;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind a listener");
    let port = listener.local_addr().expect("local address").port();
    let (builder, _idp, _keys) = builder_over(&fixture, port).await;
    let base = format!("http://127.0.0.1:{port}");
    let parts = builder
        .deployment_schema::<app::AppSchema>(Arc::new(UuidHooks))
        .build()
        .await
        .expect("the deployment's own schema assembles");
    let stream = tokio::spawn(parts.change_stream);
    let http = tokio::spawn(async move { axum::serve(listener, parts.router).await });
    wait_ready(&base).await;

    let (token, user_id, _refresh) = mint_tokens(&base, "uuid-user").await;
    let stored: rosetta_uuid::Uuid = connetto_schema::login_sessions::table
        .select(connetto_schema::login_sessions::user_id)
        .first(&mut pool.get().await.expect("a connection"))
        .await
        .expect("the login stored its session");
    assert_eq!(
        stored, user_id,
        "the session row carries the resolver's uuid"
    );

    let mut client = live_session(&format!("127.0.0.1:{port}"), &token).await;
    let changeset = insert_changeset(
        "orders",
        &["id", "price", "quantity", "status"],
        &[0],
        vec![
            RowValue::Integer(1000),
            RowValue::Real(1.0),
            RowValue::Integer(1),
            RowValue::Text("own".to_owned()),
        ],
    );
    client
        .send_control(ControlMessage::MutationHeader(MutationHeader::new(1, 1)))
        .await
        .expect("send the mutation header");
    client
        .send_bulk(BulkMessage::MutationPatch(MutationPatch::new(
            1,
            zstd::encode_all(changeset.as_slice(), 3).expect("compress"),
        )))
        .await
        .expect("send the mutation patch");
    match next_control(&mut client).await {
        ControlMessage::MutationApplied(_) => {}
        other => panic!("the write answered {other:?}"),
    }
    let frontier: i64 = connetto_schema_sync::connetto_writers::table
        .select(connetto_schema_sync::connetto_writers::frontier)
        .first(&mut pool.get().await.expect("a connection"))
        .await
        .expect("the write advanced the writer frontier");
    assert_eq!(frontier, 1);

    stream.abort();
    http.abort();
}
