//! A client write through a harness server whose roles document grants the
//! table to the kind roles alone.
//!
//! Needs Docker, because the fixture starts its own Postgres.

use connetto_core::KindRoles;
use connetto_core::messages::ControlMessage;
use connetto_server::{PgSnapshotSource, RuntimeWritableCatalog};
use connetto_test_harness::{
    FIXTURE_READER, FIXTURE_ROLES, Fixture, HarnessAuth, ServerConfig, engine_ddl,
    insert_changeset, pool_for, spawn_server, with_user,
};
use sqlite_diff_rs::Value;

const PG_DDL: &str = "-- connetto:major 1\n\
                      CREATE TABLE kind_notes (id INT PRIMARY KEY, body TEXT);";

/// The reader holds no grant on `kind_notes`, so the write applies only when
/// the server acts as the caller's kind role, which the roles document grants
/// every table.
#[tokio::test]
async fn a_write_applies_as_the_callers_kind_role() {
    let fixture = Fixture::acquire().await;
    fixture
        .setup(&[
            "DROP TABLE IF EXISTS kind_notes CASCADE",
            "DROP TABLE IF EXISTS _connetto_writers, _connetto_settled, \
             _connetto_session_writers, _connetto_courier_notices CASCADE",
            PG_DDL,
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_reader') \
             THEN CREATE ROLE app_reader LOGIN PASSWORD 'app_reader'; END IF; END $$",
        ])
        .await;
    connetto_test_harness::provision_writers(fixture.admin()).await;
    fixture.setup_roles(FIXTURE_ROLES).await;
    fixture
        .setup(&[
            "REVOKE ALL ON kind_notes FROM app_reader",
            "GRANT SELECT, INSERT, UPDATE, DELETE ON _connetto_writers, _connetto_settled, \
             _connetto_session_writers, _connetto_courier_notices TO app_reader",
            "GRANT USAGE ON SEQUENCE _connetto_courier_notices_id_seq TO app_reader",
        ])
        .await;

    let admin = fixture.admin().clone();
    let reader = pool_for(&with_user(
        fixture.admin_url(),
        FIXTURE_READER,
        FIXTURE_READER,
    ))
    .await;
    let engine_ddl = engine_ddl(PG_DDL);
    let snapshot = PgSnapshotSource::from_ddl(admin.clone(), &engine_ddl).expect("snapshot source");
    let auth = HarnessAuth::from_documents(PG_DDL, "", admin.clone());
    let server = spawn_server(
        ServerConfig::new(PG_DDL, fixture.admin_url())
            .with_writable(
                RuntimeWritableCatalog::builder()
                    .writable("kind_notes")
                    .build(),
            )
            .with_replication(["kind_notes"])
            .with_kind_roles(KindRoles::defaults().clone()),
        snapshot,
        auth,
        reader,
        admin,
    )
    .await;

    let mut client = server.connect();
    client
        .handshake_with("alice", "user:f7d8be13-2a72-5104-bd02-7a5964737a91")
        .await;
    client
        .upload(
            1,
            insert_changeset(
                "kind_notes",
                &["id", "body"],
                &[0],
                vec![Value::Integer(1), Value::Text("hello".to_owned())],
            ),
        )
        .await;
    let ControlMessage::MutationApplied(ack) = client.next_control().await else {
        panic!("the write applies as the caller's kind role");
    };
    assert_eq!(ack.client_seq, 1);
}
