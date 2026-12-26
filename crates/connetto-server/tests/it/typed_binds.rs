//! A subscription whose bind meets an enum column, through a running server.
//!
//! The client binds the label as the text its replica stores, so the snapshot
//! read and the live stream both have to take it as the enum's value.
//!
//! Needs Docker, because the fixture starts its own Postgres.

use std::time::Duration;

use connetto_core::messages::{SqliteValue, SubscriptionSpec};
use connetto_server::PgSnapshotSource;
use connetto_test_harness::{
    Fixture, HarnessAuth, PUBLICATION, ServerConfig, engine_ddl, snapshot_rows, spawn_server,
};

const PG_DDL: &str = "-- connetto:major 1\n\
                      CREATE TYPE ticket_state AS ENUM ('open', 'closed');\
                      CREATE TABLE tickets (id INT PRIMARY KEY, state ticket_state NOT NULL);";
const DELIVERY: Duration = Duration::from_secs(30);

#[tokio::test]
async fn an_enum_bound_by_its_label_is_read_and_followed() {
    let fixture = Fixture::acquire().await;
    fixture
        .setup(&[
            "DROP TABLE IF EXISTS tickets CASCADE",
            "DROP TYPE IF EXISTS ticket_state",
            PG_DDL,
            "INSERT INTO tickets VALUES (1, 'open'), (2, 'closed')",
        ])
        .await;
    let admin = fixture.admin().clone();
    let snapshot = PgSnapshotSource::new(
        admin.clone(),
        connetto_test_harness::catalog(&engine_ddl(PG_DDL)),
    )
    .expect("snapshot source")
    .with_publication(PUBLICATION);
    let auth = HarnessAuth::from_documents(PG_DDL, "", admin.clone());
    let config = ServerConfig::new(PG_DDL, fixture.admin_url()).with_replication(["tickets"]);
    let server = spawn_server(config, snapshot, auth, admin.clone(), admin).await;
    let mut client = server.connect();
    client
        .handshake_with(
            "alice",
            &format!("user:{}", connetto_test_harness::ids::user("alice")),
        )
        .await;
    client
        .subscribe_spec(
            "open",
            SubscriptionSpec::new("SELECT * FROM tickets WHERE state = ?")
                .with_binds(vec![SqliteValue::Text("open".to_owned())]),
        )
        .await;
    assert_eq!(
        snapshot_rows(&client.expect_snapshot("open").await),
        1,
        "the snapshot holds the one open ticket"
    );
    fixture.exec("INSERT INTO tickets VALUES (3, 'open')").await;
    client.wait_for_live(DELIVERY).await;
}
