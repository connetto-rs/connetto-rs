//! A share key filters the snapshot and live delivery.

use std::time::Duration;

use connetto_server::{Materializer, PgSnapshotSource};
use connetto_test_harness::{
    Fixture, HarnessAuth, ServerConfig, engine_ddl, pool_for, spawn_server, with_user,
};
use diesel::prelude::*;

/// The catalog the snapshot encoder and the read filter both parse.
const PG_DDL: &str = "\
CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT NOT NULL, body TEXT NOT NULL, resource_namespace_id UUID NOT NULL, resource_id UUID NOT NULL, FOREIGN KEY (resource_namespace_id, resource_id) REFERENCES resources (namespace_id, id));";

/// The row policies beside the catalog, for the materializer's folded read rule.
const POLICIES: &str = "\
ALTER TABLE notes ENABLE ROW LEVEL SECURITY; \
CREATE POLICY notes_p ON notes USING ( \
   owner = current_setting('app.user_id', true) \
   OR EXISTS (SELECT 1 FROM grants WHERE grants.resource_namespace_id = notes.resource_namespace_id AND grants.resource_id = notes.resource_id));";

const REPLICA_DDL: &str = "CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT, body TEXT, resource_namespace_id BLOB NOT NULL, resource_id BLOB NOT NULL);";

/// The key alice grants over notes 1 and 3, and nothing else.
const KEY: &str = r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8000-000000000030"}"#;

diesel::table! {
    /// Test table for share key filtering
    notes (id) {
        /// Note identifier, the primary key
        id -> Integer,
        /// Identity that owns the note
        owner -> Text,
        /// Note content
        body -> Text,
        resource_namespace_id -> rosetta_uuid::diesel_impls::Uuid,
        resource_id -> rosetta_uuid::diesel_impls::Uuid,
    }
}

/// The note ids a patchset carries, read off a replica it was applied to, which
/// is what a client would actually be holding.
fn ids_in(patchset_zstd: &[u8]) -> Vec<i32> {
    let mut replica = SqliteConnection::establish(":memory:").expect("open replica");
    diesel::RunQueryDsl::execute(diesel::sql_query(REPLICA_DDL), &mut replica)
        .expect("replica ddl");
    // The one catalog the server classifies with, so the patch's table
    // numbers line up with the replica's (R77 decision 11).
    Materializer::builder(connetto_test_harness::catalog(&engine_ddl(PG_DDL)))
        .with_audit_schema::<connetto_server::defaults::ConnettoAudit>()
        .build()
        .expect("applier")
        .apply_diffset(patchset_zstd, &mut replica)
        .expect("apply patchset");
    diesel::RunQueryDsl::load(
        notes::table.order(notes::id).select(notes::id),
        &mut replica,
    )
    .expect("read replica")
}

async fn insert_note(
    fixture: &Fixture,
    shares: &connetto_test_harness::share_links::ShareFixture,
    identifier: i32,
    body: &str,
) {
    let mut connection = fixture.admin().get().await.expect("fixture connection");
    diesel_async::RunQueryDsl::execute(
        diesel::insert_into(notes::table).values((
            notes::id.eq(identifier),
            notes::owner.eq(shares.owner.to_string()),
            notes::body.eq(body),
            notes::resource_namespace_id.eq(shares.namespace_id),
            notes::resource_id.eq(connetto_test_harness::fanout::paper_resource(identifier)),
        )),
        &mut *connection,
    )
    .await
    .expect("insert note");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_share_key_filters_the_snapshot_and_the_live_stream_alike() {
    let fixture = Fixture::acquire().await;
    let shares = connetto_test_harness::share_links::ShareFixture::new(
        connetto_test_harness::ids::user("alice"),
    );
    shares.seed(fixture.admin()).await;
    let link = serde_json::from_str(KEY).expect("share link");
    shares.link(fixture.admin(), link).await;
    for identifier in 1..=4 {
        let resource = connetto_test_harness::fanout::paper_resource(identifier);
        shares.resource(fixture.admin(), resource).await;
        if identifier == 1 || identifier == 3 {
            shares
                .grant(
                    fixture.admin(),
                    resource,
                    link,
                    connetto_schema::authz_role::Role::Reader,
                )
                .await;
        }
    }
    fixture
        .setup(&[
            "DROP TABLE IF EXISTS notes CASCADE",
            "TRUNCATE connetto_writers, connetto_settlements, connetto_session_writers, connetto_courier_notices",
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_writer') \
             THEN CREATE ROLE app_writer LOGIN PASSWORD 'app_writer'; END IF; END $$",
            PG_DDL,
            POLICIES,
            "GRANT USAGE ON SCHEMA public TO app_writer",
            "GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO app_writer",
        ])
        .await;
    insert_note(&fixture, &shares, 1, "shared").await;
    insert_note(&fixture, &shares, 2, "private").await;
    fixture
        .exec("GRANT connetto_sync_service, account_service, enrolment_service, account_auditor, abuse_service, identity_writer TO app_writer")
        .await;
    fixture
        .setup_roles(connetto_test_harness::FIXTURE_ROLES)
        .await;
    fixture.exec("GRANT anon, authenticated, bot_installation, bot, delegated, connetto_sync_service, account_service, enrolment_service, account_auditor, abuse_service, identity_writer TO app_writer WITH INHERIT FALSE, SET TRUE").await;
    let writer_pool = pool_for(&with_user(fixture.admin_url(), "app_writer", "app_writer")).await;
    let server = spawn_server(
        ServerConfig::new(PG_DDL, fixture.admin_url())
            .with_policies(POLICIES)
            .with_replication(["notes"]),
        // The one catalog the server parts read, the way the harness appends
        // it inside `spawn_server` (R77 decision 11).
        PgSnapshotSource::new(
            writer_pool.clone(),
            connetto_test_harness::catalog(&engine_ddl(PG_DDL)),
        )
        .expect("snapshot source")
        .with_kind_roles(connetto_core::KindRoles::defaults().clone()),
        HarnessAuth::from_deployment(
            connetto_translate::Documents::new(
                PG_DDL,
                POLICIES,
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            )
            .with_core(connetto_schema::SQL),
            writer_pool.clone(),
        ),
        writer_pool,
        fixture.admin().clone(),
    )
    .await;

    // A caller with no identity whatsoever, holding one share key.
    let mut bearer = server.connect();
    bearer.handshake_presenting("bearer", &[KEY], None).await;
    bearer.subscribe("notes", "SELECT * FROM notes").await;

    // The snapshot carries the shared note and not alice's private one.
    let patches = bearer.expect_snapshot("notes").await;
    let snapshot_ids: Vec<i32> = patches
        .iter()
        .flat_map(|patch| ids_in(&patch.patchset_zstd))
        .collect();
    assert_eq!(
        snapshot_ids,
        vec![1],
        "the snapshot shows exactly what the key is granted"
    );

    // Now the live half. The uncovered row is written first, so replication
    // order alone would deliver it first if the filter were not applied.
    insert_note(&fixture, &shares, 4, "still private").await;
    insert_note(&fixture, &shares, 3, "also shared").await;

    let live = bearer.wait_for_live(Duration::from_secs(20)).await;
    assert_eq!(
        live.sub_id, "notes",
        "live patch for the right subscription"
    );
    assert_eq!(
        ids_in(&live.patchset_zstd),
        vec![3],
        "the first live patch is the shared row, so the earlier unshared write was withheld"
    );

    bearer.close().await;
    drop(server);
}
