//! A subscription naming a strict subset of a table's columns.
//!
//! The replica holds the application's whole table, so the server widens such a
//! subscription to whole rows, and every row it brings matches the server's,
//! at the snapshot and after a change to a column the list leaves out.
//!
//! Needs Docker, since the fixture starts its own Postgres.

use std::time::Duration;

use connetto_client::{ClientBuilder, ClientEvent, ConnettoConnection, SyncSchema};
use connetto_core::traits::Transport;
use connetto_server::{LoopbackTransport, PgSnapshotSource, SessionConfig};
use connetto_test_harness::{
    Fixture, Server, ServerConfig, engine_ddl, pool_for, spawn_server, with_user,
};
use diesel::prelude::*;

/// `body` is nullable in `notes` and required in `pages`, the two ways a
/// column a subscription leaves out can be declared.
const PG_DDL: &str = "-- connetto:major 1
CREATE TABLE notes (id INT PRIMARY KEY, owner UUID NOT NULL, title TEXT NOT NULL, body TEXT);
CREATE TABLE pages (id INT PRIMARY KEY, owner UUID NOT NULL, title TEXT NOT NULL, body TEXT NOT NULL);";

const POLICIES: &str = "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_p ON notes USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid);
ALTER TABLE pages ENABLE ROW LEVEL SECURITY;
CREATE POLICY pages_p ON pages USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid);";

/// How long a frame that should arrive is given.
const DELIVERY: Duration = Duration::from_secs(30);

diesel::table! {
    /// The replica's copy of the server's notes.
    notes (id) {
        /// Row key.
        id -> Integer,
        /// Whose note it is.
        owner -> rosetta_uuid::sql_types::Uuid,
        /// The column the subscription names.
        title -> Text,
        /// The column the subscription leaves out.
        body -> Nullable<Text>,
    }
}

diesel::table! {
    /// The replica's copy of the server's pages.
    pages (id) {
        /// Row key.
        id -> Integer,
        /// Whose page it is.
        owner -> rosetta_uuid::sql_types::Uuid,
        /// The column the subscription names.
        title -> Text,
        /// The required column the subscription leaves out.
        body -> Text,
    }
}
fn schema() -> connetto_core::schema::SchemaBundle {
    connetto_test_harness::bundle(connetto_translate::Documents::new(
        PG_DDL,
        POLICIES,
        connetto_test_harness::FIXTURE_ROLES,
        connetto_test_harness::FIXTURE_READER,
    ))
}

async fn server(fixture: &Fixture) -> Server {
    fixture
        .setup(&[
            "DROP TABLE IF EXISTS notes, pages CASCADE",
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_writer') \
             THEN CREATE ROLE app_writer LOGIN PASSWORD 'app_writer'; END IF; END $$",
            PG_DDL,
            POLICIES,
            "GRANT USAGE ON SCHEMA public TO app_writer",
            "GRANT connetto_sync_service, account_service, enrolment_service, account_auditor, abuse_service, identity_writer TO app_writer",
            "GRANT SELECT ON notes, pages TO app_writer",
        ])
        .await;
    fixture
        .exec(
            "INSERT INTO notes (id, owner, title, body) VALUES (1, 'f7d8be13-2a72-5104-bd02-7a5964737a91', 'kept', 'server body'); \
             INSERT INTO pages (id, owner, title, body) VALUES (1, 'f7d8be13-2a72-5104-bd02-7a5964737a91', 'kept', 'server body')",
        )
        .await;
    let reader = pool_for(&with_user(fixture.admin_url(), "app_writer", "app_writer")).await;
    // The one catalog the server parts read, the way the harness appends it
    // inside `spawn_server` (R77 decision 11).
    let engine_ddl = engine_ddl(PG_DDL);
    let snapshot =
        PgSnapshotSource::new(reader.clone(), connetto_test_harness::catalog(&engine_ddl))
            .expect("snapshot source");
    let auth = super::support::shipped_auth(fixture, PG_DDL, POLICIES).await;
    spawn_server(
        ServerConfig::new(PG_DDL, fixture.admin_url())
            .with_replication(["notes", "pages"])
            .with_session(SessionConfig::new().with_schema_version(Some(schema().version()))),
        snapshot,
        auth,
        reader,
        fixture.admin().clone(),
    )
    .await
}

/// Pump until the snapshot of the subscription named `sub_id` ends, failing on
/// a refusal, on an apply error, or after [`DELIVERY`].
async fn snapshot_lands<T>(conn: &mut ConnettoConnection<T>, sub_id: &str)
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    let deadline = tokio::time::Instant::now() + DELIVERY;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let event = tokio::time::timeout(remaining, conn.pump_one())
            .await
            .expect("the snapshot did not arrive in time")
            .expect("the snapshot applies");
        match event {
            ClientEvent::NonFatal {
                related_to: Some(id),
                detail,
            } if id == sub_id => panic!("the column subset was refused: {detail}"),
            ClientEvent::SnapshotEnd { sub_id: ended } if ended == sub_id => return,
            _ => {}
        }
    }
}

async fn alice(server: &Server) -> ConnettoConnection<LoopbackTransport> {
    let mut conn = ClientBuilder::new(
        SyncSchema::new(schema()),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .signed_in(super::support::held("alice"))
    .open_driven()
    .expect("open replica");
    conn.attach(server.attach()).await.expect("connect");
    conn
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resume_snapshots_only_new_and_interrupted_queries() {
    use connetto_core::messages::{SqliteValue, SubscriptionSpec};
    use std::collections::BTreeSet;

    let fixture = Fixture::acquire().await;
    let server = server(&fixture).await;
    let mut replica = alice(&server).await;
    let page = |number| {
        SubscriptionSpec::new("SELECT * FROM pages WHERE id = ?")
            .with_binds(vec![SqliteValue::Integer(number)])
    };
    tokio::time::timeout(Duration::from_secs(90), async {
        replica.subscribe("notes", "SELECT * FROM notes").await.unwrap();
        snapshot_lands(&mut replica, "notes").await;
        replica.subscribe_spec("empty", page(9)).await.unwrap();
        snapshot_lands(&mut replica, "empty").await;
        fixture.exec("UPDATE notes SET body = 'cursor' WHERE id = 1").await;
        loop {
            if matches!(replica.pump_one().await.unwrap(), ClientEvent::LivePatch { sub_id, .. } if sub_id == "notes") {
                break;
            }
        }
        replica.subscribe_spec("partial", page(1)).await.unwrap();
        loop {
            if matches!(replica.pump_one().await.unwrap(), ClientEvent::SnapshotApplied { sub_id } if sub_id == "partial") {
                break;
            }
        }
        replica.disconnect();
        replica.subscribe_spec("fresh", page(8)).await.unwrap();
        replica.attach(server.attach()).await.unwrap();
        let mut pending = BTreeSet::from(["notes", "empty", "partial", "fresh"]);
        let mut begun = BTreeSet::new();
        while !pending.is_empty() {
            match replica.pump_one().await.unwrap() {
                ClientEvent::SnapshotBegin { sub_id } => {begun.insert(sub_id);}
                ClientEvent::SnapshotEnd { sub_id } => {pending.remove(sub_id.as_str());}
                ClientEvent::NonFatal { detail, .. } => panic!("{detail}"),
                _ => {}
            }
        }
        assert_eq!(begun, BTreeSet::from(["fresh".to_owned(), "partial".to_owned()]));
        replica.disconnect();
        replica.subscribe_spec("empty", page(1)).await.unwrap();
        replica.attach(server.attach()).await.unwrap();
        loop {
            match replica.pump_one().await.unwrap() {
                ClientEvent::SnapshotBegin { sub_id } if sub_id == "empty" => break,
                ClientEvent::SnapshotEnd { sub_id } if sub_id == "empty" => panic!("A changed bind skipped the first snapshot"),
                _ => {}
            }
        }
        snapshot_lands(&mut replica, "empty").await;
        replica.unsubscribe("partial").await.unwrap();
        assert_eq!(pages::table.select(pages::body).load::<String>(replica.conn()).unwrap(), ["server body"]);
    }).await.expect("subscription resume deadline");
}

/// A left-out nullable column matches the server at snapshot completion and after its live-patch event.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_left_out_column_matches_the_server() {
    let fixture = Fixture::acquire().await;
    let server = server(&fixture).await;
    let mut alice = alice(&server).await;

    alice
        .subscribe("titles", "SELECT id, owner, title FROM notes")
        .await
        .expect("send the subscription");
    snapshot_lands(&mut alice, "titles").await;
    let body: Option<String> = notes::table
        .find(1)
        .select(notes::body)
        .first(alice.conn())
        .expect("the snapshot row is in the replica");
    assert_eq!(
        body.as_deref(),
        Some("server body"),
        "the replica holds a body the server row does not"
    );

    fixture
        .exec("UPDATE notes SET body = 'changed' WHERE id = 1")
        .await;
    let deadline = tokio::time::Instant::now() + DELIVERY;
    loop {
        let event = tokio::time::timeout_at(deadline, alice.pump_one())
            .await
            .expect("the live patch arrives within the deadline")
            .expect("the live patch applies");
        match event {
            ClientEvent::LivePatch { sub_id, .. } if sub_id == "titles" => break,
            ClientEvent::NonFatal {
                related_to: Some(sub_id),
                detail,
            } if sub_id == "titles" => panic!("the column subset was refused: {detail}"),
            _ => {}
        }
    }
    let body: Option<String> = notes::table
        .find(1)
        .select(notes::body)
        .first(alice.conn())
        .expect("the updated row is in the replica");
    assert_eq!(body.as_deref(), Some("changed"));
}

/// A left-out required column lands with its row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_left_out_required_column_lands_with_its_row() {
    let fixture = Fixture::acquire().await;
    let server = server(&fixture).await;
    let mut alice = alice(&server).await;

    alice
        .subscribe("pages", "SELECT id, owner, title FROM pages")
        .await
        .expect("send the subscription");
    snapshot_lands(&mut alice, "pages").await;
    let body: Option<String> = pages::table
        .find(1)
        .select(pages::body)
        .first(alice.conn())
        .optional()
        .expect("read the replica");
    assert_eq!(
        body.as_deref(),
        Some("server body"),
        "the replica's row differs from the server's"
    );
}
