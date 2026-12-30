//! A table generating a column between ordinary ones syncs both ways, each
//! side computing the generated column itself.
//!
//! Needs Docker, since the fixture starts its own Postgres.

use core::time::Duration;

use connetto_client::{ClientBuilder, ClientEvent, ConnettoConnection, SyncSchema};
use connetto_core::traits::Transport;
use connetto_server::{LoopbackTransport, PgSnapshotSource, RuntimeWritableCatalog, SessionConfig};
use connetto_test_harness::{
    Fixture, Server, ServerConfig, engine_ddl, pool_for, spawn_server, with_user,
};
use diesel::prelude::*;

const PG_DDL: &str = "-- connetto:major 1
CREATE TABLE notes (id INT PRIMARY KEY, owner UUID NOT NULL, title TEXT NOT NULL, \
shout TEXT GENERATED ALWAYS AS (upper(title)) STORED, body TEXT);";

const POLICIES: &str = "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_p ON notes
    USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid)
    WITH CHECK (owner = NULLIF(current_setting('app.user_id', true), '')::uuid);";

/// How long a frame that should arrive is given.
const DELIVERY: Duration = Duration::from_secs(30);

diesel::table! {
    /// The notes, on the replica and on the server alike.
    notes (id) {
        /// Row key.
        id -> Integer,
        /// Whose note it is.
        owner -> rosetta_uuid::sql_types::Uuid,
        /// The column `shout` is computed from.
        title -> Text,
        /// Computed by whichever side holds the row.
        shout -> Nullable<Text>,
        /// Payload.
        body -> Nullable<Text>,
    }
}

/// The client's schema, translated from the server's as a build bakes it.
fn schema() -> connetto_core::schema::SchemaBundle {
    connetto_test_harness::artifact_acknowledging::<connetto_test_harness::ConnettoDefaults>(
        connetto_translate::Documents::new(
            PG_DDL,
            POLICIES,
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ),
        &connetto_translate::Acknowledgements::new().with(
            connetto_translate::WarningPlace::table("notes"),
            "the titles written here hold ASCII letters only",
        ),
    )
    .expect("the documents translate")
    .bundle()
    .clone()
}

/// One note of Alice's on the server, which serves and accepts writes to
/// `notes` under row-level security.
async fn server(fixture: &Fixture) -> Server {
    fixture
        .setup(&[
            "DROP TABLE IF EXISTS notes CASCADE",
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_writer') \
             THEN CREATE ROLE app_writer LOGIN PASSWORD 'app_writer'; END IF; END $$",
            PG_DDL,
            POLICIES,
            "GRANT USAGE ON SCHEMA public TO app_writer",
            "GRANT connetto_sync_service TO app_writer",
            "GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO app_writer",
        ])
        .await;
    fixture
        .exec(
            "INSERT INTO notes (id, owner, title, body) \
             VALUES (1, 'f7d8be13-2a72-5104-bd02-7a5964737a91', 'first', 'seeded')",
        )
        .await;
    let writer_url = with_user(fixture.admin_url(), "app_writer", "app_writer");
    let engine_ddl = engine_ddl(PG_DDL);
    let snapshot = PgSnapshotSource::new(
        pool_for(&writer_url).await,
        connetto_test_harness::catalog(&engine_ddl),
    )
    .expect("snapshot source");
    let auth = super::support::shipped_auth(fixture, PG_DDL, POLICIES).await;
    spawn_server(
        ServerConfig::new(PG_DDL, fixture.admin_url())
            .with_writable(RuntimeWritableCatalog::builder().writable("notes").build())
            .with_replication(["notes"])
            .with_policies(POLICIES)
            .with_session(SessionConfig::new().with_schema_version(Some(schema().version()))),
        snapshot,
        auth,
        pool_for(&writer_url).await,
        fixture.admin().clone(),
    )
    .await
}

/// Alice's replica, attached to `server` and holding the snapshot of every
/// note she may see.
async fn alice(server: &Server) -> ConnettoConnection<impl Transport<Error: core::fmt::Display>> {
    let mut connection = ClientBuilder::new(
        SyncSchema::new(schema()),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .signed_in(super::support::held("alice"))
    .open_driven()
    .expect("open replica");
    connection.attach(server.attach()).await.expect("connect");
    connection
        .subscribe("notes", "SELECT * FROM notes")
        .await
        .expect("subscribe to notes");
    pump_until(&mut connection, |event, _| {
        matches!(event, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    connection
}

/// Pump events until `done` accepts one with the replica as it stands after
/// it, failing on a refused, deferred or conflicting write, on a refused
/// subscription, on an apply error, or after [`DELIVERY`].
async fn pump_until<T>(
    connection: &mut ConnettoConnection<T>,
    mut done: impl FnMut(&ClientEvent, &mut ConnettoConnection<T>) -> bool,
) where
    T: Transport,
    T::Error: core::fmt::Display,
{
    let deadline = tokio::time::Instant::now() + DELIVERY;
    loop {
        let event = tokio::time::timeout_at(deadline, connection.pump_one())
            .await
            .expect("the awaited event did not arrive in time")
            .expect("pump");
        if let ClientEvent::MutationRejected { .. }
        | ClientEvent::MutationDeferred { .. }
        | ClientEvent::MutationConflict { .. }
        | ClientEvent::NonFatal { .. } = event
        {
            panic!("the server refused: {event:?}");
        }
        if done(&event, connection) {
            return;
        }
    }
}

/// Every note on `connection`'s replica as `(id, title, shout, body)`, by id.
fn replica_notes<T>(
    connection: &mut ConnettoConnection<T>,
) -> Vec<(i32, String, Option<String>, Option<String>)>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    notes::table
        .order(notes::id.asc())
        .select((notes::id, notes::title, notes::shout, notes::body))
        .load(connection.conn())
        .expect("read the replica's notes")
}

/// Every note on the server as `(id, title, shout, body)`, by id.
async fn server_notes(fixture: &Fixture) -> Vec<(i32, String, Option<String>, Option<String>)> {
    let mut connection = fixture.admin().get().await.expect("admin connection");
    diesel_async::RunQueryDsl::load(
        notes::table.order(notes::id.asc()).select((
            notes::id,
            notes::title,
            notes::shout,
            notes::body,
        )),
        &mut *connection,
    )
    .await
    .expect("read the server's notes")
}

/// Write `change` to the replica, push it and wait for the server to apply it.
async fn upload<T>(
    connection: &mut ConnettoConnection<T>,
    change: impl FnOnce(&mut SqliteConnection) -> QueryResult<usize>,
) where
    T: Transport,
    T::Error: core::fmt::Display,
{
    change(connection.conn()).expect("the local write");
    connection.push().await.expect("push");
    pump_until(connection, |event, _| {
        matches!(event, ClientEvent::MutationApplied { .. })
    })
    .await;
}

fn note(id: i32, title: &str, body: &str) -> (i32, String, Option<String>, Option<String>) {
    (
        id,
        title.to_owned(),
        Some(title.to_uppercase()),
        Some(body.to_owned()),
    )
}

/// The snapshot and later inserts and updates land with the replica
/// computing the generated column.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_and_its_changes_land_on_a_table_generating_a_column() {
    let fixture = Fixture::acquire().await;
    let server = server(&fixture).await;
    let mut alice = alice(&server).await;
    assert_eq!(
        replica_notes(&mut alice),
        vec![note(1, "first", "seeded")],
        "the snapshot row"
    );

    fixture
        .exec(
            "INSERT INTO notes (id, owner, title, body) \
             VALUES (2, 'f7d8be13-2a72-5104-bd02-7a5964737a91', 'second', 'live'); \
             UPDATE notes SET title = 'renamed' WHERE id = 1",
        )
        .await;
    let expected = vec![note(1, "renamed", "seeded"), note(2, "second", "live")];
    pump_until(&mut alice, |event, connection| {
        matches!(event, ClientEvent::LivePatch { .. }) && replica_notes(connection) == expected
    })
    .await;
}

/// An insert, an update and a delete written on the replica each upload and
/// land on the server, which computes the generated column.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_lands_on_a_table_generating_a_column() {
    let fixture = Fixture::acquire().await;
    let server = server(&fixture).await;
    let mut alice = alice(&server).await;

    upload(&mut alice, |connection| {
        diesel::insert_into(notes::table)
            .values((
                notes::id.eq(3),
                notes::owner.eq(connetto_test_harness::ids::user("alice")),
                notes::title.eq("written"),
                notes::body.eq("on the device"),
            ))
            .execute(connection)
    })
    .await;
    assert_eq!(
        server_notes(&fixture).await,
        vec![
            note(1, "first", "seeded"),
            note(3, "written", "on the device")
        ],
        "the uploaded insert"
    );

    upload(&mut alice, |connection| {
        diesel::update(notes::table.find(3))
            .set(notes::title.eq("edited"))
            .execute(connection)
    })
    .await;
    assert_eq!(
        server_notes(&fixture).await,
        vec![
            note(1, "first", "seeded"),
            note(3, "edited", "on the device")
        ],
        "the uploaded update"
    );

    upload(&mut alice, |connection| {
        diesel::delete(notes::table.find(1)).execute(connection)
    })
    .await;
    assert_eq!(
        server_notes(&fixture).await,
        vec![note(3, "edited", "on the device")],
        "the uploaded delete"
    );
}
