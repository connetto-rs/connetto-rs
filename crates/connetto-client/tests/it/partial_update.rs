//! An update uploads the key and the cells it changed, and the server judges
//! it under an owner policy on the stored row with those cells over it.
//!
//! Needs Docker, since the fixture starts its own Postgres.

use core::time::Duration;

use connetto_client::{ClientBuilder, ClientEvent, ConnettoConnection, SyncSchema};
use connetto_core::messages::MutationRejectReason;
use connetto_core::schema::SchemaBundle;
use connetto_core::traits::Transport;
use connetto_server::{LoopbackTransport, PgSnapshotSource, RuntimeWritableCatalog, SessionConfig};
use connetto_test_harness::{
    Fixture, Server, ServerConfig, engine_ddl, pool_for, spawn_server, with_user,
};
use diesel::prelude::*;

const DELIVERY: Duration = Duration::from_secs(30);

/// One table guarded by an owner policy, as the server declares it.
struct Guarded {
    /// The table's name.
    name: &'static str,
    /// The server's DDL creating it.
    ddl: &'static str,
    /// The owner policy over it.
    policies: &'static str,
}

const PLAIN: Guarded = Guarded {
    name: "plain",
    ddl: "-- connetto:major 1
CREATE TABLE plain (id INT PRIMARY KEY, owner TEXT, title TEXT, body TEXT);",
    policies: "ALTER TABLE plain ENABLE ROW LEVEL SECURITY;
CREATE POLICY plain_p ON plain
    USING (owner = current_setting('app.user_id', true))
    WITH CHECK (owner = current_setting('app.user_id', true));",
};

const DATED: Guarded = Guarded {
    name: "dated",
    ddl: "-- connetto:major 1
CREATE TABLE dated (day DATE PRIMARY KEY, owner TEXT, title TEXT, body TEXT);",
    policies: "ALTER TABLE dated ENABLE ROW LEVEL SECURITY;
CREATE POLICY dated_p ON dated
    USING (owner = current_setting('app.user_id', true))
    WITH CHECK (owner = current_setting('app.user_id', true));",
};

const PAIRED: Guarded = Guarded {
    name: "paired",
    ddl: "-- connetto:major 1
CREATE TABLE paired (
    namespace TEXT NOT NULL,
    id INT NOT NULL,
    owner TEXT,
    title TEXT,
    body TEXT,
    PRIMARY KEY (namespace, id)
);",
    policies: "ALTER TABLE paired ENABLE ROW LEVEL SECURITY;
CREATE POLICY paired_p ON paired
    USING (owner = current_setting('app.user_id', true))
    WITH CHECK (owner = current_setting('app.user_id', true));",
};

diesel::table! {
    /// The policy-guarded table, on the replica and on the server alike.
    plain (id) {
        /// Row key.
        id -> Integer,
        /// The `app.user_id` the policy admits.
        owner -> Nullable<Text>,
        /// The column the partial update changes.
        title -> Nullable<Text>,
        /// A column no update touches.
        body -> Nullable<Text>,
    }
}

diesel::table! {
    /// The policy-guarded table keyed by a date, which the replica stores as text.
    dated (day) {
        /// Row key, never read back from the server.
        day -> Text,
        /// The `app.user_id` the policy admits.
        owner -> Nullable<Text>,
        /// The column the partial update changes.
        title -> Nullable<Text>,
        /// A column no update touches.
        body -> Nullable<Text>,
    }
}

diesel::table! {
    /// The policy-guarded table keyed by a namespace and an id within it.
    paired (namespace, id) {
        /// The key's first column.
        namespace -> Text,
        /// The key's second column, repeated across namespaces.
        id -> Integer,
        /// The `app.user_id` the policy admits.
        owner -> Nullable<Text>,
        /// The column the partial update changes.
        title -> Nullable<Text>,
        /// A column no update touches.
        body -> Nullable<Text>,
    }
}

type Row = (i32, Option<String>, Option<String>, Option<String>);

/// The client's schema, translated from `table`'s DDL and `policies` as a build bakes it.
fn schema(table: &Guarded, policies: &str) -> SchemaBundle {
    connetto_translate::translate::<String>(connetto_translate::Documents::new(
        table.ddl,
        policies,
        connetto_test_harness::FIXTURE_ROLES,
        connetto_test_harness::FIXTURE_READER,
    ))
    .expect("translate the sources")
}

/// A server accepting writes to `table` under row-level security from replicas of `schema`.
async fn server(fixture: &Fixture, table: &Guarded, schema: &SchemaBundle) -> Server {
    let drop = format!("DROP TABLE IF EXISTS {} CASCADE", table.name);
    let grant = format!(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON {} TO app_writer",
        table.name
    );
    fixture
        .setup(&[
            drop.as_str(),
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_writer') \
             THEN CREATE ROLE app_writer LOGIN PASSWORD 'app_writer'; END IF; END $$",
            table.ddl,
            table.policies,
            "GRANT USAGE ON SCHEMA public TO app_writer",
            "GRANT connetto_sync_service TO app_writer",
            grant.as_str(),
        ])
        .await;
    let writer_url = with_user(fixture.admin_url(), "app_writer", "app_writer");
    let engine_ddl = engine_ddl(table.ddl);
    let snapshot = PgSnapshotSource::new(
        pool_for(&writer_url).await,
        connetto_test_harness::catalog(&engine_ddl),
    )
    .expect("snapshot source");
    let auth = super::support::shipped_auth(fixture, table.ddl, table.policies).await;
    spawn_server(
        ServerConfig::new(table.ddl, fixture.admin_url())
            .with_writable(
                RuntimeWritableCatalog::builder()
                    .writable(table.name)
                    .build(),
            )
            .with_replication([table.name])
            .with_policies(table.policies)
            .with_session(SessionConfig::new().with_schema_version(Some(schema.version()))),
        snapshot,
        auth,
        pool_for(&writer_url).await,
        fixture.admin().clone(),
    )
    .await
}

/// Alice's replica of `schema`, attached to `server` with its snapshot of `table` landed.
async fn alice(
    server: &Server,
    table: &Guarded,
    schema: SchemaBundle,
) -> ConnettoConnection<impl Transport<Error: core::fmt::Display>> {
    let mut connection = ClientBuilder::new(
        SyncSchema::new(schema),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .signed_in(super::support::held("alice"))
    .open_driven()
    .expect("open replica");
    connection.attach(server.attach()).await.expect("connect");
    connection
        .subscribe(table.name, &format!("SELECT * FROM {}", table.name))
        .await
        .expect("subscribe to the table");
    let deadline = tokio::time::Instant::now() + DELIVERY;
    loop {
        let event = tokio::time::timeout_at(deadline, connection.pump_one())
            .await
            .expect("the snapshot did not arrive in time")
            .expect("pump");
        if matches!(event, ClientEvent::SnapshotEnd { .. }) {
            return connection;
        }
    }
}

/// Write `change` to the replica, push it and return the server's answer to
/// it, skipping every event that answers no write.
async fn upload<T>(
    connection: &mut ConnettoConnection<T>,
    change: impl FnOnce(&mut SqliteConnection) -> QueryResult<usize>,
) -> ClientEvent
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    change(connection.conn()).expect("the local write");
    connection.push().await.expect("push");
    let deadline = tokio::time::Instant::now() + DELIVERY;
    loop {
        let event = tokio::time::timeout_at(deadline, connection.pump_one())
            .await
            .expect("the write was not answered in time")
            .expect("pump");
        if let ClientEvent::MutationApplied { .. }
        | ClientEvent::MutationRejected { .. }
        | ClientEvent::MutationDeferred { .. }
        | ClientEvent::MutationConflict { .. }
        | ClientEvent::NonFatal { .. } = event
        {
            return event;
        }
    }
}

/// Every row of `plain` on the server, by id.
async fn server_rows(fixture: &Fixture) -> Vec<Row> {
    let mut connection = fixture.admin().get().await.expect("admin connection");
    diesel_async::RunQueryDsl::load(plain::table.order(plain::id.asc()), &mut *connection)
        .await
        .expect("read the server's rows")
}

/// The owner, title and body of every row of `dated` on the server.
async fn dated_rows(fixture: &Fixture) -> Vec<(Option<String>, Option<String>, Option<String>)> {
    let mut connection = fixture.admin().get().await.expect("admin connection");
    diesel_async::RunQueryDsl::load(
        dated::table.select((dated::owner, dated::title, dated::body)),
        &mut *connection,
    )
    .await
    .expect("read the server's rows")
}

/// The namespace, title and body of every row of `paired` on the server, by namespace.
async fn paired_rows(fixture: &Fixture) -> Vec<(String, Option<String>, Option<String>)> {
    let mut connection = fixture.admin().get().await.expect("admin connection");
    diesel_async::RunQueryDsl::load(
        paired::table
            .select((paired::namespace, paired::title, paired::body))
            .order(paired::namespace.asc()),
        &mut *connection,
    )
    .await
    .expect("read the server's rows")
}

/// The textual id `app.user_id` carries for `name`.
fn user(name: &str) -> String {
    connetto_test_harness::ids::user(name).to_string()
}

/// The row `id` as the server stores it, owned by `owner`.
fn row(id: i32, owner: &str, title: &str, body: &str) -> Row {
    (
        id,
        Some(user(owner)),
        Some(title.to_owned()),
        Some(body.to_owned()),
    )
}

/// Assert `answer` applied the write `what` names.
fn assert_applied(answer: &ClientEvent, what: &str) {
    assert!(
        matches!(answer, ClientEvent::MutationApplied { .. }),
        "{what}: {answer:?}"
    );
}

/// Insert one row of Alice's and assert it lands.
async fn insert_first<T>(fixture: &Fixture, connection: &mut ConnettoConnection<T>)
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    let answer = upload(connection, |replica| {
        diesel::insert_into(plain::table)
            .values((
                plain::id.eq(1),
                plain::owner.eq(user("alice")),
                plain::title.eq("first"),
                plain::body.eq("kept"),
            ))
            .execute(replica)
    })
    .await;
    assert_applied(&answer, "the insert");
    assert_eq!(
        server_rows(fixture).await,
        vec![row(1, "alice", "first", "kept")],
        "the inserted row"
    );
}

/// An update naming only `title` lands, and so does the delete after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_update_under_an_owner_policy_lands() {
    let fixture = Fixture::acquire().await;
    let schema = schema(&PLAIN, PLAIN.policies);
    let server = server(&fixture, &PLAIN, &schema).await;
    let mut alice = alice(&server, &PLAIN, schema).await;
    insert_first(&fixture, &mut alice).await;

    let answer = upload(&mut alice, |replica| {
        diesel::update(plain::table.find(1))
            .set(plain::title.eq("edited"))
            .execute(replica)
    })
    .await;
    assert_applied(&answer, "the update");
    assert_eq!(
        server_rows(&fixture).await,
        vec![row(1, "alice", "edited", "kept")],
        "the updated row"
    );

    let answer = upload(&mut alice, |replica| {
        diesel::delete(plain::table.find(1)).execute(replica)
    })
    .await;
    assert_applied(&answer, "the delete");
    assert_eq!(server_rows(&fixture).await, Vec::new(), "the deleted row");
}

/// An update naming only `title` of a row keyed by a date lands, the stored
/// row read back by its date key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_update_of_a_row_keyed_by_a_date_lands() {
    let fixture = Fixture::acquire().await;
    let schema = schema(&DATED, DATED.policies);
    let server = server(&fixture, &DATED, &schema).await;
    let mut alice = alice(&server, &DATED, schema).await;
    let answer = upload(&mut alice, |replica| {
        diesel::insert_into(dated::table)
            .values((
                dated::day.eq("2026-12-20"),
                dated::owner.eq(user("alice")),
                dated::title.eq("first"),
                dated::body.eq("kept"),
            ))
            .execute(replica)
    })
    .await;
    assert_applied(&answer, "the insert");

    let answer = upload(&mut alice, |replica| {
        diesel::update(dated::table.find("2026-12-20"))
            .set(dated::title.eq("edited"))
            .execute(replica)
    })
    .await;
    assert_applied(&answer, "the update");
    assert_eq!(
        dated_rows(&fixture).await,
        vec![(
            Some(user("alice")),
            Some("edited".to_owned()),
            Some("kept".to_owned())
        )],
        "the updated row"
    );
}

/// One upload updating `title` of two rows sharing an id in two namespaces
/// lands, each stored row read back by its whole key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_update_of_two_rows_under_a_composite_key_lands() {
    let fixture = Fixture::acquire().await;
    let schema = schema(&PAIRED, PAIRED.policies);
    let server = server(&fixture, &PAIRED, &schema).await;
    let mut alice = alice(&server, &PAIRED, schema).await;
    let answer = upload(&mut alice, |replica| {
        diesel::insert_into(paired::table)
            .values(["north", "south"].map(|namespace| {
                (
                    paired::namespace.eq(namespace),
                    paired::id.eq(1),
                    paired::owner.eq(user("alice")),
                    paired::title.eq("first"),
                    paired::body.eq(namespace),
                )
            }))
            .execute(replica)
    })
    .await;
    assert_applied(&answer, "the insert");

    let answer = upload(&mut alice, |replica| {
        diesel::update(paired::table)
            .set(paired::title.eq("edited"))
            .execute(replica)
    })
    .await;
    assert_applied(&answer, "the update");
    assert_eq!(
        paired_rows(&fixture).await,
        ["north", "south"].map(|namespace| (
            namespace.to_owned(),
            Some("edited".to_owned()),
            Some(namespace.to_owned())
        )),
        "the updated rows"
    );
}

/// An update handing the row to Bob leaves Alice's policy, so the server
/// refuses it and keeps the row.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_update_moving_the_row_out_of_the_policy_is_refused() {
    let fixture = Fixture::acquire().await;
    // A replica guarding the policy refuses this write itself, so this one holds no policy.
    let schema = schema(&PLAIN, "");
    let server = server(&fixture, &PLAIN, &schema).await;
    let mut alice = alice(&server, &PLAIN, schema).await;
    insert_first(&fixture, &mut alice).await;

    let answer = upload(&mut alice, |replica| {
        diesel::update(plain::table.find(1))
            .set(plain::owner.eq(user("bob")))
            .execute(replica)
    })
    .await;
    assert!(
        matches!(
            answer,
            ClientEvent::MutationRejected {
                reason: MutationRejectReason::Unauthorized,
                ..
            }
        ),
        "the update: {answer:?}"
    );
    assert_eq!(
        server_rows(&fixture).await,
        vec![row(1, "alice", "first", "kept")],
        "the row the refused update leaves"
    );
}
