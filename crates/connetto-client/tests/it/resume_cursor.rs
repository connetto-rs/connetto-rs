//! What each subscription is owed after a connection drops while several of
//! them are catching up.
//!
//! The first tests run against the real server and need Docker, since the
//! fixture starts its own Postgres. The rest read the positions the client
//! resumes from off a server the test drives frame by frame.

use core::time::Duration;

use connetto_client::{ClientBuilder, ClientEvent, ConnettoConnection, SyncSchema};
use connetto_core::Cursor;
use connetto_core::messages::{ControlMessage, Handshake, NonFatalError, SUBSCRIPTION_REFUSED};
use connetto_server::{LoopbackTransport, PgSnapshotSource, SessionConfig};
use connetto_test_harness::{
    Fixture, Server, ServerConfig, engine_ddl, pool_for, spawn_server, with_user,
};
use diesel::prelude::*;

use super::holdings::{LABEL, ORDERS, Patch, Session, TERM, inserts};

const PG_DDL: &str = "-- connetto:major 1
CREATE TABLE notes (id INT PRIMARY KEY, owner UUID NOT NULL, body TEXT NOT NULL);
CREATE TABLE pages (id INT PRIMARY KEY, owner UUID NOT NULL, body TEXT NOT NULL);";

const POLICIES: &str = "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_p ON notes USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid);
ALTER TABLE pages ENABLE ROW LEVEL SECURITY;
CREATE POLICY pages_p ON pages USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid);";

const DELIVERY: Duration = Duration::from_secs(30);

diesel::table! {
    /// The replica's copy of the server's notes.
    notes (id) {
        /// Row key.
        id -> Integer,
        /// Whose note it is.
        owner -> rosetta_uuid::sql_types::Uuid,
        /// What the test changes.
        body -> Text,
    }
}

diesel::table! {
    /// The replica's copy of the server's pages.
    pages (id) {
        /// Row key.
        id -> Integer,
        /// Whose page it is.
        owner -> rosetta_uuid::sql_types::Uuid,
        /// What the test changes.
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
    let owner = connetto_test_harness::ids::user("alice");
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
        .exec(&format!(
            "INSERT INTO notes VALUES (1, '{owner}', 'old'); \
             INSERT INTO pages VALUES (1, '{owner}', 'old')"
        ))
        .await;
    let reader = pool_for(&with_user(fixture.admin_url(), "app_writer", "app_writer")).await;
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

/// Change the one row of `table` and wait until the server recorded the commit.
async fn change(fixture: &Fixture, server: &Server, table: &str) {
    #[derive(diesel::QueryableByName)]
    struct Transaction {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        number: i64,
    }
    let mut commits = server.manager().ingested_commits();
    let mut connection = fixture.admin().get().await.expect("admin connection");
    let transaction: Transaction = diesel_async::RunQueryDsl::get_result(
        diesel::sql_query(format!(
            "UPDATE {table} SET body = 'changed' WHERE id = 1 \
             RETURNING xmin::text::bigint AS number"
        )),
        &mut *connection,
    )
    .await
    .expect("change the row");
    tokio::time::timeout(DELIVERY, async {
        loop {
            let commit = commits.recv().await.expect("ingestion notification");
            if i64::from(commit.position().xid().0) == transaction.number {
                break;
            }
        }
    })
    .await
    .expect("the change is ingested");
}

/// Pump until `done` accepts an event, failing on a refusal or after [`DELIVERY`].
async fn pump_until(
    replica: &mut ConnettoConnection<LoopbackTransport>,
    mut done: impl FnMut(&ClientEvent) -> bool,
) {
    tokio::time::timeout(DELIVERY, async {
        loop {
            let event = replica.pump_one().await.expect("the frame applies");
            if let ClientEvent::NonFatal { detail, .. } = &event {
                panic!("refused: {detail}");
            }
            if done(&event) {
                break;
            }
        }
    })
    .await
    .expect("the expected event arrives in time");
}

fn bodies(replica: &mut ConnettoConnection<LoopbackTransport>) -> (String, String) {
    (
        notes::table
            .find(1)
            .select(notes::body)
            .first(replica.conn())
            .expect("the note is in the replica"),
        pages::table
            .find(1)
            .select(pages::body)
            .first(replica.conn())
            .expect("the page is in the replica"),
    )
}

/// Drop the connection of a resuming replica at the first event of `a` that
/// `cut` accepts, before anything of `b` was read, and resume once more.
async fn resume_after_a_cut(cut: impl Fn(&ClientEvent) -> bool) {
    let fixture = Fixture::acquire().await;
    let server = server(&fixture).await;
    let mut replica = ClientBuilder::new(
        SyncSchema::new(schema()),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .signed_in(super::support::held("alice"))
    .open_driven()
    .expect("open replica");
    replica.attach(server.attach()).await.expect("connect");
    for (label, query) in [("a", "SELECT * FROM notes"), ("b", "SELECT * FROM pages")] {
        replica.subscribe(label, query).await.expect("subscribe");
        pump_until(
            &mut replica,
            |event| matches!(event, ClientEvent::SnapshotEnd { sub_id } if sub_id == label),
        )
        .await;
    }
    replica.disconnect();
    change(&fixture, &server, "pages").await;
    change(&fixture, &server, "notes").await;

    replica.attach(server.attach()).await.expect("resume");
    pump_until(&mut replica, |event| {
        assert!(
            !matches!(
                event,
                ClientEvent::LivePatch { sub_id, .. } | ClientEvent::SnapshotEnd { sub_id }
                    if sub_id == "b"
            ),
            "the cut comes before anything of b"
        );
        cut(event)
    })
    .await;
    replica.disconnect();
    assert_eq!(
        bodies(&mut replica),
        ("changed".to_owned(), "old".to_owned())
    );

    replica.attach(server.attach()).await.expect("resume again");
    let mut ended = 0;
    pump_until(&mut replica, |event| {
        ended += usize::from(matches!(event, ClientEvent::SnapshotEnd { .. }));
        ended == 2
    })
    .await;
    assert_eq!(
        bodies(&mut replica),
        ("changed".to_owned(), "changed".to_owned())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_after_one_catch_up_ended_keeps_the_other_subscriptions_changes() {
    resume_after_a_cut(
        |event| matches!(event, ClientEvent::SnapshotEnd { sub_id } if sub_id == "a"),
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_drop_inside_one_catch_up_keeps_the_other_subscriptions_changes() {
    resume_after_a_cut(
        |event| matches!(event, ClientEvent::LivePatch { sub_id, .. } if sub_id == "a"),
    )
    .await;
}

fn at(position: u8) -> Cursor {
    Cursor::new(vec![0, 0, 0, 0, 0, 0, 0, position])
}

/// Assert where `handshake` resumes, the shared position and then each
/// subscription presented with its own.
fn assert_resumes(handshake: Handshake, shared: u8, own: &[(&str, u8)]) {
    assert_eq!(handshake.last_cursor, Some(at(shared)));
    let presented: Vec<_> = handshake
        .resume_cursors
        .into_iter()
        .map(|own| (own.sub_id, own.cursor))
        .collect();
    let expected: Vec<_> = own
        .iter()
        .map(|(label, position)| ((*label).to_owned(), at(*position)))
        .collect();
    assert_eq!(presented, expected);
}

#[tokio::test]
async fn the_snapshot_of_an_added_subscription_leaves_the_live_ones_position() {
    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1]).await;
    session.holding("b", ORDERS, "orders", &[1]).await;
    assert_resumes(session.resume().await, 1, &[("b", 2)]);
}

#[tokio::test]
async fn a_live_patch_moves_every_caught_up_subscription() {
    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1]).await;
    session.holding("b", ORDERS, "orders", &[1]).await;
    session
        .live("a", Patch::default().update("orders", 1, 7))
        .await;
    assert_resumes(session.resume().await, 3, &[]);
}

#[tokio::test]
async fn the_rows_a_snapshot_missed_move_no_position() {
    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1]).await;
    session.holding("b", ORDERS, "orders", &[1]).await;
    session
        .live_at("b", at(2), Patch::default().insert("orders", 2))
        .await;
    assert_resumes(session.resume().await, 1, &[("b", 2)]);
}

#[tokio::test]
async fn a_refused_subscription_keeps_the_position_it_reached() {
    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1]).await;
    session.holding("b", ORDERS, "orders", &[1]).await;
    session
        .live("a", Patch::default().update("orders", 1, 6))
        .await;
    session
        .control(
            ControlMessage::NonFatalError(NonFatalError {
                related_to: Some("b".to_owned()),
                detail: SUBSCRIPTION_REFUSED.to_owned(),
            }),
            "the refusal",
            |event| matches!(event, ClientEvent::NonFatal { .. }),
        )
        .await;
    session
        .live("a", Patch::default().update("orders", 1, 7))
        .await;
    assert_resumes(session.resume().await, 4, &[("b", 3)]);
}

#[tokio::test]
async fn each_catch_up_resumes_from_where_it_was_cut() {
    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1]).await;
    session.holding("b", ORDERS, "orders", &[1]).await;
    session
        .live("a", Patch::default().update("orders", 1, 6))
        .await;
    session.resume().await;
    session
        .live("a", Patch::default().update("orders", 1, 7))
        .await;
    assert_resumes(session.resume().await, 3, &[("a", 4), ("b", 3)]);
    session.ended("a").await;
    assert_resumes(session.resume().await, 5, &[("b", 3)]);
    session.ended("a").await;
    session.ended("b").await;
    session
        .live("b", Patch::default().update("orders", 1, 8))
        .await;
    assert_resumes(session.resume().await, 8, &[]);
}

#[tokio::test]
async fn a_hidden_membership_cut_before_its_catch_up_keeps_its_position() {
    let mut session = Session::connected().await;
    session.conn.subscribe("t", TERM).await.expect("subscribe");
    session.membership(&["t"]).await;
    session
        .snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    session.snapshot("t", vec![inserts("orders", &[1])]).await;
    session
        .live("t", Patch::default().update("orders", 1, 7))
        .await;
    session.resume().await;
    session.membership(&["t"]).await;
    session.ended("t").await;
    assert_resumes(session.resume().await, 4, &[(LABEL, 3)]);
}

#[tokio::test]
async fn a_catch_up_dropped_part_way_makes_an_overlapping_subscription_read_whole() {
    for replayed in [false, true] {
        let mut session = Session::connected().await;
        session.holding("a", ORDERS, "orders", &[1]).await;
        session.holding("b", ORDERS, "orders", &[1]).await;
        session.resume().await;
        session.ended("a").await;
        if replayed {
            session
                .live("b", Patch::default().update("orders", 1, 7))
                .await;
        }
        session.conn.unsubscribe("b").await.expect("unsubscribe");
        session.resume().await;
        assert_eq!(session.declared_complete("a").await, !replayed);
    }
}
