//! What each subscription is owed after a connection drops while several of
//! them are catching up.
//!
//! The first tests run against the real server and need Docker, since the
//! fixture starts its own Postgres. The rest read the positions the client
//! resumes from off a server the test drives frame by frame.

use core::time::Duration;

use connetto_client::{ClientBuilder, ClientEvent, ConnettoConnection, SyncSchema};
use connetto_core::auth::CallerKind;
use connetto_core::messages::{
    BulkMessage, ControlMessage, Handshake, LivePatch, NonFatalError, RateLimited,
    SUBSCRIPTION_REFUSED, SnapshotBegin, SnapshotEnd, SubscriptionNotGranted,
};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Cursor, loopback};
use connetto_server::{LoopbackTransport, PgSnapshotSource, SessionConfig};
use connetto_test_harness::{
    Fixture, Server, ServerConfig, engine_ddl, pool_for, spawn_server, with_user,
};
use diesel::connection::SimpleConnection;
use diesel::prelude::*;

use super::holdings::{CREW, LABEL, ORDERS, Patch, Session, TERM, inserts};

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

/// A replica that cannot keep or read its bookkeeping.
pub(super) struct Fault {
    breaks: String,
    repairs: String,
}

impl Fault {
    /// `write` fails, as on a full disk.
    fn refused_write(write: &str) -> Self {
        Self {
            breaks: format!(
                "CREATE TEMP TRIGGER refused BEFORE {write} \
                 BEGIN SELECT RAISE(ABORT, 'the disk is full'); END"
            ),
            repairs: "DROP TRIGGER temp.refused".to_owned(),
        }
    }

    /// Every read of `column` of the snapshot records fails.
    fn lost_column(column: &str) -> Self {
        let rename = |from: &str, to: &str| {
            format!("ALTER TABLE main._connetto_snapshot RENAME COLUMN {from} TO {to}")
        };
        Self {
            breaks: rename(column, "lost"),
            repairs: rename("lost", column),
        }
    }

    /// Reading which tables or rows the holder `a` keeps in `table` fails,
    /// while the other holders are read and released as usual. `leading`
    /// names the columns before the holder.
    pub(super) fn unreadable_holder(schema: &str, table: &str, leading: &str) -> Self {
        Self {
            breaks: format!(
                "ALTER TABLE {schema}.{table} RENAME TO _connetto_kept; \
                 CREATE VIEW {schema}.{table} AS SELECT {leading} holder, \
                 CASE holder WHEN 'a' THEN json(holder) ELSE tbl END AS tbl, key \
                 FROM _connetto_kept; \
                 CREATE TRIGGER {schema}.released INSTEAD OF DELETE ON {table} \
                 BEGIN SELECT 1; END"
            ),
            repairs: format!(
                "DROP VIEW {schema}.{table}; \
                 ALTER TABLE {schema}._connetto_kept RENAME TO {table}"
            ),
        }
    }
}

fn execute(session: &mut Session, sql: &str) {
    session.conn.conn().batch_execute(sql).expect(sql);
}

/// Deliver `frame` while the replica has `fault`, which the client reports,
/// and repair the replica.
pub(super) async fn refused(session: &mut Session, fault: &Fault, frame: IncomingFrame) {
    execute(session, &fault.breaks);
    match frame {
        IncomingFrame::Control(message) => session.server.send_control(message).await,
        IncomingFrame::Bulk(message) => session.server.send_bulk(message).await,
    }
    .expect("send the frame");
    tokio::time::timeout(DELIVERY, async {
        while let Ok(event) = session.conn.pump_one().await {
            assert!(
                !matches!(event, ClientEvent::Closed),
                "closed before {}",
                fault.breaks
            );
        }
    })
    .await
    .expect("the refusal arrives in time");
    execute(session, &fault.repairs);
}

/// The begin of a snapshot of `label`.
pub(super) fn began(label: &str) -> IncomingFrame {
    IncomingFrame::Control(ControlMessage::SnapshotBegin(SnapshotBegin {
        sub_id: label.to_owned(),
    }))
}

fn end(label: &str, cursor: Cursor) -> IncomingFrame {
    IncomingFrame::Control(ControlMessage::SnapshotEnd(SnapshotEnd {
        sub_id: label.to_owned(),
        cursor,
    }))
}

fn live(label: &str, position: u8) -> IncomingFrame {
    IncomingFrame::Bulk(BulkMessage::LivePatch(LivePatch::new(
        label,
        at(position),
        Patch::default().update("orders", 1, 9).compressed(),
    )))
}

/// `a` and `b` hold the same order and both follow the shared position, 3.
async fn caught_up() -> Session {
    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1]).await;
    session.holding("b", ORDERS, "orders", &[1]).await;
    session
        .live("a", Patch::default().update("orders", 1, 6))
        .await;
    session
}

/// [`caught_up`] on a new connection, where neither catch-up has ended.
async fn catching_up() -> Session {
    let mut session = Box::pin(caught_up()).await;
    session.resume().await;
    session
}

#[tokio::test]
async fn a_refused_subscription_whose_position_cannot_be_kept_loses_none() {
    let fault = Fault::refused_write("UPDATE OF cursor ON main._connetto_snapshot");
    for refusal in [
        ControlMessage::RateLimited(RateLimited {
            related_to: Some("b".to_owned()),
            retry_after_ms: 10,
        }),
        ControlMessage::NonFatalError(NonFatalError {
            related_to: Some("b".to_owned()),
            detail: SUBSCRIPTION_REFUSED.to_owned(),
        }),
        ControlMessage::SubscriptionNotGranted(SubscriptionNotGranted {
            sub_id: "b".to_owned(),
            table: "orders".to_owned(),
            kind: CallerKind::Authenticated,
        }),
    ] {
        let mut session = Box::pin(caught_up()).await;
        refused(&mut session, &fault, IncomingFrame::Control(refusal)).await;
        assert_resumes(session.resume().await, 3, &[]);
    }
}

#[tokio::test]
async fn a_subscribe_the_replica_cannot_record_loses_no_position() {
    for (label, fault) in [
        (
            "b",
            Fault::refused_write("UPDATE OF cursor ON main._connetto_snapshot"),
        ),
        ("c", Fault::lost_column("replaying")),
    ] {
        let mut session = Box::pin(caught_up()).await;
        execute(&mut session, &fault.breaks);
        session
            .conn
            .subscribe(label, ORDERS)
            .await
            .expect_err("the replica cannot record it");
        execute(&mut session, &fault.repairs);
        assert_resumes(session.resume().await, 3, &[]);
    }
}

#[tokio::test]
async fn an_attach_that_cannot_keep_or_read_the_positions_loses_none() {
    let mut session = Box::pin(caught_up()).await;
    for fault in [
        Fault::lost_column("cursor"),
        Fault::refused_write("UPDATE OF cursor ON main._connetto_snapshot"),
    ] {
        session.conn.disconnect();
        execute(&mut session, &fault.breaks);
        let (mut server, client) = loopback();
        tokio::select! {
            attached = session.conn.attach(client) => {
                attached.expect_err("the replica has a fault");
            }
            () = async {
                super::holdings::ack_handshake(&mut server).await;
                core::future::pending::<()>().await;
            } => {}
        }
        execute(&mut session, &fault.repairs);
    }
    assert_resumes(session.resume().await, 3, &[]);
}

#[tokio::test]
async fn a_catch_up_frame_the_replica_cannot_record_moves_no_position() {
    let full = Fault::refused_write;
    for (fault, frame) in [
        (
            full("UPDATE OF replaying ON main._connetto_snapshot"),
            live("a", 4),
        ),
        (
            full("UPDATE OF replaying ON main._connetto_snapshot"),
            end("a", at(4)),
        ),
        (
            full("UPDATE OF cursor ON main._connetto_snapshot"),
            end("a", at(4)),
        ),
        (full("INSERT ON main._connetto_meta"), end("a", at(4))),
        (Fault::lost_column("cursor"), end("a", at(4))),
        (
            Fault::lost_column("cursor"),
            end("a", Cursor::new(Vec::new())),
        ),
        (Fault::lost_column("replaying"), began("a")),
        (full("DELETE ON main._connetto_snapshot"), began("a")),
    ] {
        let mut session = Box::pin(catching_up()).await;
        refused(&mut session, &fault, frame).await;
        assert_resumes(session.resume().await, 3, &[("a", 3), ("b", 3)]);
    }
}

#[tokio::test]
async fn a_position_the_replica_cannot_write_leaves_the_other_ones_apart() {
    let fault = Fault::refused_write("UPDATE OF cursor ON main._connetto_snapshot");
    let mut session = Box::pin(catching_up()).await;
    session.ended("a").await;
    refused(&mut session, &fault, end("b", at(5))).await;
    assert_resumes(session.resume().await, 4, &[("b", 3)]);

    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1]).await;
    session.holding("b", ORDERS, "orders", &[1]).await;
    refused(&mut session, &fault, live("a", 3)).await;
    assert_resumes(session.resume().await, 1, &[("b", 2)]);
}

#[tokio::test]
async fn a_restart_that_cannot_mark_an_overlapping_subscription_keeps_both_complete() {
    for (a_ended, fault) in [
        (
            true,
            Fault::refused_write("DELETE ON main._connetto_snapshot WHEN OLD.id = 'a'"),
        ),
        (
            true,
            Fault::unreadable_holder("main", "_connetto_holding", ""),
        ),
        (
            false,
            Fault::refused_write("UPDATE OF complete ON main._connetto_snapshot"),
        ),
    ] {
        let mut session = Box::pin(catching_up()).await;
        let mut own = vec![("b", 5)];
        if a_ended {
            session.ended("a").await;
        } else {
            session
                .live("a", Patch::default().update("orders", 1, 7))
                .await;
            own.insert(0, ("a", 4));
        }
        session
            .live("b", Patch::default().update("orders", 1, 7))
            .await;
        refused(&mut session, &fault, began("b")).await;
        assert_resumes(session.resume().await, if a_ended { 4 } else { 3 }, &own);
        assert!(session.declared_complete("a").await, "{}", fault.breaks);
    }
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

/// Resume two overlapping subscriptions of the note after `missed` changed it,
/// the last change taking it out of `b`, and expect its current body.
async fn resume_after_leaving_the_overlap(missed: &[&str]) {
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
    for (label, query) in [
        ("a", "SELECT * FROM notes"),
        (
            "b",
            "SELECT * FROM notes WHERE body <> 'changed' AND body <> 'away'",
        ),
    ] {
        replica.subscribe(label, query).await.expect("subscribe");
        pump_until(
            &mut replica,
            |event| matches!(event, ClientEvent::SnapshotEnd { sub_id } if sub_id == label),
        )
        .await;
    }
    replica.disconnect();
    for body in missed {
        fixture
            .exec(&format!("UPDATE notes SET body = '{body}' WHERE id = 1"))
            .await;
    }
    change(&fixture, &server, "notes").await;

    replica.attach(server.attach()).await.expect("resume");
    let mut ended = 0;
    pump_until(&mut replica, |event| {
        ended += usize::from(matches!(event, ClientEvent::SnapshotEnd { .. }));
        ended == 3
    })
    .await;
    let (note, _): (String, i32) = notes::table
        .find(1)
        .select((notes::body, notes::id))
        .first(replica.conn())
        .expect("the note is in the replica");
    assert_eq!(note, "changed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_that_leaves_one_of_two_overlapping_catch_ups_keeps_its_current_value() {
    resume_after_leaving_the_overlap(&["middle"]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_row_changed_again_after_leaving_the_overlap_keeps_its_current_value() {
    resume_after_leaving_the_overlap(&["middle", "away"]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_subscription_declared_again_receives_each_change_once() {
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
    for _ in 0..2 {
        replica
            .subscribe("a", "SELECT * FROM notes")
            .await
            .expect("subscribe");
        pump_until(&mut replica, |event| {
            matches!(event, ClientEvent::SnapshotEnd { .. })
        })
        .await;
    }
    change(&fixture, &server, "notes").await;
    change(&fixture, &server, "pages").await;
    replica
        .subscribe("b", "SELECT * FROM pages")
        .await
        .expect("subscribe");
    let mut patches = 0;
    pump_until(&mut replica, |event| {
        patches += usize::from(matches!(event, ClientEvent::LivePatch { .. }));
        matches!(event, ClientEvent::SnapshotEnd { sub_id } if sub_id == "b")
    })
    .await;
    assert_eq!(patches, 1);
}

/// `a` and `b` overlap on orders 1 and 2, `b` alone holds order 3, and on a
/// resumed connection only the catch-up of `a` has ended.
async fn catching_up_beside_a() -> Session {
    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1, 2]).await;
    session.holding("b", ORDERS, "orders", &[1, 2, 3]).await;
    session.resume().await;
    assert!(session.declared_complete("a").await);
    session.ended("a").await;
    session
}

#[tokio::test]
async fn the_other_holder_of_a_row_a_catch_up_lost_is_read_again_at_its_end() {
    let mut session = Box::pin(catching_up_beside_a()).await;
    session
        .live("b", Patch::default().update("orders", 1, 7))
        .await;
    session
        .live("b", Patch::default().depart("orders", 1))
        .await;
    session.ended("b").await;
    assert!(!session.declared_complete("a").await);
    session
        .snapshot("a", vec![inserts("orders", &[1, 2])])
        .await;
    session.resume().await;
    assert!(session.declared_complete("a").await);
}

#[tokio::test]
async fn a_drop_before_the_catch_up_ends_still_reads_the_other_holder_again() {
    let mut session = Box::pin(catching_up_beside_a()).await;
    session
        .live("b", Patch::default().update("orders", 1, 7))
        .await;
    session
        .live("b", Patch::default().depart("orders", 1))
        .await;
    session.resume().await;
    assert!(!session.declared_complete("a").await);
}

#[tokio::test]
async fn a_catch_up_that_overwrote_nothing_the_others_keep_reads_none_again() {
    for frames in [
        vec![Patch::default().depart("orders", 1)],
        vec![
            Patch::default().update("orders", 3, 7),
            Patch::default().depart("orders", 3),
        ],
        vec![
            Patch::default().update("orders", 1, 7),
            Patch::default().delete("orders", 1),
        ],
    ] {
        let mut session = Box::pin(catching_up_beside_a()).await;
        for frame in frames {
            session.live("b", frame).await;
        }
        session.ended("b").await;
        session.resume().await;
        assert!(session.declared_complete("a").await);
    }
}

#[tokio::test]
async fn a_row_leaving_a_caught_up_subscription_reads_none_again() {
    let mut session = Box::pin(catching_up_beside_a()).await;
    session.ended("b").await;
    session
        .live("b", Patch::default().update("orders", 1, 7))
        .await;
    session
        .live("b", Patch::default().depart("orders", 1))
        .await;
    session.resume().await;
    assert!(session.declared_complete("a").await);
}

/// `a` received two changes to order 1 that the snapshot of `b` missed, and
/// the snapshot of `b` has begun.
async fn missed_beside_a() -> Session {
    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1]).await;
    session
        .live("a", Patch::default().update("orders", 1, 7))
        .await;
    session
        .live("a", Patch::default().update("orders", 1, 8))
        .await;
    session
        .conn
        .subscribe("b", ORDERS)
        .await
        .expect("subscribe");
    session.begin("b").await;
    session.page("b", inserts("orders", &[2])).await;
    session
}

#[tokio::test]
async fn the_other_holder_of_a_row_that_left_with_the_missed_rows_is_read_again() {
    for paged in [false, true] {
        let mut session = Box::pin(missed_beside_a()).await;
        assert!(!session.declared_complete("a").await);
        if !paged {
            session.ended("b").await;
        }
        session
            .live_at("b", at(4), Patch::default().insert("orders", 1))
            .await;
        session
            .live_at("b", at(4), Patch::default().depart("orders", 1))
            .await;
        if paged {
            session.ended("b").await;
        }
        assert!(!session.declared_complete("a").await, "paged {paged}");
        session.snapshot("a", vec![inserts("orders", &[1])]).await;
        session.resume().await;
        assert!(session.declared_complete("a").await, "paged {paged}");
    }
}

#[tokio::test]
async fn a_row_that_left_in_step_with_the_other_holders_reads_none_again() {
    for paged in [false, true] {
        let mut session = Box::pin(missed_beside_a()).await;
        if !paged {
            session.ended("b").await;
        }
        session
            .live_at("b", at(4), Patch::default().insert("orders", 1))
            .await;
        session
            .live_at("a", at(5), Patch::default().update("orders", 1, 9))
            .await;
        session
            .live_at("b", at(5), Patch::default().depart("orders", 1))
            .await;
        if paged {
            session.ended("b").await;
        }
        session.resume().await;
        assert!(session.declared_complete("a").await, "paged {paged}");
    }
}

/// The departure of order 1 from `b`.
fn departed(position: u8) -> IncomingFrame {
    IncomingFrame::Bulk(BulkMessage::LivePatch(LivePatch::new(
        "b",
        at(position),
        Patch::default().depart("orders", 1).compressed(),
    )))
}

/// Reading which subscriptions are declared fails.
fn unreadable_declarations() -> Fault {
    let rename = |from: &str, to: &str| {
        format!("ALTER TABLE main._connetto_subscription RENAME COLUMN {from} TO {to}")
    };
    Fault {
        breaks: rename("grace_secs", "lost"),
        repairs: rename("lost", "grace_secs"),
    }
}

#[tokio::test]
async fn a_departure_that_cannot_mark_the_other_holder_applies_nothing() {
    for fault in [
        Fault::lost_column("replaying"),
        Fault::lost_column("complete"),
        Fault::refused_write("DELETE ON main._connetto_snapshot WHEN OLD.id = 'a'"),
        Fault::unreadable_holder("main", "_connetto_holding", ""),
    ] {
        let mut session = Box::pin(catching_up_beside_a()).await;
        session
            .live("b", Patch::default().update("orders", 1, 7))
            .await;
        let before = super::holdings::holdings(&mut session.conn);
        refused(&mut session, &fault, departed(5)).await;
        assert_eq!(super::holdings::holdings(&mut session.conn), before);
        session.resume().await;
        assert!(session.declared_complete("a").await, "{}", fault.breaks);
    }

    let mut session = Box::pin(missed_beside_a()).await;
    session
        .live_at("b", at(4), Patch::default().insert("orders", 1))
        .await;
    refused(&mut session, &Fault::lost_column("complete"), departed(4)).await;
    session.resume().await;
    assert!(session.declared_complete("a").await);
}

#[tokio::test]
async fn a_holder_that_cannot_be_declared_again_is_read_on_the_next_connection() {
    for (fault, last) in [
        (
            Fault::lost_column("complete"),
            end("b", Cursor::new(Vec::new())),
        ),
        (unreadable_declarations(), end("b", at(6))),
    ] {
        let mut session = Box::pin(catching_up_beside_a()).await;
        session
            .live("b", Patch::default().update("orders", 1, 7))
            .await;
        session
            .live("b", Patch::default().depart("orders", 1))
            .await;
        refused(&mut session, &fault, last).await;
        session.resume().await;
        assert!(!session.declared_complete("a").await, "{}", fault.breaks);
    }

    let mut session = Box::pin(missed_beside_a()).await;
    session.ended("b").await;
    session
        .live_at("b", at(4), Patch::default().insert("orders", 1))
        .await;
    refused(&mut session, &unreadable_declarations(), departed(4)).await;
    session.resume().await;
    assert!(!session.declared_complete("a").await);
}

#[tokio::test]
async fn a_wire_lost_at_the_end_of_the_catch_up_still_reads_the_other_holder_again() {
    let mut session = Box::pin(catching_up_beside_a()).await;
    session
        .live("b", Patch::default().update("orders", 1, 7))
        .await;
    session
        .live("b", Patch::default().depart("orders", 1))
        .await;
    let IncomingFrame::Control(last) = end("b", at(6)) else {
        unreachable!("an end is a control frame");
    };
    session
        .server
        .send_control(last)
        .await
        .expect("send the end");
    session.server = loopback().0;
    session
        .conn
        .pump_one()
        .await
        .expect_err("the declaration has no wire to go out on");
    session.resume().await;
    assert!(!session.declared_complete("a").await);
}

#[tokio::test]
async fn a_holder_already_arriving_again_is_not_declared_a_second_time() {
    let mut session = Box::pin(catching_up_beside_a()).await;
    session
        .live("b", Patch::default().update("orders", 1, 7))
        .await;
    session
        .live("b", Patch::default().depart("orders", 1))
        .await;
    session.begin("a").await;
    session.ended("b").await;
    session.page("a", inserts("orders", &[1, 2])).await;
    session.ended("a").await;
    session.resume().await;
    assert!(session.declared_complete("a").await);
}

#[tokio::test]
async fn a_holder_whose_snapshot_has_not_begun_is_left_to_it() {
    let mut session = Session::connected().await;
    session.holding("a", ORDERS, "orders", &[1]).await;
    session.holding("b", ORDERS, "orders", &[1]).await;
    session
        .conn
        .subscribe("c", ORDERS)
        .await
        .expect("subscribe");
    session.begin("c").await;
    session.page("c", inserts("orders", &[1])).await;
    session.resume().await;
    session.ended("a").await;
    session
        .live("b", Patch::default().update("orders", 1, 7))
        .await;
    session
        .live("b", Patch::default().depart("orders", 1))
        .await;
    session.begin("c").await;
    session.ended("b").await;
    session.page("c", inserts("orders", &[1])).await;
    session.ended("c").await;
    session.resume().await;
    assert!(session.declared_complete("c").await);
}

#[tokio::test]
async fn a_snapshot_arriving_beside_the_catch_up_is_read_again() {
    let mut session = Box::pin(catching_up_beside_a()).await;
    session
        .conn
        .subscribe("c", ORDERS)
        .await
        .expect("subscribe");
    assert!(!session.declared_complete("c").await);
    session.begin("c").await;
    session.page("c", inserts("orders", &[1])).await;
    session
        .live("b", Patch::default().update("orders", 1, 7))
        .await;
    session
        .live("b", Patch::default().depart("orders", 1))
        .await;
    session.ended("c").await;
    session.ended("b").await;
    assert!(!session.declared_complete("c").await);
    session.resume().await;
    assert!(!session.declared_complete("c").await);
}

#[tokio::test]
async fn a_hidden_membership_left_with_an_old_row_is_read_on_a_new_connection() {
    let mut session = Session::connected().await;
    session.conn.subscribe("t", TERM).await.expect("subscribe");
    session.membership(&["t"]).await;
    session
        .snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    session.snapshot("t", vec![inserts("orders", &[1])]).await;
    session.holding("b", CREW, "crew_members", &[10]).await;
    session.resume().await;
    session.membership(&["t"]).await;
    session.ended(LABEL).await;
    session.ended("t").await;
    session
        .live("b", Patch::default().update("crew_members", 10, 7))
        .await;
    session
        .live("b", Patch::default().depart("crew_members", 10))
        .await;
    session.ended("b").await;
    assert!(!session.conn.is_connected());

    let completed = session.resume().await.completed_memberships;
    assert_eq!(completed, Vec::<String>::new());
    session.membership(&["t"]).await;
    session
        .snapshot(LABEL, vec![inserts("crew_members", &[10])])
        .await;
    session.ended("t").await;
    session.ended("b").await;
    assert!(session.conn.is_connected());
    let completed = session.resume().await.completed_memberships;
    assert_eq!(completed, ["crew_members"]);
}
