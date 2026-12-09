//! R32 step 3: a change feed that resumed past what it delivered declares a
//! resync epoch.
//!
//! Once a deployment caps a replication slot's reservation, the database
//! invalidates the slot rather than letting it fill the disk, and an operator
//! recreates it. The new slot starts at the current write position, so the
//! stretch of changes in between never reaches this server. Nothing downstream
//! can see that hole on its own: the reconnect log simply holds older entries
//! and then newer ones, and the question a returning client asks, whether
//! anything it is missing is still retained, answers yes.
//!
//! So the server compares where the feed is about to resume against the end of
//! the last commit it recorded, which is exactly where an acknowledged slot
//! resumes. Past it means a hole, whatever opened it. The log then forgets
//! everything through the resume point, which is what makes that question
//! answer honestly afterwards, and every live connection is closed so it
//! re-declares its subscriptions rather than carrying on across the hole.
//!
//! The invalidation in the second test is real. `max_slot_wal_keep_size` is
//! capped and the write-ahead log is forced past it, so Postgres invalidates the
//! slot itself and the test asserts it did before relying on it.

use std::sync::Arc;
use std::time::Duration;

use connetto_core::messages::{ControlMessage, FatalErrorReason, Handshake};
use connetto_core::test_support::TestGrantChecker;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Cursor, PROTOCOL_VERSION};
use connetto_server::{
    CatchupDecision, ChangeRecord, InMemoryOplog, ManagerBuilder, Materializer, Oplog, OplogConfig,
    PageSpec, PgOplog, SnapshotEstimate, SnapshotPage, SnapshotSource, catchup_decision, loopback,
    pg_write_target, slot,
};
use connetto_test_harness::ids;
use connetto_test_harness::{ConnettoDefaults, Fixture, RosterAuth, WITHHELD_ID};
use subql::{PgCommit, PgCommitPosition, PgLsn, PgSqliteEmuSource, SourceItem};

/// Its own slot and table names, so this never contends with the shared fixture
/// slot the end-to-end suites create and drop.
const SLOT: &str = "connetto_slot_gap";
const OPLOG: &str = "connetto_oplog_gap";
const PG_DDL: &str =
    "CREATE TABLE orders (id INT PRIMARY KEY, price FLOAT, quantity INT, status TEXT);";

/// Three real change records and the commit after each, built the way the ingest
/// loop builds them: driven through the emulator and turned into records by the
/// materializer, so their positions are the shape the log actually stores
/// rather than numbers a test invented.
fn records() -> (Vec<ChangeRecord>, Vec<PgCommit>) {
    let mat = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    let mut out = Vec::new();
    let mut commits = Vec::new();
    for id in 1..=3 {
        source
            .execute_sql(&format!(
                "INSERT INTO orders (id, price, quantity, status) VALUES ({id}, 1.0, 1, 'seed')"
            ))
            .expect("insert");
        for item in source.drain().expect("poll source") {
            match item {
                SourceItem::Event(event) => {
                    out.push(
                        mat.oplog_record(&event)
                            .expect("encode the event's patch")
                            .expect("build oplog record"),
                    );
                }
                SourceItem::Relation(_) => {}
                SourceItem::Commit(commit) => commits.push(commit),
            }
        }
    }
    assert_eq!(out.len(), 3, "one record per statement");
    assert_eq!(commits.len(), 3, "one commit per statement");
    (out, commits)
}

/// A snapshot source serving nothing. This suite never reads a snapshot; it
/// only needs a manager that can hold a connection.
struct NoSnapshot;

impl SnapshotSource for NoSnapshot {
    type Error = std::convert::Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        Ok(SnapshotEstimate {
            rows: 0.0,
            width: 0,
        })
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn snapshot_page(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        Ok(SnapshotPage {
            patchset: Vec::new(),
            cursor: Cursor::new(Vec::new()),
            next: None,
            filled: false,
            widest_row: 0,
            rows: 0,
            bytes: 0,
        })
    }
}

#[tokio::test]
async fn forgetting_through_the_gap_makes_the_catchup_question_honest() {
    let (records, _) = records();
    let (first, last) = (records[0].position(), records[2].position());
    let oplog = InMemoryOplog::new(OplogConfig::default());
    for record in records {
        oplog.append(&record).await.expect("append");
    }
    assert_eq!(
        catchup_decision(
            first,
            oplog.min_position().await.expect("min"),
            oplog.current_position().await.expect("current"),
        ),
        CatchupDecision::Catchup,
        "with no hole, a client inside the window catches up",
    );

    // A hole ending past everything the log holds, which is what a recreated slot looks like.
    let boundary = PgCommitPosition::before_commit(PgLsn(last.commit_lsn().0 + 1_000));
    oplog.forget_through(boundary).await.expect("forget");
    assert!(
        oplog
            .entries_since(PgCommitPosition::before_commit(PgLsn(0)))
            .await
            .expect("entries")
            .is_empty(),
        "nothing at or below the boundary survives",
    );
    assert_eq!(
        catchup_decision(
            first,
            oplog.min_position().await.expect("min"),
            oplog.current_position().await.expect("current"),
        ),
        CatchupDecision::FullResync,
        "and a client whose position predates the resume point can no longer be \
         told it is only missing what the log still holds",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recreated_slot_resumes_past_what_was_delivered() {
    let fixture = Fixture::acquire().await;
    let admin = fixture.admin();
    fixture
        .setup(&[
            &format!(
                "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots \
                 WHERE slot_name = '{SLOT}'"
            ),
            &format!("DROP TABLE IF EXISTS {OPLOG}"),
            &format!("DROP TABLE IF EXISTS {}", PgOplog::commit_table(OPLOG)),
            "CREATE TABLE IF NOT EXISTS gap_churn (id BIGINT PRIMARY KEY, body TEXT)",
        ])
        .await;
    let oplog = PgOplog::new(admin.clone(), OPLOG, OplogConfig::default());
    oplog.ensure_schema().await.expect("provision the oplog");

    fixture
        .setup(&[&format!(
            "SELECT pg_create_logical_replication_slot('{SLOT}', 'pgoutput')"
        )])
        .await;
    let delivered = slot::resume_position(admin, SLOT)
        .await
        .expect("read the slot")
        .expect("a fresh logical slot has a confirmed position");
    assert_eq!(
        slot::resume_position(admin, SLOT).await.expect("read"),
        Some(delivered),
        "an untouched slot resumes exactly where it was, so an ordinary \
         reconnect is never mistaken for a hole",
    );

    // Cap the reservation and force the log past it, so Postgres invalidates
    // the slot rather than the test asserting that it would.
    fixture
        .setup(&[
            "ALTER SYSTEM SET max_slot_wal_keep_size = '64MB'",
            "SELECT pg_reload_conf()",
        ])
        .await;
    for _ in 0..12 {
        fixture
            .setup(&[
                "INSERT INTO gap_churn \
                 SELECT g, repeat('x', 4000) FROM generate_series(1, 4000) AS g \
                 ON CONFLICT (id) DO UPDATE SET body = excluded.body",
                "SELECT pg_switch_wal()",
                "CHECKPOINT",
            ])
            .await;
        let lag = slot::read_lag(admin, SLOT)
            .await
            .expect("read the slot")
            .expect("the slot exists");
        if lag.wal_status.as_deref() == Some("lost") {
            break;
        }
    }
    let invalidated = slot::read_lag(admin, SLOT)
        .await
        .expect("read the slot")
        .expect("the slot exists");
    assert_eq!(
        invalidated.wal_status.as_deref(),
        Some("lost"),
        "the cap was meant to invalidate the slot and did not, so nothing below \
         would be testing what it claims: {invalidated:?}",
    );

    // What an operator does next, and the moment the hole opens.
    fixture
        .setup(&[
            &format!("SELECT pg_drop_replication_slot('{SLOT}')"),
            &format!("SELECT pg_create_logical_replication_slot('{SLOT}', 'pgoutput')"),
            "ALTER SYSTEM RESET max_slot_wal_keep_size",
            "SELECT pg_reload_conf()",
        ])
        .await;
    let resumed = slot::resume_position(admin, SLOT)
        .await
        .expect("read the slot")
        .expect("the recreated slot has a confirmed position");
    assert!(
        resumed > delivered,
        "the recreated slot must start past what was delivered, which is the \
         hole the step exists to notice: {delivered} then {resumed}",
    );

    fixture
        .setup(&[
            &format!("SELECT pg_drop_replication_slot('{SLOT}')"),
            &format!("DROP TABLE IF EXISTS {OPLOG}"),
            &format!("DROP TABLE IF EXISTS {}", PgOplog::commit_table(OPLOG)),
            "DROP TABLE IF EXISTS gap_churn",
        ])
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declaring_an_epoch_trims_the_log_and_closes_every_connection() {
    let fixture = Fixture::acquire().await;
    let admin = fixture.admin();
    fixture
        .setup(&[
            &format!("DROP TABLE IF EXISTS {OPLOG}"),
            &format!("DROP TABLE IF EXISTS {}", PgOplog::commit_table(OPLOG)),
        ])
        .await;
    // Two handles over one table: the manager owns its own, and the probe is
    // how the test sees what the manager did to it.
    let probe = PgOplog::new(admin.clone(), OPLOG, OplogConfig::default());
    probe.ensure_schema().await.expect("provision the oplog");
    let (records, commits) = records();
    let last = records[2].position();
    for record in records {
        probe.append(&record).await.expect("append");
    }
    // The ingest records each commit before acknowledging it, and the slot then resumes exactly at its end.
    for commit in &commits {
        probe.record_commit(*commit).await.expect("record commit");
    }
    let acknowledged = commits[2].end_lsn().0;
    assert!(
        acknowledged > last.commit_lsn().0,
        "a commit record ends past where it starts, which is why the start cannot stand in for it",
    );

    let manager = ManagerBuilder::new(
        Materializer::builder(PG_DDL)
            .build()
            .expect("build materializer"),
        NoSnapshot,
        // This suite opens no subscription, so the policy is never consulted.
        RosterAuth::granting_nobody(crate::served_tables(PG_DDL)).withholding(WITHHELD_ID),
        Arc::new(TestGrantChecker),
        connetto_server::NoConnector,
        pg_write_target::<ConnettoDefaults>(admin.clone(), PG_DDL).expect("build write target"),
    )
    .with_oplog(PgOplog::new(admin.clone(), OPLOG, OplogConfig::default()))
    .build();

    let (server_end, mut client) = loopback();
    let serve = manager.clone();
    let session = tokio::spawn(async move { serve.serve(server_end).await });
    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "gap-client").with_grant(
                connetto_core::messages::Grant::new(format!("user:{}", ids::user("gap-client"))),
            ),
        ))
        .await
        .expect("send handshake");
    // The server leads every connection with a challenge a person ignores (R91).
    let IncomingFrame::Control(ControlMessage::Challenge(_)) = next_frame(&mut client).await else {
        panic!("expected the leading challenge");
    };
    let IncomingFrame::Control(ControlMessage::HandshakeAck(_)) = next_frame(&mut client).await
    else {
        panic!("expected a handshake ack");
    };

    // An ordinary reconnect resumes at or behind what was delivered, and must
    // not be mistaken for a hole.
    for resume in [acknowledged, commits[1].end_lsn().0] {
        assert_eq!(
            manager.reconcile_stream(resume).await.expect("reconcile"),
            None,
            "resuming at or behind the last recorded commit's end is not a gap",
        );
    }
    assert_eq!(
        probe.current_position().await.expect("current"),
        Some(last),
        "so nothing was forgotten",
    );

    let boundary = acknowledged + 1;
    assert_eq!(
        manager.reconcile_stream(boundary).await.expect("reconcile"),
        Some(boundary),
        "resuming one byte past the last recorded commit's end is a gap, bounded by the resume point",
    );
    assert_eq!(
        probe.current_position().await.expect("current"),
        None,
        "the log forgot everything through the boundary",
    );
    assert_eq!(
        manager.reconcile_stream(boundary).await.expect("reconcile"),
        None,
        "the boundary is recorded, so reconnecting there again before any new commit is not a second gap",
    );

    let IncomingFrame::Control(ControlMessage::FatalError(fatal)) = next_frame(&mut client).await
    else {
        panic!("the connection must be told, because it never asks again");
    };
    assert_eq!(fatal.reason, FatalErrorReason::ChangeStreamGap);
    assert!(
        client.recv().await.expect("recv").is_none(),
        "and the connection ends, so the client reconnects and re-declares \
         rather than carrying on across the hole",
    );
    session.await.expect("join session").expect("session ok");

    fixture
        .setup(&[
            &format!("DROP TABLE IF EXISTS {OPLOG}"),
            &format!("DROP TABLE IF EXISTS {}", PgOplog::commit_table(OPLOG)),
        ])
        .await;
}

/// The next frame, whichever plane it came in on.
async fn next_frame<T: Transport>(transport: &mut T) -> IncomingFrame {
    tokio::time::timeout(Duration::from_secs(5), transport.recv())
        .await
        .expect("a frame within five seconds")
        .expect("recv")
        .expect("connection open")
}
