//! A snapshot failure must not kill the session: it surfaces as a
//! `NonFatalError` scoped to the one subscription, the registration is
//! rolled back, and the session keeps serving (the pong after the failure
//! proves the run loop is alive).
//!
//! And a refusal discloses nothing. Whatever the cause, the caller gets the
//! same bytes with nothing sent ahead of them, so a socket cannot be used to
//! enumerate which tables exist or which carry row-level security. The cause
//! goes to the structured log for the operator.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use connetto_core::codec::encode_control;
use connetto_core::messages::{
    AckCredits, ControlMessage, FullResyncReason, Handshake, Ping, SUBSCRIPTION_REFUSED, Subscribe,
    SubscriptionShape, SubscriptionSpec,
};
use connetto_core::test_support::TestGrantChecker;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Cursor, PROTOCOL_VERSION};
use connetto_server::{
    InMemoryOplog, ManagerBuilder, Materializer, NoConnector, OplogConfig, PageKey, PageSpec,
    Position, SnapshotEstimate, SnapshotPage, SnapshotSource, TimelineHistory, loopback,
    pg_write_target,
};
use connetto_test_harness::change_feed::ChangeFeed;
use connetto_test_harness::{ConnettoDefaults, Fixture, RosterAuth, WITHHELD_ID, catalog};
use subql::backend::CdcEvent;
use tracing::Instrument;

const PG_DDL: &str =
    "CREATE TABLE orders (id INT PRIMARY KEY, price FLOAT, quantity INT, status TEXT);";
const QUERY: &str = "SELECT * FROM orders WHERE quantity > 0";

/// A snapshot source that always fails, standing in for an unreachable or
/// misbehaving backing store.
struct BrokenSnapshot;

impl SnapshotSource for BrokenSnapshot {
    type Error = String;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "test double has no async work to do"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[subql::backend::Value<subql::backend::Postgres>],
        _caller: &connetto_core::Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        Ok(SnapshotEstimate {
            rows: 0.0,
            width: 0,
        })
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "test double has no async work to do"
    )]
    async fn snapshot_page(
        &self,
        _select_sql: &str,
        _binds: &[subql::backend::Value<subql::backend::Postgres>],
        _auth: &connetto_core::Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        Err("backing store unreachable".to_owned())
    }
}

async fn next_control<T: Transport>(transport: &mut T) -> ControlMessage {
    loop {
        match transport.recv().await.expect("recv") {
            Some(IncomingFrame::Control(msg)) => return msg,
            Some(IncomingFrame::Bulk(_)) => {}
            None => panic!("connection closed while waiting for a control frame"),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn snapshot_failure_is_nonfatal_and_the_session_survives() {
    let fixture = Fixture::acquire().await;
    let materializer = Materializer::builder(catalog(PG_DDL))
        .build()
        .expect("build materializer");
    // Rows come from a snapshot stub, not the change path. The policy is never consulted.
    let manager = ManagerBuilder::new(
        materializer,
        BrokenSnapshot,
        RosterAuth::granting_nobody(crate::served_tables(PG_DDL)).withholding(WITHHELD_ID),
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), catalog(PG_DDL)),
    )
    .build();

    let (server_end, mut client) = loopback();
    let server = Arc::clone(&manager);
    let serve = tokio::spawn(
        async move { server.serve(server_end).await }.instrument(tracing::Span::current()),
    );

    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "nonfatal-client").with_grant(
                connetto_core::messages::Grant::new(format!(
                    "user:{}",
                    connetto_test_harness::ids::user("nonfatal-client")
                )),
            ),
        ))
        .await
        .expect("send handshake");
    // The server leads every connection with a challenge a person ignores (R91).
    let ControlMessage::Challenge(_) = next_control(&mut client).await else {
        panic!("expected the leading challenge");
    };
    let ControlMessage::HandshakeAck(_) = next_control(&mut client).await else {
        panic!("expected handshake ack");
    };

    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: "broken".to_owned(),
            spec: SubscriptionSpec::new(QUERY),
        }))
        .await
        .expect("send subscribe");

    // The snapshot begins, fails inside the source, and the failure comes
    // back scoped to the subscription instead of ending the session. Nothing
    // precedes it: a `SnapshotBegin` ahead of the refusal would mark it as
    // one that passed registration.
    match next_control(&mut client).await {
        ControlMessage::NonFatalError(err) => {
            assert_eq!(err.related_to.as_deref(), Some("broken"));
            assert_eq!(
                err.detail, SUBSCRIPTION_REFUSED,
                "the refusal carries the fixed text and not the cause"
            );
        }
        other => panic!("the refusal must be the first reply: {other:?}"),
    }

    // The run loop is alive: control frames still round-trip in order.
    client
        .send_control(ControlMessage::Ping(Ping { nonce: 7 }))
        .await
        .expect("send ping");
    let ControlMessage::Pong(pong) = next_control(&mut client).await else {
        panic!("expected pong after the non-fatal error");
    };
    assert_eq!(pong.nonce, 7);

    // A clean close ends the session without an error.
    client.close().await.expect("close");
    serve
        .await
        .expect("serve task")
        .expect("session ends cleanly after a non-fatal snapshot failure");
}

/// Subscribe under `sub_id` to `query` and return the first control frame the
/// server answers with.
async fn first_reply<T: Transport>(client: &mut T, sub_id: &str, query: &str) -> ControlMessage {
    first_spec_reply(client, sub_id, SubscriptionSpec::new(query)).await
}

/// Subscribe under `sub_id` with `spec` and return the first control frame the server answers with.
async fn first_spec_reply<T: Transport>(
    client: &mut T,
    sub_id: &str,
    spec: SubscriptionSpec,
) -> ControlMessage {
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: sub_id.to_owned(),
            spec,
        }))
        .await
        .expect("send subscribe");
    next_control(client).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_are_byte_identical_across_causes() {
    crate::logging::with_capture(
        "refusals_are_byte_identical_across_causes",
        |logs| async move {
            let fixture = Fixture::acquire().await;
            let materializer = Materializer::builder(catalog(PG_DDL))
                .build()
                .expect("build materializer");
            let manager = ManagerBuilder::new(
                materializer,
                BrokenSnapshot,
                RosterAuth::granting_nobody(crate::served_tables(PG_DDL)).withholding(WITHHELD_ID),
                Arc::new(TestGrantChecker),
                NoConnector,
                pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), catalog(PG_DDL)),
            )
            .build();

            let (server_end, mut client) = loopback();
            let server = Arc::clone(&manager);
            let serve = tokio::spawn(
                async move { server.serve(server_end).await }.instrument(tracing::Span::current()),
            );

            client
                .send_control(ControlMessage::Handshake(
                    Handshake::new(PROTOCOL_VERSION, "probe-client").with_grant(
                        connetto_core::messages::Grant::new(format!(
                            "user:{}",
                            connetto_test_harness::ids::user("probe-client")
                        )),
                    ),
                ))
                .await
                .expect("send handshake");
            // The server leads every connection with a challenge a person ignores (R91).
            let ControlMessage::Challenge(_) = next_control(&mut client).await else {
                panic!("expected the leading challenge");
            };
            let ControlMessage::HandshakeAck(_) = next_control(&mut client).await else {
                panic!("expected handshake ack");
            };

            // Three causes under one sub id. A table that does not exist is refused
            // at registration. A table that does exist fails in the snapshot source.
            // An aggregate on that table fails at bootstrap, this manager having no
            // connector. The caller must not be able to tell them apart.
            let unknown = first_reply(
                &mut client,
                "probe",
                "SELECT * FROM nosuch WHERE quantity > 0",
            )
            .await;
            let broken = first_reply(&mut client, "probe", QUERY).await;
            let count = SubscriptionSpec::new("SELECT COUNT(*) FROM orders")
                .with_shape(SubscriptionShape::Scalar);
            let aggregate = first_spec_reply(&mut client, "probe", count).await;

            for refusal in [&unknown, &broken, &aggregate] {
                let ControlMessage::NonFatalError(err) = refusal else {
                    panic!("the refusal must be the first and only reply: {refusal:?}");
                };
                assert_eq!(err.related_to.as_deref(), Some("probe"));
                assert_eq!(err.detail, SUBSCRIPTION_REFUSED);
            }
            let unknown_bytes = encode_control(&unknown).expect("encode");
            assert_eq!(
                unknown_bytes,
                encode_control(&broken).expect("encode"),
                "a missing table and a failed snapshot must refuse identically"
            );
            assert_eq!(
                unknown_bytes,
                encode_control(&aggregate).expect("encode"),
                "a failed aggregate bootstrap must refuse identically too"
            );

            // What the caller lost, the operator keeps: each cause reaches the log.
            let lines = logs.lines();
            let named = |message: &str, cause: &str| {
                lines.iter().any(|line| {
                    line["message"] == message
                        && line["error"]
                            .as_str()
                            .is_some_and(|error| error.contains(cause))
                })
            };
            assert!(
                named("subscription registration refused", "nosuch"),
                "the log names the unknown table"
            );
            assert!(
                named("snapshot failed", "backing store unreachable"),
                "the log names the snapshot cause"
            );
            assert!(
                lines.iter().any(|line| {
                    line["message"] == "computed bootstrap failed"
                        && line["error"]
                            .as_str()
                            .is_some_and(|error| error.contains("multi-column aggregate seeds"))
                }),
                "the log names the bootstrap cause"
            );

            client.close().await.expect("close");
            serve
                .await
                .expect("serve task")
                .expect("session ends cleanly after three refusals");
        },
    )
    .await;
}

/// A capture reads only the records its own test provoked.
///
/// The subscriber is process-global and every module in this target writes to
/// one buffer, so a record another test's connection wrote is in the same
/// buffer as this one's. Both connections here refuse the same read for the
/// same cause, one of them served under this test's span and one outside it,
/// and the capture reads the first alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_capture_reads_only_the_records_its_own_test_provoked() {
    crate::logging::with_capture(
        "a_capture_reads_only_the_records_its_own_test_provoked",
        |logs| async move {
            let fixture = Fixture::acquire().await;
            let manager = ManagerBuilder::new(
                Materializer::builder(catalog(PG_DDL))
                    .build()
                    .expect("build materializer"),
                BrokenSnapshot,
                RosterAuth::granting_nobody(crate::served_tables(PG_DDL)).withholding(WITHHELD_ID),
                Arc::new(TestGrantChecker),
                NoConnector,
                pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), catalog(PG_DDL)),
            )
            .build();

            // The session this test owns, under the span this body runs in.
            let (mine_end, mut mine) = loopback();
            let serving_mine = Arc::clone(&manager);
            let mine_serve = tokio::spawn(
                async move { serving_mine.serve(mine_end).await }
                    .instrument(tracing::Span::current()),
            );
            // Any other test in this target, outside this test's span and so
            // outside what the capture reads.
            let (theirs_end, mut theirs) = loopback();
            let serving_theirs = Arc::clone(&manager);
            let theirs_serve = tokio::spawn(async move { serving_theirs.serve(theirs_end).await });

            client_handshake(&mut mine, "mine").await;
            client_handshake(&mut theirs, "theirs").await;
            // The refusal follows the record, so awaiting both leaves nothing in
            // flight that the assertion below is racing.
            for (client, sub_id) in [(&mut theirs, "theirs"), (&mut mine, "mine")] {
                let reply = first_reply(client, sub_id, QUERY).await;
                let ControlMessage::NonFatalError(refusal) = reply else {
                    panic!("a failed snapshot is refused: {reply:?}");
                };
                assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);
            }

            let lines = logs.lines();
            let refused: Vec<&str> = lines
                .iter()
                .filter(|line| line["message"] == "snapshot failed")
                .filter_map(|line| line["sub_id"].as_str())
                .collect();
            assert_eq!(
                refused,
                ["mine"],
                "the other connection's refusal belongs to no assertion here: {lines:?}"
            );

            mine.close().await.expect("close");
            theirs.close().await.expect("close");
            for serve in [mine_serve, theirs_serve] {
                serve
                    .await
                    .expect("serve task")
                    .expect("the session ends cleanly after a refusal");
            }
        },
    )
    .await;
}

/// The resync path must be as silent as the fresh one. `FullResyncRequired`
/// is what makes the client discard its rows, so a notice ahead of a failing
/// read would both mark the name as registered and cost the client its data.
/// No frame may precede the refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resuming_refusal_is_as_bare_as_a_fresh_one() {
    let fixture = Fixture::acquire().await;
    let materializer = Materializer::builder(catalog(PG_DDL))
        .build()
        .expect("build materializer");
    // A tiny window: after four inserts the oldest two are pruned, so a
    // cursor at the first event is outside retention and the subscription
    // takes the resync path rather than oplog catchup.
    let oplog = InMemoryOplog::new(
        OplogConfig::new()
            .with_max_entries(2)
            .with_max_age(Duration::from_hours(72)),
    );
    let manager = ManagerBuilder::new(
        materializer,
        BrokenSnapshot,
        RosterAuth::granting_nobody(crate::served_tables(PG_DDL)).withholding(WITHHELD_ID),
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), catalog(PG_DDL)),
    )
    .with_oplog(oplog)
    .build();

    let mut feed = ChangeFeed::default();
    let orders = feed.table("orders", &["id"]);
    let mut first_lsn = None;
    for identifier in 1..=4 {
        let identifier = identifier.to_string();
        let event = feed.one(orders.insert(&[
            ("id", &identifier),
            ("price", "1"),
            ("quantity", &identifier),
            ("status", "row"),
        ]));
        manager
            .dispatch_event(&event)
            .await
            .expect("dispatch event");
        if first_lsn.is_none() {
            first_lsn = event.checkpoint();
        }
    }
    let resume = Cursor::new(
        Position {
            system: TimelineHistory::default().system(),
            timeline: 1,
            at: first_lsn.expect("at least one event"),
        }
        .to_cursor_bytes(),
    );

    let (server_end, mut client) = loopback();
    let server = Arc::clone(&manager);
    let serve = tokio::spawn(
        async move { server.serve(server_end).await }.instrument(tracing::Span::current()),
    );
    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "resume-probe")
                .with_grant(connetto_core::messages::Grant::new(format!(
                    "user:{}",
                    connetto_test_harness::ids::user("resume-probe")
                )))
                .with_cursor(resume)
                .with_cursor_subjects(core::iter::empty::<connetto_core::auth::ShareLinkKey>()),
        ))
        .await
        .expect("send handshake");
    // The server leads every connection with a challenge a person ignores (R91).
    let ControlMessage::Challenge(_) = next_control(&mut client).await else {
        panic!("expected the leading challenge");
    };
    let ControlMessage::HandshakeAck(_) = next_control(&mut client).await else {
        panic!("expected handshake ack");
    };

    // The same probe pair as the fresh-session proof, on the resync path.
    let unknown = first_reply(
        &mut client,
        "probe",
        "SELECT * FROM nosuch WHERE quantity > 0",
    )
    .await;
    let broken = first_reply(&mut client, "probe", QUERY).await;
    for refusal in [&unknown, &broken] {
        let ControlMessage::NonFatalError(err) = refusal else {
            panic!("the refusal must be the first and only reply: {refusal:?}");
        };
        assert_eq!(err.related_to.as_deref(), Some("probe"));
        assert_eq!(err.detail, SUBSCRIPTION_REFUSED);
    }
    assert_eq!(
        encode_control(&unknown).expect("encode"),
        encode_control(&broken).expect("encode"),
        "a resuming refusal must not disclose the resync decision"
    );

    client.close().await.expect("close");
    serve
        .await
        .expect("serve task")
        .expect("session ends cleanly after resumed refusals");
}
/// A snapshot source that succeeds on the first page of a read up to a fixed
/// number of times and always fails on subsequent pages, exposing the
/// `restart_or_refuse` once-only guard.
struct PagedThenBrokenSnapshot {
    first_page_calls: Arc<AtomicUsize>,
    first_page_limit: usize,
}

impl PagedThenBrokenSnapshot {
    fn new(limit: usize) -> Self {
        Self {
            first_page_calls: Arc::new(AtomicUsize::new(0)),
            first_page_limit: limit,
        }
    }
}

impl SnapshotSource for PagedThenBrokenSnapshot {
    type Error = String;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "test double has no async work to do"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[subql::backend::Value<subql::backend::Postgres>],
        _caller: &connetto_core::Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        Ok(SnapshotEstimate {
            rows: 1.0,
            width: 100,
        })
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "test double has no async work to do"
    )]
    async fn snapshot_page(
        &self,
        _select_sql: &str,
        _binds: &[subql::backend::Value<subql::backend::Postgres>],
        _caller: &connetto_core::Principal,
        page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        if page.after.is_some() {
            return Err("second page always fails".to_owned());
        }
        let prev = self.first_page_calls.fetch_add(1, Ordering::Relaxed);
        if prev < self.first_page_limit {
            Ok(SnapshotPage {
                patchset: vec![],
                cursor: connetto_core::Cursor::new(vec![]),
                next: Some(PageKey { values: vec![] }),
                filled: false,
                widest_row: 0,
                rows: 0,
                bytes: 0,
            })
        } else {
            Err("first-page limit reached".to_owned())
        }
    }
}

/// Outcome of reading past the snapshot phase of a subscription.
enum RestartOrRefusal {
    Restart(FullResyncReason),
    Refused,
}

/// Skip control frames that are not a restart notice or refusal, returning the
/// first one that is. Bulk frames are consumed silently.
async fn next_restart_or_refusal<T: Transport>(client: &mut T) -> RestartOrRefusal {
    loop {
        match next_control(client).await {
            ControlMessage::FullResyncRequired(r) => {
                return RestartOrRefusal::Restart(r.reason);
            }
            ControlMessage::NonFatalError(err) => {
                assert_eq!(
                    err.detail, SUBSCRIPTION_REFUSED,
                    "refusal must carry the fixed phrase"
                );
                return RestartOrRefusal::Refused;
            }
            _ => {}
        }
    }
}
/// Complete the opening handshake for `user`, blocking until the server acks.
async fn client_handshake<T: Transport>(client: &mut T, user: &str) {
    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, user).with_grant(connetto_core::messages::Grant::new(
                format!("user:{}", connetto_test_harness::ids::user(user)),
            )),
        ))
        .await
        .expect("send handshake");
    // The server leads every connection with a challenge a person ignores (R91).
    let ControlMessage::Challenge(_) = next_control(client).await else {
        panic!("expected the leading challenge");
    };
    let ControlMessage::HandshakeAck(_) = next_control(client).await else {
        panic!("expected handshake ack");
    };
}

/// Drive credits until the subscription refuses, counting restarts along the way.
async fn count_restart_attempts<T: Transport>(client: &mut T) -> usize {
    let mut count = 0;
    loop {
        client
            .send_control(ControlMessage::AckCredits(AckCredits { credits: 1 }))
            .await
            .expect("send AckCredits");
        match next_restart_or_refusal(client).await {
            RestartOrRefusal::Restart(reason) => {
                assert_eq!(
                    reason,
                    FullResyncReason::SnapshotInterrupted,
                    "restart reason must be SnapshotInterrupted"
                );
                count += 1;
            }
            RestartOrRefusal::Refused => return count,
        }
    }
}

/// Drain frames until a pong with `nonce` arrives, consuming any bulk frames.
async fn drain_until_pong<T: Transport>(client: &mut T, nonce: u64) {
    client
        .send_control(ControlMessage::Ping(Ping { nonce }))
        .await
        .expect("send ping");
    loop {
        match client.recv().await.expect("recv") {
            Some(connetto_core::traits::IncomingFrame::Control(ControlMessage::Pong(pong))) => {
                assert_eq!(pong.nonce, nonce);
                return;
            }
            Some(_) => {}
            None => panic!("connection closed before pong"),
        }
    }
}

/// A page failing part way through a read triggers exactly one restart attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mid_read_page_failure_causes_exactly_one_restart_then_refuses() {
    let fixture = Fixture::acquire().await;
    let materializer = Materializer::builder(catalog(PG_DDL))
        .build()
        .expect("build materializer");
    let manager = ManagerBuilder::new(
        materializer,
        PagedThenBrokenSnapshot::new(3),
        RosterAuth::granting_nobody(crate::served_tables(PG_DDL)).withholding(WITHHELD_ID),
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), catalog(PG_DDL)),
    )
    .build();
    let (server_end, mut client) = loopback();
    let server = Arc::clone(&manager);
    let serve = tokio::spawn(
        async move { server.serve(server_end).await }.instrument(tracing::Span::current()),
    );

    client_handshake(&mut client, "restart-probe").await;
    let ControlMessage::SnapshotBegin(_) = first_reply(&mut client, "paged", QUERY).await else {
        panic!("expected SnapshotBegin from initial read");
    };

    // Each AckCredits triggers pump_page; pump_page fails on the second
    // page; restart_or_refuse attempts one replacement read then refuses.
    let restart_count = count_restart_attempts(&mut client).await;

    // The once-only guard sets restarted=true so the replacement read cannot
    // restart a second time. restart_count > 1 means the guard never fired,
    // which is exactly what the delete-field mutant produces.
    assert_eq!(
        restart_count, 1,
        "a mid-read page failure must cause exactly one restart"
    );
    drain_until_pong(&mut client, 99).await;
    client.close().await.expect("close");
    serve
        .await
        .expect("serve task")
        .expect("session ends cleanly after a refused restart");
}
