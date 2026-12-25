//! Authorization failures hold delivery or end ingest according to their cause.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use connetto_core::auth::Principal;
use connetto_core::messages::{
    BulkMessage, ControlMessage, Handshake, PauseCause, SUBSCRIPTION_REFUSED, Subscribe,
    SubscriptionShape, SubscriptionSpec,
};
use connetto_core::test_support::TestGrantChecker;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Cursor, PROTOCOL_VERSION};
use connetto_server::{
    ManagerBuilder, Materializer, NoConnector, PageSpec, PgReadConnector, PgSnapshotSource,
    ReconnectEvent, SessionError, SnapshotEstimate, SnapshotPage, SnapshotSource, loopback,
    pg_write_target,
};
use connetto_test_harness::change_feed::ChangeFeed;
use connetto_test_harness::{Client, ConnettoDefaults, Fixture, committed_at};
use subql::backend::Pg18;
use subql::visibility::{RowView, RowWrite, Verdict, VisibilityPolicy};

use crate::one_event::OneEvent;

const PG_DDL: &str = "CREATE TABLE items (id INT PRIMARY KEY, data TEXT);";

#[derive(Debug, thiserror::Error)]
#[error("the policy cannot judge the row")]
pub(crate) struct PolicyRefusal;

impl connetto_server::FailedAuthorization for PolicyRefusal {
    fn clears_by_itself(&self) -> bool {
        false
    }

    fn pause_cause(&self) -> PauseCause {
        PauseCause::DatabaseUnreachable
    }
}

wide_policy_reach!(UnnameableRows, [0]);
wide_policy_reach!(FailsFirstSee, [0]);

struct EmptySnapshot;

impl SnapshotSource for EmptySnapshot {
    type Error = std::convert::Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[subql::backend::Value<subql::backend::Postgres>],
        _caller: &Principal,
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
        _binds: &[subql::backend::Value<subql::backend::Postgres>],
        _auth: &Principal,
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

async fn next_control<T: Transport>(transport: &mut T) -> ControlMessage {
    match transport.recv().await.expect("recv frame") {
        Some(IncomingFrame::Control(msg)) => msg,
        other => panic!("expected control frame, got {other:?}"),
    }
}

/// The aggregate updates `counter` receives until it goes idle, in order.
async fn aggregate_updates(counter: &mut Client) -> Vec<i64> {
    let mut counts = Vec::new();
    loop {
        let control =
            tokio::time::timeout(Duration::from_millis(500), counter.next_control()).await;
        match control {
            Err(_) => break,
            Ok(ControlMessage::AggregateUpdate(update)) => {
                counts.push(super::reexec::integer(&update));
            }
            Ok(ControlMessage::DeliveryPaused { .. } | ControlMessage::DeliveryResumed) => {}
            Ok(other) => panic!("unexpected control {other:?}"),
        }
    }
    counts
}

struct UnnameableRows;

impl VisibilityPolicy for UnnameableRows {
    type Watcher = connetto_server::Watcher<String>;
    type Error = PolicyRefusal;
    type Version = Pg18;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn may_see<R>(
        &self,
        _row: &R,
        _watchers: &[Self::Watcher],
        _verdicts: &mut [Verdict],
    ) -> Result<(), Self::Error>
    where
        R: RowView<Version = Pg18> + Sync + ?Sized,
    {
        Err(PolicyRefusal)
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn may_write<R>(
        &self,
        _write: RowWrite<'_, R>,
        _watcher: &Self::Watcher,
    ) -> Result<Verdict, Self::Error>
    where
        R: RowView<Version = Pg18> + Sync + ?Sized,
    {
        Ok(Verdict::Allow)
    }
}

/// A refusal the model fixes ends the ingest loop instead of holding the event and retrying without end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_the_model_fixes_ends_ingest_instead_of_retrying() {
    use std::sync::atomic::{AtomicU32, Ordering};

    let fixture = Fixture::acquire().await;
    let manager = ManagerBuilder::new(
        Materializer::builder(connetto_test_harness::catalog(PG_DDL))
            .build()
            .expect("materializer"),
        EmptySnapshot,
        UnnameableRows,
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(
            fixture.admin().clone(),
            connetto_test_harness::catalog(PG_DDL),
        ),
    )
    .build();

    let (server_transport, mut client) = loopback();
    let _server = tokio::spawn(manager.clone().serve(server_transport));
    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "client-c").with_grant(
                connetto_core::messages::Grant::new(format!(
                    "user:{}",
                    connetto_test_harness::ids::user("client-c")
                )),
            ),
        ))
        .await
        .expect("send handshake");
    let ControlMessage::Challenge(_) = next_control(&mut client).await else {
        panic!("expected the leading challenge");
    };
    let ControlMessage::HandshakeAck(_) = next_control(&mut client).await else {
        panic!("expected handshake ack");
    };
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: "items".to_owned(),
            spec: SubscriptionSpec::new("SELECT * FROM items"),
        }))
        .await
        .expect("send subscribe");
    let ControlMessage::SnapshotBegin(_) = next_control(&mut client).await else {
        panic!("expected snapshot begin");
    };
    match client.recv().await.expect("recv") {
        Some(IncomingFrame::Bulk(BulkMessage::SnapshotPatch(_))) => {}
        other => panic!("expected snapshot patch, got {other:?}"),
    }
    let ControlMessage::SnapshotEnd(_) = next_control(&mut client).await else {
        panic!("expected snapshot end");
    };

    let mut feed = ChangeFeed::default();
    let items = feed.table("items", &["id"]);
    let insert = feed.one(items.insert(&[("id", "3"), ("data", "unnamed")]));
    let retries = AtomicU32::new(0);
    let ended = tokio::time::timeout(
        Duration::from_secs(10),
        manager.ingest(&mut OneEvent(Some(insert)), &mut |event| {
            if matches!(event, ReconnectEvent::AuthRetrying { .. }) {
                retries.fetch_add(1, Ordering::Relaxed);
            }
        }),
    )
    .await
    .expect("ingest ends on the refusal instead of retrying without end");
    assert!(
        matches!(&ended, Err(SessionError::AuthorizationUnanswerable { table, .. }) if table == "items"),
        "the refusal ends ingest naming the table, got {ended:?}"
    );
    assert_eq!(
        retries.load(Ordering::Relaxed),
        0,
        "a fixed refusal is never retried"
    );
}

struct FailsFirstSee {
    failed: std::sync::atomic::AtomicBool,
    naming: Option<&'static str>,
}

impl VisibilityPolicy for FailsFirstSee {
    type Watcher = connetto_server::Watcher<String>;
    type Error = io::Error;
    type Version = Pg18;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn may_see<R>(
        &self,
        _row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> Result<(), Self::Error>
    where
        R: RowView<Version = Pg18> + Sync + ?Sized,
    {
        let named = self.naming.is_none_or(|user| {
            watchers.iter().any(|watcher| {
                watcher.principal.identity().is_some_and(|identity| {
                    identity.user_id == connetto_test_harness::ids::user(user)
                })
            })
        });
        if named && !self.failed.swap(true, std::sync::atomic::Ordering::Relaxed) {
            return Err(io::Error::other("auth service unreachable"));
        }
        verdicts.fill(Verdict::Allow);
        Ok(())
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn may_write<R>(
        &self,
        _write: RowWrite<'_, R>,
        _watcher: &Self::Watcher,
    ) -> Result<Verdict, Self::Error>
    where
        R: RowView<Version = Pg18> + Sync + ?Sized,
    {
        Ok(Verdict::Allow)
    }
}

/// An authorization outage while rows fan out holds the event, and the retry
/// answers the held question without folding the event a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_auth_outage_retry_folds_the_held_event_once() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP TABLE IF EXISTS items CASCADE").await;
    fixture.exec(PG_DDL).await;
    let pool = fixture.admin().clone();
    let manager = ManagerBuilder::new(
        Materializer::builder(connetto_test_harness::catalog(PG_DDL))
            .with_read_connector(PgReadConnector::with_session_setup(pool.clone()))
            .build()
            .expect("materializer"),
        PgSnapshotSource::new(pool.clone(), connetto_test_harness::catalog(PG_DDL))
            .expect("snapshot source"),
        FailsFirstSee {
            failed: std::sync::atomic::AtomicBool::new(false),
            naming: None,
        },
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(pool.clone()),
        pg_write_target::<ConnettoDefaults>(pool, connetto_test_harness::catalog(PG_DDL)),
    )
    .build();
    let connect = || {
        let (server, client) = loopback();
        tokio::spawn(manager.clone().serve(server));
        Client::new(client)
    };
    let mut rows = connect();
    rows.handshake_with(
        "rows",
        &format!("user:{}", connetto_test_harness::ids::user("rows")),
    )
    .await;
    rows.subscribe("items", "SELECT * FROM items").await;
    rows.expect_snapshot("items").await;
    let mut counter = connect();
    counter
        .handshake_with(
            "counter",
            &format!("user:{}", connetto_test_harness::ids::user("counter")),
        )
        .await;
    counter
        .subscribe_spec(
            "count",
            SubscriptionSpec::new("SELECT COUNT(*) FROM items")
                .with_shape(SubscriptionShape::Scalar),
        )
        .await;
    counter.expect_aggregate_columns("count").await;
    let ControlMessage::AggregateUpdate(seed) = counter.next_control().await else {
        panic!("expected the count seed");
    };
    assert_eq!(super::reexec::integer(&seed), 0);

    let mut feed = ChangeFeed::default();
    let items = feed.table("items", &["id"]);
    let insert = feed.one(items.insert(&[("id", "1"), ("data", "held")]));
    fixture
        .exec("INSERT INTO items (id, data) VALUES (1, 'held')")
        .await;
    let insert = committed_at(insert, fixture.commit_now().await);
    tokio::time::timeout(
        Duration::from_secs(10),
        manager.ingest(&mut OneEvent(Some(insert)), &mut |_| {}),
    )
    .await
    .expect("ingest drains the source")
    .expect("ingest succeeds after the outage");

    let counts = aggregate_updates(&mut counter).await;
    assert_eq!(counts, [1]);
    let live = rows.wait_for_live(Duration::from_secs(5)).await;
    assert_eq!(live.sub_id, "items");
}

/// A `timestamptz` column, the value Postgres holds that the SQLite wire
/// cannot carry, so the fold keeps no patch for its event.
const STAMPS_PG: &str = "CREATE TABLE stamps (id INT PRIMARY KEY, at TIMESTAMPTZ NOT NULL);";

/// An authorization outage that lands on the refusal's own verdict holds the
/// unencodable event like a row patch, the retry answers the held question,
/// the matched caller is refused exactly once, the fold stays single, and a
/// later change still arrives.
#[expect(
    clippy::too_many_lines,
    reason = "The outage, the held retry and the refusal answer form one scenario."
)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_auth_outage_during_the_refusal_verdict_refuses_once_and_folds_once() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP TABLE IF EXISTS stamps CASCADE").await;
    fixture.exec(STAMPS_PG).await;
    let pool = fixture.admin().clone();
    let manager = ManagerBuilder::new(
        Materializer::builder(connetto_test_harness::catalog(STAMPS_PG))
            .with_read_connector(PgReadConnector::with_session_setup(pool.clone()))
            .build()
            .expect("materializer"),
        PgSnapshotSource::new(pool.clone(), connetto_test_harness::catalog(STAMPS_PG))
            .expect("snapshot source"),
        FailsFirstSee {
            failed: std::sync::atomic::AtomicBool::new(false),
            naming: Some("rows"),
        },
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(pool.clone()),
        pg_write_target::<ConnettoDefaults>(pool, connetto_test_harness::catalog(STAMPS_PG)),
    )
    .build();
    let connect = || {
        let (server, client) = loopback();
        tokio::spawn(manager.clone().serve(server));
        Client::new(client)
    };
    let mut rows = connect();
    rows.handshake_with(
        "rows",
        &format!("user:{}", connetto_test_harness::ids::user("rows")),
    )
    .await;
    rows.subscribe("stamps", "SELECT * FROM stamps").await;
    rows.expect_snapshot("stamps").await;
    let mut counter = connect();
    counter
        .handshake_with(
            "counter",
            &format!("user:{}", connetto_test_harness::ids::user("counter")),
        )
        .await;
    counter
        .subscribe_spec(
            "count",
            SubscriptionSpec::new("SELECT COUNT(*) FROM stamps")
                .with_shape(SubscriptionShape::Scalar),
        )
        .await;
    counter.expect_aggregate_columns("count").await;
    let ControlMessage::AggregateUpdate(seed) = counter.next_control().await else {
        panic!("expected the count seed");
    };
    assert_eq!(super::reexec::integer(&seed), 0);

    let mut feed = ChangeFeed::default();
    let stamps = feed.table("stamps", &["id"]);
    let insert = feed.one(stamps.insert(&[("id", "1"), ("at", "infinity")]));
    fixture
        .exec("INSERT INTO stamps (id, at) VALUES (1, 'infinity')")
        .await;
    let insert = committed_at(insert, fixture.commit_now().await);

    let retries = Arc::new(std::sync::atomic::AtomicU32::new(0));
    tokio::time::timeout(
        Duration::from_secs(10),
        manager.ingest(&mut OneEvent(Some(insert)), &mut |event| {
            if matches!(event, ReconnectEvent::AuthRetrying { .. }) {
                retries.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }),
    )
    .await
    .expect("ingest drains the source")
    .expect("ingest succeeds after the outage");
    assert_eq!(
        retries.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "the held event asked its verdict once more after the outage"
    );

    // The outage that hit the verdict paused delivery before the answer, and
    // the matched caller is refused once behind the recovery, nothing more.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let mut paused = false;
    let mut resumed = false;
    let mut refusals = 0;
    while !(refusals > 0 && resumed) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let frame = tokio::time::timeout(remaining, rows.recv())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "the rows client never finished the outage answer, \
                     paused={paused} resumed={resumed} refusals={refusals}"
                )
            })
            .expect("the connection stayed open");
        match frame {
            IncomingFrame::Control(ControlMessage::DeliveryPaused { cause }) => {
                assert_eq!(
                    cause,
                    PauseCause::AuthServiceUnreachable,
                    "the outage that holds the event is the unreachable authorization service"
                );
                paused = true;
            }
            IncomingFrame::Control(ControlMessage::DeliveryResumed) => {
                resumed = true;
            }
            IncomingFrame::Control(ControlMessage::NonFatalError(fatal)) => {
                refusals += 1;
                assert_eq!(
                    fatal.related_to.as_deref(),
                    Some("stamps"),
                    "the refusal names the subscription the event matched"
                );
                assert_eq!(fatal.detail, SUBSCRIPTION_REFUSED);
            }
            other => panic!("the refused caller met an unexpected frame {other:?}"),
        }
    }
    assert!(
        paused,
        "the outage must pause delivery before the refusal answers"
    );
    assert_eq!(refusals, 1, "the matched caller is refused exactly once");

    let later = feed.one(stamps.insert(&[("id", "2"), ("at", "2026-01-02 00:00:00+00")]));
    fixture
        .exec("INSERT INTO stamps (id, at) VALUES (2, '2026-01-02 00:00:00+00')")
        .await;
    let later = committed_at(later, fixture.commit_now().await);
    manager
        .dispatch_event(&later)
        .await
        .expect("dispatch the later change");
    let counts = aggregate_updates(&mut counter).await;
    assert_eq!(
        counts,
        [1, 2],
        "the held event folded once and the later change still arrived"
    );
    let later_live = rows.try_live(Duration::from_millis(500)).await;
    assert!(
        later_live.is_none(),
        "the refused subscription receives nothing more, and the rows client met {later_live:?}"
    );
}
