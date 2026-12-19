use std::future::{Future, poll_fn};
use std::io;
use std::sync::Mutex;
use std::task::Poll;

use connetto_core::Principal;
use connetto_core::messages::{FatalErrorReason, PauseCause};
use connetto_server::SessionError;
use pg_walstream::{ChangeEvent, Lsn};
use subql::visibility::{RowView, RowWrite, Verdict};
use tokio::sync::{Notify, oneshot};
use tokio::task::JoinHandle;

use super::*;

mod paged_replay;
mod replay_departures;
mod term_termination;
mod transport_lifetime;

pub(super) use replay_departures::single_delete_of;

const WAIT: Duration = Duration::from_secs(15);

type SessionTask = JoinHandle<Result<(), SessionError>>;

pub(super) struct WaveClient {
    pub(super) transport: LoopbackTransport,
    enrolled: oneshot::Receiver<()>,
    task: SessionTask,
}

impl WaveClient {
    pub(super) async fn subscribe(&mut self, query: &str) {
        self.transport
            .send_control(ControlMessage::Subscribe(Subscribe {
                snapshot_complete: true,
                sub_id: "orders".to_owned(),
                spec: SubscriptionSpec::new(query),
            }))
            .await
            .expect("send subscription");
        tokio::time::timeout(WAIT, &mut self.enrolled)
            .await
            .expect("resume enrolled before deadline")
            .expect("session reached catch-up");
    }

    pub(super) async fn close(mut self) {
        self.transport.close().await.expect("close client");
        tokio::time::timeout(WAIT, self.task)
            .await
            .expect("session stopped before deadline")
            .expect("session did not panic")
            .expect("session closed cleanly");
    }
}

pub(super) async fn wave_client<A>(
    manager: &Arc<ScriptedManager<A>>,
    script: &Arc<Mutex<Script>>,
    name: &str,
    resume: Cursor,
) -> WaveClient
where
    A: subql::visibility::PolicyReach<
            Watcher = connetto_server::Watcher<String>,
            Backend = Postgres,
        > + Send
        + Sync
        + 'static,
    A::Error: core::fmt::Display + connetto_server::FailedAuthorization,
{
    let (transport, mut client) = loopback();
    let (enrolled, ready) = oneshot::channel();
    let server = Arc::clone(manager);
    let script = Arc::clone(script);
    let task = tokio::spawn(async move {
        let mut serving = std::pin::pin!(server.serve(transport));
        let mut enrolled = Some(enrolled);
        poll_fn(|cx| {
            let outcome = serving.as_mut().poll(cx);
            let position_reads = script
                .lock()
                .expect("script")
                .current_reads
                .get(&tokio::task::id())
                .copied()
                .unwrap_or_default();
            // No await separates the third position read from enrollment.
            if position_reads >= 3
                && let Some(enrolled) = enrolled.take()
            {
                assert!(matches!(outcome, Poll::Pending), "resume is still active");
                let _ = enrolled.send(());
            }
            outcome
        })
        .await
    });
    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, name)
                .with_grant(connetto_core::messages::Grant::new(format!(
                    "user:{}",
                    connetto_test_harness::ids::user(name)
                )))
                .with_cursor(resume)
                .with_cursor_subjects(core::iter::empty::<&str>()),
        ))
        .await
        .expect("send handshake");
    assert!(matches!(
        next_control(&mut client).await,
        ControlMessage::Challenge(_)
    ));
    assert!(matches!(
        next_control(&mut client).await,
        ControlMessage::HandshakeAck(_)
    ));
    WaveClient {
        transport: client,
        enrolled: ready,
        task,
    }
}

fn hold_page(script: &Mutex<Script>) -> (Arc<Notify>, Arc<Notify>) {
    let arrived = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    script.lock().expect("script").holds.push_back((
        Arc::clone(&arrived),
        Arc::clone(&release),
        None,
    ));
    (arrived, release)
}

pub(super) async fn page_arrived(arrived: &Notify) {
    tokio::time::timeout(WAIT, arrived.notified())
        .await
        .expect("held page arrived before deadline");
}

/// Acquire the fixture under its own deadline, so a slow container start never burns the scenario budget.
async fn acquire_fixture() -> Fixture {
    tokio::time::timeout(Duration::from_secs(120), Fixture::acquire())
        .await
        .expect("fixture acquired before the setup deadline")
}

async fn expect_patches_before_truncate(
    client: &mut LoopbackTransport,
    expected: &[PgChangeEvent],
) {
    for event in expected {
        let BulkMessage::LivePatch(patch) = next_bulk(client).await else {
            panic!("expected a patch before the truncate");
        };
        assert_eq!(patch.cursor, cursor_of(event));
    }
}

async fn expect_recovered_orders(client: &mut LoopbackTransport, events: &[PgChangeEvent]) {
    let applier = Materializer::builder(PG_DDL)
        .build()
        .expect("build applier");
    let mut replica = client_replica();
    let prefix = applier.encode_patch(&events[0]).expect("encode held row");
    applier
        .apply_diffset(&prefix, &mut replica)
        .expect("apply held row");
    for event in &events[1..] {
        let BulkMessage::LivePatch(patch) = next_bulk(client).await else {
            panic!("expected a recovered order");
        };
        assert_eq!(patch.sub_id, "orders");
        assert_eq!(patch.cursor, cursor_of(event));
        applier
            .apply_diffset(&patch.patchset_zstd, &mut replica)
            .expect("apply recovered order");
    }
    assert_eq!(
        orders(&mut replica),
        vec![
            order(1, 1.0, 1, "row"),
            order(2, 1.0, 2, "row"),
            order(3, 1.0, 3, "row"),
        ]
    );
    expect_catchup_end(client, "orders").await;
    expect_idle(client).await;
}

#[derive(Default)]
struct AuthState {
    down: bool,
    refused: Vec<Vec<rosetta_uuid::Uuid>>,
}

struct OutageAuth {
    roster: RosterAuth,
    state: Arc<Mutex<AuthState>>,
}

wide_policy_reach!(OutageAuth, crate::served_tables(PG_DDL));
wide_policy_reach!(SelectiveOutage, crate::served_tables(PG_DDL));
wide_policy_reach!(PermanentRefusal, crate::served_tables(PG_DDL));

impl VisibilityPolicy for OutageAuth {
    type Watcher = connetto_server::Watcher<String>;
    type Error = io::Error;
    type Backend = Postgres;

    async fn may_see<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> Result<(), Self::Error>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        {
            let mut state = self.state.lock().expect("auth state");
            if state.down {
                state.refused.push(
                    watchers
                        .iter()
                        .map(|watcher| {
                            watcher
                                .principal
                                .identity()
                                .expect("identified watcher")
                                .user_id
                        })
                        .collect(),
                );
                return Err(io::Error::other("authorization service unreachable"));
            }
        }
        self.roster
            .may_see(row, watchers, verdicts)
            .await
            .map_err(|never| match never {})
    }

    async fn may_write<R>(
        &self,
        write: RowWrite<'_, R>,
        watcher: &Self::Watcher,
    ) -> Result<Verdict, Self::Error>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        self.roster
            .may_write(write, watcher)
            .await
            .map_err(|never| match never {})
    }
}

/// Refuses visibility questions naming `gone` while its lookup is unavailable.
struct SelectiveOutage {
    roster: RosterAuth,
    state: Arc<Mutex<AuthState>>,
}

impl VisibilityPolicy for SelectiveOutage {
    type Watcher = connetto_server::Watcher<String>;
    type Error = io::Error;
    type Backend = Postgres;

    async fn may_see<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> Result<(), Self::Error>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        {
            let mut state = self.state.lock().expect("auth state");
            if state.down
                && watchers.iter().any(|watcher| {
                    watcher.principal.identity().is_some_and(|identity| {
                        identity.user_id == connetto_test_harness::ids::user("gone")
                    })
                })
            {
                state.refused.push(
                    watchers
                        .iter()
                        .map(|watcher| {
                            watcher
                                .principal
                                .identity()
                                .expect("identified watcher")
                                .user_id
                        })
                        .collect(),
                );
                return Err(io::Error::other(
                    "authorization lookup unavailable for gone",
                ));
            }
        }
        self.roster
            .may_see(row, watchers, verdicts)
            .await
            .map_err(|never| match never {})
    }

    async fn may_write<R>(
        &self,
        write: RowWrite<'_, R>,
        watcher: &Self::Watcher,
    ) -> Result<Verdict, Self::Error>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        self.roster
            .may_write(write, watcher)
            .await
            .map_err(|never| match never {})
    }
}

struct PermanentRefusal {
    roster: RosterAuth,
    arrived: Arc<Notify>,
    release: Arc<Notify>,
}

impl VisibilityPolicy for PermanentRefusal {
    type Watcher = connetto_server::Watcher<String>;
    type Error = crate::auth_retry::PolicyRefusal;
    type Backend = Postgres;

    async fn may_see<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> Result<(), Self::Error>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        if watchers.iter().any(|watcher| {
            watcher.principal.identity().is_some_and(|identity| {
                identity.user_id == connetto_test_harness::ids::user("refused")
            })
        }) {
            self.arrived.notify_one();
            tokio::time::timeout(WAIT, self.release.notified())
                .await
                .expect("the refused visibility question was released");
            return Err(crate::auth_retry::PolicyRefusal);
        }
        self.roster
            .may_see(row, watchers, verdicts)
            .await
            .map_err(|never| match never {})
    }

    async fn may_write<R>(
        &self,
        write: RowWrite<'_, R>,
        watcher: &Self::Watcher,
    ) -> Result<Verdict, Self::Error>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        self.roster
            .may_write(write, watcher)
            .await
            .map_err(|never| match never {})
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_permanent_policy_refusal_releases_the_next_resume_wave() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let fixture = acquire_fixture().await;
        let arrived = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let auth = PermanentRefusal {
            roster: RosterAuth::granting("refused", crate::served_tables(PG_DDL)).and("healthy"),
            arrived: Arc::clone(&arrived),
            release: Arc::clone(&release),
        };
        let (manager, script, events, _source) =
            scripted_with_auth(&fixture, SessionConfig::default(), auth, PG_DDL).await;
        arm(&script, &[], true);
        let mut refused = wave_client(&manager, &script, "refused", cursor_of(&events[0])).await;
        refused.subscribe(QUERY).await;
        page_arrived(&arrived).await;
        let mut healthy = wave_client(&manager, &script, "healthy", cursor_of(&events[0])).await;
        healthy.subscribe(QUERY).await;
        release.notify_one();
        let error = tokio::time::timeout(WAIT, refused.task)
            .await
            .expect("permanent refusal ends its session before the deadline")
            .expect("the refused session did not panic")
            .expect_err("the permanent policy failure reaches its caller");
        assert!(
            matches!(error, SessionError::AuthorizationUnanswerable { .. }),
            "{error}"
        );
        expect_patches(&mut healthy.transport, &events[1..]).await;
        healthy.close().await;
    })
    .await
    .expect("the queued resume proceeds after the permanent refusal");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_wave_auth_outage_pauses_every_match_then_replays_in_order() {
    tokio::time::timeout(Duration::from_secs(90), async {
        let fixture = Fixture::acquire().await;
        let state = Arc::new(Mutex::new(AuthState::default()));
        let auth = OutageAuth {
            roster: RosterAuth::granting("leader", crate::served_tables(PG_DDL))
                .and("first")
                .and("second")
                .and("unmatched"),
            state: Arc::clone(&state),
        };
        let (manager, script, events, _source) =
            scripted_with_auth(&fixture, SessionConfig::default(), auth, PG_DDL).await;
        arm(&script, &[], true);
        let (arrived, release) = hold_page(&script);
        let mut leader = wave_client(&manager, &script, "leader", cursor_of(&events[0])).await;
        leader.subscribe(QUERY).await;
        page_arrived(&arrived).await;
        let mut first = wave_client(&manager, &script, "first", cursor_of(&events[0])).await;
        first.subscribe(QUERY).await;
        let mut second = wave_client(&manager, &script, "second", cursor_of(&events[0])).await;
        second.subscribe(QUERY).await;
        let mut unmatched =
            wave_client(&manager, &script, "unmatched", cursor_of(&events[0])).await;
        unmatched
            .subscribe("SELECT * FROM orders WHERE quantity > 100")
            .await;
        let (wave_arrived, wave_release) = hold_page(&script);
        release.notify_one();
        page_arrived(&wave_arrived).await;
        expect_patches(&mut leader.transport, &events[1..]).await;
        state.lock().expect("auth state").down = true;
        wave_release.notify_one();
        for client in [&mut first, &mut second] {
            assert!(matches!(
                next_control(&mut client.transport).await,
                ControlMessage::DeliveryPaused {
                    cause: PauseCause::AuthServiceUnreachable
                }
            ));
            expect_idle(&mut client.transport).await;
        }
        expect_idle(&mut unmatched.transport).await;
        {
            let mut state = state.lock().expect("auth state");
            assert!(
                !state.refused.is_empty(),
                "visibility was refused during the wave"
            );
            for watchers in &state.refused {
                let mut watchers = watchers.clone();
                watchers.sort();
                let mut expected = [
                    connetto_test_harness::ids::user("first"),
                    connetto_test_harness::ids::user("second"),
                ];
                expected.sort();
                assert_eq!(watchers, expected);
            }
            state.down = false;
        }
        for client in [&mut first, &mut second] {
            assert!(matches!(
                next_control(&mut client.transport).await,
                ControlMessage::DeliveryResumed
            ));
            expect_recovered_orders(&mut client.transport, &events).await;
        }
        expect_catchup_end(&mut unmatched.transport, "orders").await;
        expect_idle(&mut unmatched.transport).await;
        leader.close().await;
        first.close().await;
        second.close().await;
        unmatched.close().await;
    })
    .await
    .expect("authorization recovery completed before deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_wave_panic_releases_members_and_waiters_then_restarts() {
    let fixture = acquire_fixture().await;
    let (manager, script, events, _source) = scripted_for(
        &fixture,
        SessionConfig::default(),
        &["leader", "first", "second", "waiting", "fresh"],
    )
    .await;
    arm(&script, &[], true);
    let (arrived, release) = hold_page(&script);
    let mut leader = wave_client(&manager, &script, "leader", cursor_of(&events[0])).await;
    leader.subscribe(QUERY).await;
    page_arrived(&arrived).await;
    let mut first = wave_client(&manager, &script, "first", cursor_of(&events[0])).await;
    first.subscribe(QUERY).await;
    let mut second = wave_client(&manager, &script, "second", cursor_of(&events[0])).await;
    second.subscribe(QUERY).await;
    let (wave_arrived, wave_release) = hold_page(&script);
    release.notify_one();
    page_arrived(&wave_arrived).await;
    let mut waiting = wave_client(&manager, &script, "waiting", cursor_of(&events[0])).await;
    waiting.subscribe(QUERY).await;
    script.lock().expect("script").panic_next_page = true;
    wave_release.notify_one();

    // A worker panic releases every session without unwinding its task.
    let first_result = tokio::time::timeout(WAIT, first.task)
        .await
        .expect("the failed walk released first before the deadline");
    let second_result = tokio::time::timeout(WAIT, second.task)
        .await
        .expect("the failed walk released second before the deadline");
    let waiting_result = tokio::time::timeout(WAIT, waiting.task)
        .await
        .expect("the failed walk released waiting before the deadline");
    for outcome in [first_result, second_result, waiting_result] {
        let result = outcome.expect("no session task panicked");
        assert!(
            matches!(result, Err(SessionError::CatchupFailed(_))),
            "the failed walk releases the session with CatchupFailed"
        );
    }
    for client in [
        &mut first.transport,
        &mut second.transport,
        &mut waiting.transport,
    ] {
        let closed = tokio::time::timeout(WAIT, client.recv()).await;
        assert!(matches!(closed, Ok(Ok(None))), "failed wave sent no patch");
    }
    let mut fresh = wave_client(&manager, &script, "fresh", cursor_of(&events[0])).await;
    fresh.subscribe(QUERY).await;
    let restarted = tokio::time::timeout(WAIT, async {
        expect_recovered_orders(&mut fresh.transport, &events).await;
    })
    .await;
    assert!(
        restarted.is_ok(),
        "a fresh resume walks the log after the panic"
    );
    expect_patches(&mut leader.transport, &events[1..]).await;
    leader.close().await;
    fresh.close().await;
}

/// `client` is told `orders` was truncated and receives its replacement snapshot within [`WAIT`].
async fn expect_truncation_resnapshot(client: &mut WaveClient) {
    let resync = tokio::time::timeout(WAIT, next_control(&mut client.transport)).await;
    let ControlMessage::FullResyncRequired(resync) =
        resync.expect("the resync is not held by the unrelated lookup")
    else {
        panic!("the truncated table demands a replacement");
    };
    assert_eq!(resync.sub_id, "orders");
    assert_eq!(
        resync.reason,
        FullResyncReason::TableTruncated {
            table: "orders".to_owned()
        }
    );
    let replacement = tokio::time::timeout(WAIT, async {
        assert!(matches!(
            next_control(&mut client.transport).await,
            ControlMessage::SnapshotBegin(_)
        ));
        assert!(matches!(
            next_bulk(&mut client.transport).await,
            BulkMessage::SnapshotPatch(_)
        ));
        assert!(matches!(
            next_control(&mut client.transport).await,
            ControlMessage::SnapshotEnd(_)
        ));
    })
    .await;
    assert!(
        replacement.is_ok(),
        "the resnapshot completes while the unrelated lookup stays down"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn truncated_wave_leader_resnapshots_before_an_unrelated_lookup_recovers() {
    let fixture = acquire_fixture().await;
    let state = Arc::new(Mutex::new(AuthState::default()));
    let auth = SelectiveOutage {
        roster: RosterAuth::granting("leader", crate::served_tables(PG_DDL))
            .and("affected")
            .and("gone"),
        state: Arc::clone(&state),
    };
    let ddl = format!("{PG_DDL} {}", PG_DDL.replace("orders", "archived_orders"));
    let (manager, script, events, (mut source, table)) =
        scripted_with_auth(&fixture, SessionConfig::default(), auth, &ddl).await;
    let archived = source.table("archived_orders", &["id"]);
    let marker = source.one(table.delete(&[
        ("id", "2"),
        ("price", "1"),
        ("quantity", "2"),
        ("status", "row"),
    ]));
    let truncate = PgChangeEvent::new(
        ChangeEvent::truncate(vec![Arc::from("orders")], false, false, Lsn::new(1)),
        marker.checkpoint().expect("checkpoint"),
    );
    manager
        .dispatch_event(&truncate)
        .await
        .expect("dispatch truncate");
    let archive = drive(
        &mut source,
        &manager,
        [archived.insert(&[
            ("id", "1"),
            ("price", "1"),
            ("quantity", "3"),
            ("status", "later"),
        ])],
    )
    .await;
    arm(&script, &[], true);
    let (arrived, release) = hold_page(&script);
    let mut leader = wave_client(&manager, &script, "leader", cursor_of(&events[0])).await;
    leader.subscribe(QUERY).await;
    page_arrived(&arrived).await;
    let mut affected = wave_client(&manager, &script, "affected", cursor_of(&events[0])).await;
    affected.subscribe(QUERY).await;
    let mut unrelated = wave_client(&manager, &script, "gone", cursor_of(&events[0])).await;
    unrelated.subscribe("SELECT * FROM archived_orders").await;
    let (wave_arrived, wave_release) = hold_page(&script);
    release.notify_one();
    page_arrived(&wave_arrived).await;
    state.lock().expect("auth state").down = true;
    wave_release.notify_one();
    expect_patches_before_truncate(&mut affected.transport, &events[1..]).await;
    let paused = tokio::time::timeout(WAIT, next_control(&mut unrelated.transport)).await;
    assert!(
        matches!(
            paused.expect("the unrelated member pauses before the deadline"),
            ControlMessage::DeliveryPaused {
                cause: PauseCause::AuthServiceUnreachable
            }
        ),
        "the unrelated member's outage pauses its delivery"
    );
    expect_truncation_resnapshot(&mut affected).await;
    state.lock().expect("auth state").down = false;
    assert!(matches!(
        next_control(&mut unrelated.transport).await,
        ControlMessage::DeliveryResumed
    ));
    expect_patches(&mut unrelated.transport, &archive).await;
    leader.close().await;
    affected.close().await;
    unrelated.close().await;
}

/// Shutdown reaches a session blocked in a catch-up log read, counts it, and
/// tells its client why the connection is closing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_interrupts_a_pending_catchup_read_and_sends_its_fatal_frame() {
    let fixture = acquire_fixture().await;
    tokio::time::timeout(WAIT, async {
        let (manager, script, events, _source) =
            scripted_for(&fixture, SessionConfig::default(), &["closing"]).await;
        arm(&script, &[], true);
        let (arrived, _release) = hold_page(&script);
        let mut closing = wave_client(&manager, &script, "closing", cursor_of(&events[0])).await;
        closing.subscribe(QUERY).await;
        page_arrived(&arrived).await;
        assert_eq!(manager.shutdown().await, 1);
        let ControlMessage::FatalError(fatal) = next_control(&mut closing.transport).await else {
            panic!("shutdown sends a fatal frame");
        };
        assert_eq!(fatal.reason, FatalErrorReason::ServerShuttingDown);
        closing
            .task
            .await
            .expect("shutdown does not panic")
            .expect("shutdown closes the session");
    })
    .await
    .expect("shutdown cannot wait for the blocked log read");
}
