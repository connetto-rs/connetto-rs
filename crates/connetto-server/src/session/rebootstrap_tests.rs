use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use connetto_core::SessionId;
use connetto_core::auth::{AuthContext, CapabilitySubject, Principal, Subject, VerifiedSession};
use connetto_core::messages::{
    AckCredits, AggregateChange, BulkMessage, ColumnType, ControlMessage, FullResyncReason, Ping,
    SUBSCRIPTION_REFUSED, SettlementKind, SqliteValue, Subscribe, SubscriptionShape,
    SubscriptionSpec, Unsubscribe, WriterRef, WritesSettled,
};
use connetto_core::test_support::TestGrantChecker;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_test_harness::fanout::{SHARE_KEY, SHARE_KEY_A, SHARE_KEY_B, paper_resource};
use connetto_test_harness::share_links::ShareFixture;
use connetto_test_harness::{Fixture, pool_for, with_user};
use diesel::ExpressionMethods;
use diesel_async::RunQueryDsl;
use tokio::sync::mpsc;

use super::tests::SessionPolicy;
use super::{Cursor, HeldInput, LivePatch, Outbound, Resume, RowOwner, SessionState, holds_label};
use crate::defaults::ConnettoDefaults;
use crate::{
    AbuseConfig, LoopbackTransport, ManagerBuilder, Materializer, PgReadConnector,
    PgSnapshotSource, RequestGuard, RuntimeWritableCatalog, SessionManager, ThrottleConfig,
    TierLimits, loopback, pg_write_target,
};

const DDL: &str = "CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT, amount BIGINT); \
    ALTER TABLE notes ENABLE ROW LEVEL SECURITY;";
const LABEL: &str = "statistic";
/// The identity whose live patches the manager's policy lets through.
const CALLER: &str = "rebootstrap-caller";
type Manager =
    Arc<SessionManager<PgSnapshotSource, SessionPolicy, ConnettoDefaults, PgReadConnector>>;
type State = SessionState;

diesel::table! {
    notes (id) {
        id -> Integer,
        owner -> Nullable<Text>,
        amount -> Nullable<BigInt>,
    }
}

pub(super) async fn manager(fixture: &Fixture) -> Manager {
    manager_for(fixture, TierLimits::anonymous(), None).await
}

/// A manager whose anonymous callers read under `reads`, and whose policy lets
/// live patches through only to `caller`.
async fn manager_for(
    fixture: &Fixture,
    reads: TierLimits,
    caller: Option<&'static str>,
) -> Manager {
    fixture
        .setup(&[
            DDL,
            "CREATE ROLE rebootstrap_reader LOGIN PASSWORD 'rebootstrap_reader'",
            "GRANT USAGE ON SCHEMA public TO rebootstrap_reader",
            "GRANT SELECT ON notes TO rebootstrap_reader, anon, authenticated",
            "GRANT anon, authenticated TO rebootstrap_reader",
            "CREATE POLICY notes_p ON notes USING \
             (EXISTS (SELECT 1 FROM authz.residual_reader_resources reached \
             WHERE reached.namespace_id = 'a18f0000-0000-4000-8000-000000000000'::uuid AND reached.id::text = notes.owner))",
        ])
        .await;
    let shares = ShareFixture::new(connetto_test_harness::ids::user("share-owner"));
    shares.seed(fixture.admin()).await;
    for (number, token) in [(1, SHARE_KEY_A), (2, SHARE_KEY_B), (3, SHARE_KEY)] {
        let link = serde_json::from_str(token).expect("share link");
        shares.link(fixture.admin(), link).await;
        shares
            .resource(fixture.admin(), paper_resource(number))
            .await;
        shares
            .grant(
                fixture.admin(),
                paper_resource(number),
                link,
                connetto_schema::authz_role::Role::Reader,
            )
            .await;
    }
    {
        let mut connection = fixture.admin().get().await.expect("admin connection");
        diesel::insert_into(notes::table)
            .values(&[
                (
                    notes::id.eq(1),
                    notes::owner.eq(paper_resource(1).to_string()),
                    notes::amount.eq(4_i64),
                ),
                (
                    notes::id.eq(2),
                    notes::owner.eq(paper_resource(1).to_string()),
                    notes::amount.eq(6_i64),
                ),
                (
                    notes::id.eq(3),
                    notes::owner.eq(paper_resource(2).to_string()),
                    notes::amount.eq(30_i64),
                ),
                (
                    notes::id.eq(4),
                    notes::owner.eq(paper_resource(3).to_string()),
                    notes::amount.eq(40_i64),
                ),
            ])
            .execute(&mut connection)
            .await
            .expect("seed shared notes");
    }
    let reader = pool_for(&with_user(
        fixture.admin_url(),
        "rebootstrap_reader",
        "rebootstrap_reader",
    ))
    .await;
    let materializer = Materializer::builder(connetto_test_harness::catalog(DDL))
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(PgReadConnector::with_session_setup(reader.clone()))
        .build()
        .expect("materializer");
    let policy = SessionPolicy::new(materializer.catalog().as_ref(), caller);
    ManagerBuilder::new(
        materializer,
        PgSnapshotSource::new(reader.clone(), connetto_test_harness::catalog(DDL))
            .expect("snapshot source")
            .with_kind_roles(connetto_core::KindRoles::defaults().clone()),
        policy,
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(reader),
        pg_write_target::<ConnettoDefaults>(
            fixture.admin().clone(),
            connetto_test_harness::catalog(DDL),
        )
        .with_kind_roles(connetto_core::KindRoles::defaults().clone()),
    )
    .with_guard(Arc::new(RequestGuard::new(
        ThrottleConfig::default().with_anonymous(reads),
        AbuseConfig::default(),
    )))
    .build()
}

fn state() -> State {
    let (outbound, receiver) = super::outbound_channel(u64::MAX);
    let session_id = SessionId::from_token_hash("rebootstrap-owner");
    let principal =
        Principal::unidentified(session_id).with_capabilities([CapabilitySubject::new(
            serde_json::from_str(SHARE_KEY_A).expect("share link"),
        )]);
    SessionState {
        credits: 64,
        pending: VecDeque::new(),
        input: HeldInput::default(),
        outbound_rx: receiver,
        held_outbound: VecDeque::new(),
        subs: HashMap::new(),
        paging: VecDeque::new(),
        reader_reservation: crate::reserve::ReaderReservation::default(),
        missed: Vec::new(),
        computed_subs: HashMap::new(),
        outbound,
        principal: Arc::new(principal),
        pending_header: None,
        deferred: BTreeMap::new(),
        session_id,
        connection_num: 0,
        resume_expires_at: std::time::SystemTime::now() + Duration::from_hours(24),
        foreground: false,
        foreground_mark: uuid::Uuid::new_v4(),
        presence_renewal: None,
        writer: None,
        bind_nonce: [0; 32],
        indeterminate: None,
        resume: Resume::Fresh,
        resume_cursors: HashMap::new(),
        resume_read_budget: Duration::from_secs(10),
        cursor_subjects: None,
        completed_memberships: BTreeSet::new(),
        schema_major: None,
        key_expiry: BTreeMap::new(),
        token_expiry: BTreeMap::new(),
        closing: false,
        enrol_challenge: None,
        courier: None,
        notices: HashMap::new(),
        durable_calls: None,
    }
}

/// `state` identified as [`CALLER`].
fn identified(mut state: State) -> State {
    let mut principal = (*state.principal).clone();
    principal
        .accept(Subject::Identity(VerifiedSession {
            context: Some(AuthContext::new(connetto_test_harness::ids::user(CALLER))),
            acting_app: None,
            session_id: state.session_id,
            bot_list: None,
            verified_email: None,
        }))
        .expect("one identity");
    state.principal = Arc::new(principal);
    state
}

/// The next job queued on the session's outbound channel.
async fn next_job(state: &mut State) -> Outbound {
    tokio::time::timeout(Duration::from_secs(10), state.outbound_rx.recv())
        .await
        .expect("a queued job")
        .expect("the queue stays open")
}

async fn next_control(client: &mut LoopbackTransport) -> ControlMessage {
    let frame = tokio::time::timeout(Duration::from_secs(10), client.recv())
        .await
        .expect("a response within ten seconds")
        .expect("receive response")
        .expect("the session stays open");
    let IncomingFrame::Control(control) = frame else {
        panic!("expected control response, got {frame:?}");
    };
    control
}

async fn subscribe(
    manager: &Manager,
    server: &mut LoopbackTransport,
    state: &mut State,
    sql: &str,
) {
    declare(manager, server, state, SubscriptionSpec::new(sql)).await;
}

async fn subscribe_scalar(
    manager: &Manager,
    server: &mut LoopbackTransport,
    state: &mut State,
    sql: &str,
) {
    let spec = SubscriptionSpec::new(sql).with_shape(SubscriptionShape::Scalar);
    declare(manager, server, state, spec).await;
}

async fn declare(
    manager: &Manager,
    server: &mut LoopbackTransport,
    state: &mut State,
    spec: SubscriptionSpec,
) {
    manager
        .handle_control(
            server,
            ControlMessage::Subscribe(Subscribe {
                snapshot_complete: true,
                sub_id: LABEL.to_owned(),
                spec,
            }),
            state,
        )
        .await
        .expect("subscribe");
}

/// Read the statistic's column declaration. A per-viewer statistic is
/// answered by a re-read, which subql leaves untyped, so its one output is
/// declared `ANY`.
async fn columns(client: &mut LoopbackTransport) {
    let ControlMessage::AggregateColumns(columns) = next_control(client).await else {
        panic!("expected aggregate columns");
    };
    assert_eq!(columns.sub_id, LABEL);
    assert_eq!(columns.columns, vec![ColumnType::Any]);
}

async fn answer(client: &mut LoopbackTransport, expected: SqliteValue) {
    let ControlMessage::AggregateUpdate(answer) = next_control(client).await else {
        panic!("expected aggregate answer");
    };
    assert_eq!(answer.sub_id, LABEL);
    let AggregateChange::Replace { rows } = answer.change else {
        panic!("expected scalar replacement");
    };
    assert_eq!(rows, vec![vec![expected]]);
}

async fn swap(manager: &Manager, state: &mut State, key: &str) {
    let next = state.principal.with_capabilities([CapabilitySubject::new(
        serde_json::from_str(key).expect("share link"),
    )]);
    let reached = manager.reached_by_keys(state);
    manager.swap_keys(state, next, reached, None).await;
}

async fn queued(receiver: &mut mpsc::UnboundedReceiver<Outbound>) -> Outbound {
    let job = tokio::time::timeout(Duration::from_secs(10), receiver.recv())
        .await
        .expect("a queued re-bootstrap")
        .expect("the queue stays open");
    assert!(matches!(job, Outbound::Rebootstrap { .. }));
    job
}

async fn unsubscribe(manager: &Manager, server: &mut LoopbackTransport, state: &mut State) {
    manager
        .handle_control(
            server,
            ControlMessage::Unsubscribe(Unsubscribe {
                sub_id: LABEL.to_owned(),
            }),
            state,
        )
        .await
        .expect("unsubscribe");
}

async fn assert_no_job_output(
    manager: &Manager,
    server: &mut LoopbackTransport,
    client: &mut LoopbackTransport,
    state: &mut State,
    job: Outbound,
) {
    assert!(
        manager
            .handle_outbound(server, job, state)
            .await
            .expect("handle queued job")
    );
    manager
        .handle_control(server, ControlMessage::Ping(Ping { nonce: 301 }), state)
        .await
        .expect("fence handled job");
    let ControlMessage::Pong(pong) = next_control(client).await else {
        panic!("a cancelled job cannot send another answer");
    };
    assert_eq!(pong.nonce, 301);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_rebootstrap_cannot_resurrect_an_unsubscribed_label() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe_scalar(
        &manager,
        &mut server,
        &mut state,
        "SELECT COUNT(*) FROM notes",
    )
    .await;
    columns(&mut client).await;
    answer(&mut client, SqliteValue::Integer(2)).await;
    swap(&manager, &mut state, SHARE_KEY_B).await;
    let job = queued(&mut state.outbound_rx).await;
    unsubscribe(&manager, &mut server, &mut state).await;
    assert_no_job_output(&manager, &mut server, &mut client, &mut state, job).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_rebootstrap_cannot_replace_a_new_subscription_using_the_label() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe_scalar(
        &manager,
        &mut server,
        &mut state,
        "SELECT COUNT(*) FROM notes",
    )
    .await;
    columns(&mut client).await;
    answer(&mut client, SqliteValue::Integer(2)).await;
    swap(&manager, &mut state, SHARE_KEY_B).await;
    let job = queued(&mut state.outbound_rx).await;
    unsubscribe(&manager, &mut server, &mut state).await;
    subscribe_scalar(
        &manager,
        &mut server,
        &mut state,
        "SELECT SUM(amount) FROM notes",
    )
    .await;
    columns(&mut client).await;
    answer(&mut client, SqliteValue::Text("30".to_owned())).await;
    assert_no_job_output(&manager, &mut server, &mut client, &mut state, job).await;
    swap(&manager, &mut state, SHARE_KEY).await;
    let job = queued(&mut state.outbound_rx).await;
    assert!(
        manager
            .handle_outbound(&mut server, job, &mut state)
            .await
            .expect("replace statistic")
    );
    assert!(matches!(
        next_control(&mut client).await,
        ControlMessage::FullResyncRequired(_)
    ));
    columns(&mut client).await;
    answer(&mut client, SqliteValue::Text("40".to_owned())).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_key_changes_replace_a_pending_statistic_once_under_the_current_keys() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe_scalar(
        &manager,
        &mut server,
        &mut state,
        "SELECT SUM(amount) FROM notes",
    )
    .await;
    columns(&mut client).await;
    answer(&mut client, SqliteValue::Text("10".to_owned())).await;
    swap(&manager, &mut state, SHARE_KEY_B).await;
    let first = queued(&mut state.outbound_rx).await;
    swap(&manager, &mut state, SHARE_KEY).await;
    assert!(
        manager
            .handle_outbound(&mut server, first, &mut state)
            .await
            .expect("replace statistic")
    );
    let ControlMessage::FullResyncRequired(notice) = next_control(&mut client).await else {
        panic!("replacement must invalidate the old answer");
    };
    columns(&mut client).await;
    assert_eq!(notice.sub_id, LABEL);
    assert_eq!(notice.reason, FullResyncReason::AuthorizationChange);
    answer(&mut client, SqliteValue::Text("40".to_owned())).await;
    while let Ok(job) = state.outbound_rx.try_recv() {
        assert_no_job_output(&manager, &mut server, &mut client, &mut state, job).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_rebootstrap_releases_its_label_for_a_new_subscription() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe_scalar(
        &manager,
        &mut server,
        &mut state,
        "SELECT COUNT(*) FROM notes",
    )
    .await;
    columns(&mut client).await;
    answer(&mut client, SqliteValue::Integer(2)).await;
    swap(&manager, &mut state, SHARE_KEY_B).await;
    let job = queued(&mut state.outbound_rx).await;
    fixture
        .exec("REVOKE SELECT ON notes FROM rebootstrap_reader, anon, authenticated")
        .await;
    assert!(
        manager
            .handle_outbound(&mut server, job, &mut state)
            .await
            .expect("refuse failed replacement")
    );
    let ControlMessage::NonFatalError(refusal) = next_control(&mut client).await else {
        panic!("an unavailable replacement must be refused");
    };
    assert_eq!(refusal.related_to.as_deref(), Some(LABEL));
    assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);
    fixture
        .exec("GRANT SELECT ON notes TO rebootstrap_reader, anon, authenticated")
        .await;
    subscribe_scalar(
        &manager,
        &mut server,
        &mut state,
        "SELECT SUM(amount) FROM notes",
    )
    .await;
    columns(&mut client).await;
    answer(&mut client, SqliteValue::Text("30".to_owned())).await;
}

async fn row_snapshot(client: &mut LoopbackTransport) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let frame = client
                .recv()
                .await
                .expect("snapshot frame")
                .expect("open connection");
            if let IncomingFrame::Control(ControlMessage::SnapshotEnd(end)) = frame {
                assert_eq!(end.sub_id, LABEL);
                break;
            }
        }
    })
    .await
    .expect("row snapshot completes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reserved_row_resend_cannot_replace_a_new_subscription_using_the_label() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe(&manager, &mut server, &mut state, "SELECT * FROM notes").await;
    row_snapshot(&mut client).await;
    let row = &state.subs[LABEL];
    let job = Outbound::Resnapshot {
        sub_id: LABEL.to_owned(),
        owner: (row.reg.consumer_id, row.reg.sub_id),
        reason: FullResyncReason::AuthorizationChange,
        permit: Some(crate::reserve::ReaderPermit::none()),
    };
    unsubscribe(&manager, &mut server, &mut state).await;
    subscribe(
        &manager,
        &mut server,
        &mut state,
        "SELECT * FROM notes WHERE id = 1",
    )
    .await;
    row_snapshot(&mut client).await;
    assert_no_job_output(&manager, &mut server, &mut client, &mut state, job).await;
}

/// A key change queues the resend of a row subscription reading the subject
/// set, and that resend cannot replace a later subscription given its label.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_row_resend_cannot_replace_a_new_subscription_using_the_label() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe(&manager, &mut server, &mut state, "SELECT * FROM notes").await;
    row_snapshot(&mut client).await;
    swap(&manager, &mut state, SHARE_KEY_B).await;
    let job = tokio::time::timeout(Duration::from_secs(10), state.outbound_rx.recv())
        .await
        .expect("a queued resend")
        .expect("the queue stays open");
    assert!(matches!(job, Outbound::Resnapshot { .. }));
    unsubscribe(&manager, &mut server, &mut state).await;
    subscribe(
        &manager,
        &mut server,
        &mut state,
        "SELECT * FROM notes WHERE id = 3",
    )
    .await;
    row_snapshot(&mut client).await;
    assert_no_job_output(&manager, &mut server, &mut client, &mut state, job).await;
}

/// Acknowledge each page of the row read labelled [`LABEL`] until it ends.
async fn paged_row_snapshot(
    manager: &Manager,
    server: &mut LoopbackTransport,
    client: &mut LoopbackTransport,
    state: &mut State,
) {
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(10), client.recv())
            .await
            .expect("a page within ten seconds")
            .expect("page frame")
            .expect("open connection");
        match frame {
            IncomingFrame::Bulk(BulkMessage::SnapshotPatch(page)) => {
                assert_eq!(page.sub_id, LABEL);
                manager
                    .handle_control(
                        server,
                        ControlMessage::AckCredits(AckCredits { credits: 1 }),
                        state,
                    )
                    .await
                    .expect("acknowledge page");
            }
            IncomingFrame::Control(ControlMessage::SnapshotEnd(end)) => {
                assert_eq!(end.sub_id, LABEL);
                return;
            }
            _ => {}
        }
    }
}

/// A read still arriving in pages when the access rules change is registered
/// again under the new rules and replaced once it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_initial_read_ending_under_changed_rules_is_replaced() {
    let fixture = Fixture::acquire().await;
    let manager = manager_for(&fixture, TierLimits::anonymous().with_page_bytes(1), None).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe(&manager, &mut server, &mut state, "SELECT * FROM notes").await;
    assert!(
        !state.paging.is_empty(),
        "the read is still arriving in pages"
    );
    let rules = connetto_test_harness::catalog(DDL);
    manager.materializer.lock().await.follow_access_rules(rules);
    paged_row_snapshot(&manager, &mut server, &mut client, &mut state).await;
    let job = tokio::time::timeout(Duration::from_secs(10), state.outbound_rx.recv())
        .await
        .expect("a queued replacement")
        .expect("the queue stays open");
    assert!(matches!(job, Outbound::RulesSnapshot { .. }));
    let retired = state.subs[LABEL].reg.sub_id;
    assert!(
        manager
            .handle_outbound(&mut server, job, &mut state)
            .await
            .expect("replace the read")
    );
    let ControlMessage::FullResyncRequired(notice) = next_control(&mut client).await else {
        panic!("the replacement must invalidate the read");
    };
    assert_eq!(notice.sub_id, LABEL);
    assert_eq!(notice.reason, FullResyncReason::AuthorizationChange);
    assert_ne!(state.subs[LABEL].reg.sub_id, retired);
    paged_row_snapshot(&manager, &mut server, &mut client, &mut state).await;
}

/// The registration currently holding [`LABEL`].
fn label_owner(state: &State) -> RowOwner {
    let row = &state.subs[LABEL];
    (row.reg.consumer_id, row.reg.sub_id)
}

/// A refusal queued for an earlier subscription cannot end a later one given
/// its label.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_refusal_cannot_end_a_new_subscription_using_the_label() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe(&manager, &mut server, &mut state, "SELECT * FROM notes").await;
    row_snapshot(&mut client).await;
    let job = Outbound::Refuse {
        sub_id: LABEL.to_owned(),
        owner: label_owner(&state),
        refusal: SUBSCRIPTION_REFUSED.into(),
    };
    unsubscribe(&manager, &mut server, &mut state).await;
    subscribe(
        &manager,
        &mut server,
        &mut state,
        "SELECT * FROM notes WHERE id = 1",
    )
    .await;
    row_snapshot(&mut client).await;
    let current = label_owner(&state);
    assert_no_job_output(&manager, &mut server, &mut client, &mut state, job).await;
    assert!(holds_label(&state, LABEL, current));
}

/// The rules resend a read ending under changed rules queues cannot replace a
/// later subscription given its label.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_rules_resend_cannot_replace_a_new_subscription_using_the_label() {
    let fixture = Fixture::acquire().await;
    let manager = manager_for(&fixture, TierLimits::anonymous().with_page_bytes(1), None).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe(&manager, &mut server, &mut state, "SELECT * FROM notes").await;
    assert!(
        !state.paging.is_empty(),
        "the read is still arriving in pages"
    );
    let rules = connetto_test_harness::catalog(DDL);
    manager.materializer.lock().await.follow_access_rules(rules);
    paged_row_snapshot(&manager, &mut server, &mut client, &mut state).await;
    let job = tokio::time::timeout(Duration::from_secs(10), state.outbound_rx.recv())
        .await
        .expect("a queued replacement")
        .expect("the queue stays open");
    assert!(matches!(job, Outbound::RulesSnapshot { .. }));
    unsubscribe(&manager, &mut server, &mut state).await;
    subscribe(
        &manager,
        &mut server,
        &mut state,
        "SELECT * FROM notes WHERE id = 1",
    )
    .await;
    paged_row_snapshot(&manager, &mut server, &mut client, &mut state).await;
    let current = label_owner(&state);
    assert_no_job_output(&manager, &mut server, &mut client, &mut state, job).await;
    assert!(holds_label(&state, LABEL, current));
}

/// An answer queued for an earlier statistic cannot reach a later one given
/// its label.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_answer_cannot_reach_a_new_statistic_using_the_label() {
    let fixture = Fixture::acquire().await;
    let manager = manager_for(&fixture, TierLimits::anonymous(), Some(CALLER)).await;
    let mut state = identified(state());
    let (mut server, mut client) = loopback();
    subscribe_scalar(
        &manager,
        &mut server,
        &mut state,
        "SELECT COUNT(*) FROM notes",
    )
    .await;
    columns(&mut client).await;
    answer(&mut client, SqliteValue::Integer(2)).await;
    {
        let mut connection = fixture.admin().get().await.expect("admin connection");
        diesel::insert_into(notes::table)
            .values((
                notes::id.eq(5),
                notes::owner.eq(paper_resource(1).to_string()),
                notes::amount.eq(50_i64),
            ))
            .execute(&mut connection)
            .await
            .expect("insert note");
    }
    let owner = paper_resource(1).to_string();
    let mut feed = connetto_test_harness::change_feed::ChangeFeed::default();
    let notes = feed.table("notes", &["id"]);
    manager
        .dispatch_event(&feed.one(notes.insert(&[
            ("id", "5"),
            ("owner", owner.as_str()),
            ("amount", "50"),
        ])))
        .await
        .expect("dispatch change");
    let job = next_job(&mut state).await;
    assert!(matches!(job, Outbound::Aggregate { .. }));
    unsubscribe(&manager, &mut server, &mut state).await;
    subscribe_scalar(
        &manager,
        &mut server,
        &mut state,
        "SELECT SUM(amount) FROM notes",
    )
    .await;
    columns(&mut client).await;
    answer(&mut client, SqliteValue::Text("60".to_owned())).await;
    assert_no_job_output(&manager, &mut server, &mut client, &mut state, job).await;
}

/// A membership move's patch queued for an earlier subscription cannot reach a
/// later one given its label.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_move_cannot_reach_a_new_subscription_using_the_label() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe(&manager, &mut server, &mut state, "SELECT * FROM notes").await;
    row_snapshot(&mut client).await;
    let job = Outbound::SnapshotLive {
        patch: LivePatch::new(LABEL.to_owned(), Cursor::new(Vec::new()), vec![1]),
        owner: label_owner(&state),
    };
    unsubscribe(&manager, &mut server, &mut state).await;
    subscribe(
        &manager,
        &mut server,
        &mut state,
        "SELECT * FROM notes WHERE id = 1",
    )
    .await;
    row_snapshot(&mut client).await;
    assert_no_job_output(&manager, &mut server, &mut client, &mut state, job).await;
}

/// The end of a membership drops the rows still queued for it, so none
/// reaches the client behind the frame that made it release them, and leaves
/// every other subscription's rows queued.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_membership_leaves_no_rows_queued_behind_its_end() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe(&manager, &mut server, &mut state, "SELECT * FROM notes").await;
    row_snapshot(&mut client).await;
    let membership = super::membership_label("notes");
    let row = state.subs.remove(LABEL).expect("the subscription is held");
    state.subs.insert(membership.clone(), row);
    for label in [membership.as_str(), "other"] {
        state
            .pending
            .push_back(super::Deliverable::Rows(BulkMessage::LivePatch(
                LivePatch::new(label.to_owned(), Cursor::new(Vec::new()), vec![1]),
            )));
    }
    manager
        .handle_control(
            &mut server,
            ControlMessage::Unsubscribe(Unsubscribe {
                sub_id: membership.clone(),
            }),
            &mut state,
        )
        .await
        .expect("unsubscribe");
    let ControlMessage::MembershipClosed(closed) = next_control(&mut client).await else {
        panic!("the client is told the membership ended");
    };
    assert_eq!(closed.sub_id, membership);
    let queued: Vec<_> = state
        .pending
        .iter()
        .map(super::Deliverable::sub_id)
        .collect();
    assert_eq!(queued, [Some("other")]);
}

/// A membership leaves the session even when its client is gone, and the
/// frame that cannot be sent is reported, whether an unsubscribe or a refusal
/// ended it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_membership_ends_in_the_session_when_its_client_is_gone() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let membership = super::membership_label("notes");
    for refused in [false, true] {
        let (mut server, mut client) = loopback();
        subscribe(&manager, &mut server, &mut state, "SELECT * FROM notes").await;
        row_snapshot(&mut client).await;
        let row = state.subs.remove(LABEL).expect("the subscription is held");
        state.subs.insert(membership.clone(), row);
        drop(client);
        let ended = if refused {
            manager
                .refuse_subscription(&mut server, &mut state, &membership, SUBSCRIPTION_REFUSED)
                .await
        } else {
            let unsubscribe = ControlMessage::Unsubscribe(Unsubscribe {
                sub_id: membership.clone(),
            });
            manager
                .handle_control(&mut server, unsubscribe, &mut state)
                .await
        };
        assert!(
            matches!(ended, Err(super::SessionError::Transport(_))),
            "got {ended:?}"
        );
        assert!(state.subs.is_empty());
    }
}

/// A refusal queued for an earlier statistic cannot end a later one given its
/// label.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_queued_refusal_cannot_end_a_new_statistic_using_the_label() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe_scalar(
        &manager,
        &mut server,
        &mut state,
        "SELECT COUNT(*) FROM notes",
    )
    .await;
    columns(&mut client).await;
    answer(&mut client, SqliteValue::Integer(2)).await;
    let job = Outbound::RefuseComputed {
        sub_id: LABEL.to_owned(),
        owner: state.computed_subs[LABEL].id,
        detail: SUBSCRIPTION_REFUSED,
    };
    unsubscribe(&manager, &mut server, &mut state).await;
    subscribe_scalar(
        &manager,
        &mut server,
        &mut state,
        "SELECT COUNT(*) FROM notes",
    )
    .await;
    columns(&mut client).await;
    answer(&mut client, SqliteValue::Integer(2)).await;
    assert_no_job_output(&manager, &mut server, &mut client, &mut state, job).await;
}

/// A live patch queued for an earlier subscription still hands the client the
/// writes-settled marker it carries once a later subscription holds the label.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stale_live_patch_still_settles_its_writes() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, mut client) = loopback();
    subscribe(&manager, &mut server, &mut state, "SELECT * FROM notes").await;
    row_snapshot(&mut client).await;
    let marker = WritesSettled {
        writer: WriterRef::Number(17),
        through_seq: 9,
        kind: SettlementKind::Ahead,
    };
    let job = Outbound::Live {
        patch: LivePatch::new(LABEL.to_owned(), Cursor::new(Vec::new()), vec![1]),
        marker: Some(marker.clone()),
        owner: label_owner(&state),
    };
    unsubscribe(&manager, &mut server, &mut state).await;
    subscribe(
        &manager,
        &mut server,
        &mut state,
        "SELECT * FROM notes WHERE id = 1",
    )
    .await;
    row_snapshot(&mut client).await;
    assert!(
        manager
            .handle_outbound(&mut server, job, &mut state)
            .await
            .expect("handle queued job")
    );
    assert_eq!(
        next_control(&mut client).await,
        ControlMessage::WritesSettled(marker)
    );
    manager
        .handle_control(
            &mut server,
            ControlMessage::Ping(Ping { nonce: 302 }),
            &mut state,
        )
        .await
        .expect("fence handled job");
    let ControlMessage::Pong(pong) = next_control(&mut client).await else {
        panic!("the stale patch cannot reach the client");
    };
    assert_eq!(pong.nonce, 302);
}

#[tokio::test]
async fn a_repeated_row_subscription_leaves_no_route_behind() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let mut state = state();
    let (mut server, _client) = loopback();
    for query in [
        "SELECT * FROM notes",
        "SELECT * FROM notes",
        "SELECT * FROM notes WHERE id = 1",
    ] {
        subscribe(&manager, &mut server, &mut state, query).await;
        assert_eq!(manager.routes.lock().await.len(), 1);
    }
    manager.unsubscribe_all(state).await;
    assert_eq!(manager.routes.lock().await.len(), 0);
}
