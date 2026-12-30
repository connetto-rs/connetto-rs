use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use connetto_core::PROTOCOL_VERSION;
use connetto_core::auth::ShareLinkKey;
use connetto_core::messages::{
    AckCredits, AggregateChange, BulkMessage, ControlMessage, FullResyncReason, Grant, Handshake,
    Ping, SUBSCRIPTION_REFUSED, SqliteValue, Subscribe, SubscriptionSpec,
};
use connetto_core::test_support::TestGrantChecker;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_server::{
    AbuseConfig, ConnettoReadSetup, LoopbackTransport, ManagerBuilder, Materializer,
    PgReadConnector, PgSnapshotSource, ReadBudget, RequestGuard, RuntimeWritableCatalog,
    SessionManager, ThrottleConfig, TierLimits, loopback, pg_write_target,
};
use connetto_test_harness::fanout::caller_mapping;
use connetto_test_harness::share_links::{ShareFixture, revoke_grants};
use connetto_test_harness::{ConnettoDefaults, Fixture};
use diesel::ExpressionMethods as _;
use diesel_async::RunQueryDsl as _;
use pg_walstream::{ChangeEvent, ColumnValue, Lsn, RowData};
use sqlite_diff_rs::{ParsedDiffSet, PatchsetOp, Value};
use subql::backend::Value as PgValue;
use subql::reexec::{AsyncConnector as _, ReadQuery};
use subql::{PgChangeEvent, PgCommitPosition, PgLsn, PgXid};
use tracing::instrument::WithSubscriber as _;

use super::share_key_clock::ExpiryClock;
use crate::share_link_fixture::{FIRST, SECOND, grant_event, link, resource};

const DDL: &str = "CREATE TABLE items (id INT PRIMARY KEY, resource_namespace_id UUID NOT NULL, \
    resource_id UUID NOT NULL, label TEXT);";
const POLICIES: &str = "ALTER TABLE items ENABLE ROW LEVEL SECURITY; \
    CREATE POLICY items_p ON items USING (EXISTS \
    (SELECT 1 FROM resources WHERE resources.namespace_id = items.resource_namespace_id \
    AND resources.id = items.resource_id));";
const PUBLICATION: &str = "share_key_terms_pub";
const LABEL: &str = "member-items";
const PG_QUERY: &str = "SELECT id FROM items WHERE (resource_namespace_id, resource_id) IN \
    (SELECT resource_namespace_id, resource_id FROM grants \
    WHERE (grantee_namespace_id, grantee_id) IN \
    (SELECT link.namespace_id, link.id \
    FROM jsonb_to_recordset(current_setting('app.link_ids', true)::jsonb) \
    AS link(namespace_id UUID, id UUID)))";
fn query() -> String {
    let reach = connetto_server::subject_set_reach(
        "current_link_ids",
        "grantee_namespace_id",
        "grantee_id",
    );
    format!(
        "SELECT * FROM items WHERE (resource_namespace_id, resource_id) IN \
         (SELECT resource_namespace_id, resource_id FROM grants WHERE {reach})"
    )
}

diesel::table! {
    /// Items backed by core resources.
    items (id) {
        /// The item identity.
        id -> Int4,
        /// The namespace of the backing resource.
        resource_namespace_id -> rosetta_uuid::diesel_impls::Uuid,
        /// The backing resource identity.
        resource_id -> rosetta_uuid::diesel_impls::Uuid,
        /// The item label.
        label -> Text,
    }
}

type Manager = Arc<
    SessionManager<
        PgSnapshotSource,
        connetto_server::Authorization,
        ConnettoDefaults,
        PgReadConnector,
    >,
>;

/// The namespace every fixture resource lives in.
fn resource_namespace() -> rosetta_uuid::Uuid {
    ShareFixture::new(connetto_test_harness::ids::user("alice")).namespace_id
}

async fn insert_item(fixture: &Fixture, identifier: i32, resource_number: u128, label: &str) {
    let mut connection = fixture.admin().get().await.expect("fixture connection");
    diesel::insert_into(items::table)
        .values((
            items::id.eq(identifier),
            items::resource_namespace_id.eq(resource_namespace()),
            items::resource_id.eq(resource(resource_number)),
            items::label.eq(label),
        ))
        .execute(&mut connection)
        .await
        .expect("insert item");
}

async fn read_reach(
    fixture: &Fixture,
    query: &str,
    links: &[ShareLinkKey],
    anonymous: bool,
) -> Vec<i64> {
    let links = serde_json::to_string(links).expect("link objects serialize");
    let mut statements = vec![
        format!("SELECT set_config('app.link_ids', '{links}', true)"),
        "SELECT set_config('app.bot_list', '*', true)".to_owned(),
    ];
    if anonymous {
        statements.push("SET LOCAL ROLE anon".to_owned());
    }
    let setup =
        ConnettoReadSetup::of(ReadBudget::new(Duration::from_secs(5))).with_statements(statements);
    let page = PgReadConnector::with_session_setup(fixture.admin().clone())
        .read_page(&ReadQuery::without_binds(query), 64 * 1024, &setup)
        .await
        .expect("the translated query reads the bound link objects");
    assert!(!page.value.more);
    let mut identifiers: Vec<_> = page
        .value
        .rows
        .iter()
        .map(|row| match row.first() {
            Some(PgValue::Int(identifier)) => *identifier,
            other => panic!("expected an item identity, got {other:?}"),
        })
        .collect();
    identifiers.sort_unstable();
    identifiers
}

async fn manager(fixture: &Fixture, clock: &ExpiryClock) -> Manager {
    manager_reading(fixture, clock, TierLimits::anonymous()).await
}

async fn manager_reading(fixture: &Fixture, clock: &ExpiryClock, reads: TierLimits) -> Manager {
    crate::share_link_fixture::seed(fixture).await;
    fixture
        .setup(&[
            DDL,
            POLICIES,
            "CREATE PUBLICATION share_key_terms_pub FOR ALL TABLES",
        ])
        .await;
    insert_item(fixture, 11, 1, "expires").await;
    insert_item(fixture, 22, 2, "retained").await;
    fixture
        .setup_roles(connetto_test_harness::FIXTURE_ROLES)
        .await;
    let documents = connetto_translate::Documents::new(
        DDL,
        POLICIES,
        connetto_test_harness::FIXTURE_ROLES,
        connetto_test_harness::FIXTURE_READER,
    );
    let rules = connetto_test_harness::document_rules::<ConnettoDefaults>(documents)
        .expect("membership rules");
    let catalog = connetto_server::schema::catalog::<ConnettoDefaults>(documents).expect("catalog");
    let watchers = connetto_server::WatcherContext::new(
        rules.catalog_arc().as_ref(),
        connetto_core::KindRoles::default(),
        connetto_core::auth::UnsetSettings::default(),
    );
    let authorization = connetto_server::Authorization::new(&rules, fixture.admin().clone())
        .expect("authorization");
    let materializer = Materializer::builder(connetto_test_harness::catalog(&catalog))
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(PgReadConnector::with_session_setup(fixture.admin().clone()))
        .with_deployment(rules.deployment().clone())
        .with_policy_reach(Arc::new(authorization.clone()))
        .with_caller(caller_mapping())
        .build()
        .expect("materializer");
    assert_eq!(
        read_reach(fixture, PG_QUERY, &[link(1), link(2)], true).await,
        [11, 22]
    );
    assert_eq!(read_reach(fixture, PG_QUERY, &[link(2)], true).await, [22]);
    assert_eq!(
        read_reach(fixture, PG_QUERY, &[], true).await,
        [] as [i64; 0]
    );
    let crossed = [
        ShareLinkKey {
            namespace_id: link(1).namespace_id,
            id: resource(1),
        },
        ShareLinkKey {
            namespace_id: resource(1),
            id: link(1).id,
        },
    ];
    assert!(
        read_reach(fixture, PG_QUERY, &crossed, false)
            .await
            .is_empty(),
        "separate objects cannot contribute half of a matching link"
    );
    ManagerBuilder::new(
        materializer,
        PgSnapshotSource::new(
            fixture.admin().clone(),
            connetto_test_harness::catalog(&catalog),
        )
        .expect("snapshot source")
        .with_kind_roles(connetto_core::KindRoles::default())
        .with_publication(PUBLICATION),
        authorization,
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(fixture.admin().clone()),
        pg_write_target::<ConnettoDefaults>(
            fixture.admin().clone(),
            connetto_test_harness::catalog(DDL),
        )
        .with_kind_roles(connetto_core::KindRoles::default()),
    )
    .with_watchers(watchers)
    .with_session(clock.session_config())
    .with_guard(Arc::new(RequestGuard::new(
        ThrottleConfig::default().with_anonymous(reads),
        AbuseConfig::default(),
    )))
    .build()
}

async fn next_frame(client: &mut LoopbackTransport) -> IncomingFrame {
    tokio::time::timeout(Duration::from_secs(15), client.recv())
        .await
        .expect("frame deadline")
        .expect("receive frame")
        .expect("open session")
}

async fn connect(manager: &Manager, clock: &ExpiryClock) -> LoopbackTransport {
    let (server, mut client) = loopback();
    let manager = Arc::clone(manager);
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_test_writer()
        .finish();
    tokio::spawn(async move { manager.serve(server).await }.with_subscriber(subscriber));
    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "key-terms")
                .with_grants([Grant::new(clock.grant(FIRST)), Grant::new(SECOND)]),
        ))
        .await
        .expect("send handshake");
    assert!(matches!(
        next_frame(&mut client).await,
        IncomingFrame::Control(ControlMessage::Challenge(_))
    ));
    assert!(matches!(
        next_frame(&mut client).await,
        IncomingFrame::Control(ControlMessage::HandshakeAck(_))
    ));
    client
}

async fn subscribe(client: &mut LoopbackTransport, label: &str, query: &str) {
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: label.to_owned(),
            spec: SubscriptionSpec::new(query),
        }))
        .await
        .expect("subscribe");
}

#[derive(Default)]
struct Answer {
    identifiers: BTreeSet<i64>,
    computed_keys: BTreeMap<Vec<u8>, i64>,
    links_dropped: bool,
}

impl Answer {
    fn ids(&self) -> Vec<i64> {
        self.identifiers.iter().copied().collect()
    }

    fn apply(&mut self, frame: &IncomingFrame, label: &str) -> bool {
        match frame {
            IncomingFrame::Control(ControlMessage::ShareKeysDropped { .. }) => {
                self.links_dropped = true;
            }
            IncomingFrame::Control(ControlMessage::AggregateColumns(columns))
                if columns.sub_id == label =>
            {
                assert_eq!(columns.columns.len(), 3);
            }
            IncomingFrame::Control(ControlMessage::AggregateUpdate(update))
                if update.sub_id == label =>
            {
                match &update.change {
                    AggregateChange::Replace { rows } => {
                        self.identifiers.clear();
                        self.computed_keys.clear();
                        for row in rows {
                            assert!(self.identifiers.insert(computed_id(row)));
                        }
                    }
                    AggregateChange::Upsert { key, row } => {
                        let identifier = computed_id(row);
                        if let Some(previous) = self.computed_keys.insert(key.clone(), identifier) {
                            self.identifiers.remove(&previous);
                        }
                        self.identifiers.insert(identifier);
                    }
                    AggregateChange::Remove { key } => {
                        let identifier =
                            self.computed_keys.remove(key).expect("known computed row");
                        assert!(self.identifiers.remove(&identifier));
                    }
                }
                return true;
            }
            IncomingFrame::Control(ControlMessage::FullResyncRequired(notice))
                if notice.sub_id == label =>
            {
                assert_eq!(notice.reason, FullResyncReason::AuthorizationChange);
                self.identifiers.clear();
                self.computed_keys.clear();
            }
            IncomingFrame::Bulk(BulkMessage::SnapshotPatch(patch)) if patch.sub_id == label => {
                self.patch(&patch.patchset_zstd);
            }
            IncomingFrame::Bulk(BulkMessage::LivePatch(patch)) if patch.sub_id == label => {
                self.patch(&patch.patchset_zstd);
                return true;
            }
            IncomingFrame::Control(ControlMessage::SnapshotEnd(end)) if end.sub_id == label => {
                return true;
            }
            IncomingFrame::Control(ControlMessage::NonFatalError(refusal)) => {
                panic!("{refusal:?}");
            }
            _ => {}
        }
        false
    }

    fn patch(&mut self, bytes: &[u8]) {
        let bytes = zstd::decode_all(bytes).expect("decompress patch");
        if bytes.is_empty() {
            return;
        }
        let ParsedDiffSet::Patchset(patch) = ParsedDiffSet::parse(&bytes).expect("patch") else {
            panic!("expected patchset");
        };
        for operation in patch.iter() {
            let (values, delete) = match operation {
                PatchsetOp::Insert { values, .. } => (values, false),
                PatchsetOp::Update { pk, .. } => (pk, false),
                PatchsetOp::Delete { pk, .. } => (pk, true),
            };
            let Some(Value::Integer(identifier)) = values.first() else {
                panic!("expected integer key");
            };
            if delete {
                assert!(self.identifiers.remove(identifier));
            } else {
                self.identifiers.insert(*identifier);
            }
        }
    }
}

fn computed_id(row: &[SqliteValue]) -> i64 {
    let Some(SqliteValue::Integer(identifier)) = row.first() else {
        panic!("expected integer key");
    };
    *identifier
}

async fn changed_answer(client: &mut LoopbackTransport, label: &str, answer: &mut Answer) {
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let frame = next_frame(client).await;
            if matches!(&frame, IncomingFrame::Bulk(BulkMessage::SnapshotPatch(_))) {
                client
                    .send_control(ControlMessage::AckCredits(AckCredits { credits: 1 }))
                    .await
                    .expect("credit page");
            }
            if answer.apply(&frame, label) {
                break;
            }
        }
    })
    .await
    .expect("answer changes");
    for frame in through_pong(client, 901).await {
        answer.apply(&frame, label);
    }
}

async fn snapshot_answer(client: &mut LoopbackTransport, label: &str) -> Answer {
    let mut answer = Answer::default();
    let mut opened = false;
    for frame in through_pong(client, 900).await {
        opened |= match &frame {
            IncomingFrame::Control(ControlMessage::AggregateColumns(columns)) => {
                columns.sub_id == label
            }
            IncomingFrame::Control(ControlMessage::SnapshotEnd(end)) => end.sub_id == label,
            _ => false,
        };
        answer.apply(&frame, label);
    }
    assert!(opened, "subscription opens");
    answer
}

async fn through_pong(client: &mut LoopbackTransport, nonce: u64) -> Vec<IncomingFrame> {
    client
        .send_control(ControlMessage::Ping(Ping { nonce }))
        .await
        .expect("send fence");
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut frames = Vec::new();
        loop {
            let frame = next_frame(client).await;
            if matches!(&frame, IncomingFrame::Bulk(BulkMessage::SnapshotPatch(_))) {
                client
                    .send_control(ControlMessage::AckCredits(AckCredits { credits: 1 }))
                    .await
                    .expect("credit page");
            }
            if matches!(&frame, IncomingFrame::Control(ControlMessage::Pong(pong)) if pong.nonce == nonce) {
                return frames;
            }
            frames.push(frame);
        }
    }).await.expect("correlated fence arrives")
}

/// The frames up to the answer to the `request_id` share key replacement.
///
/// The answer is queued behind every resend the replacement causes, so a
/// resend it caused is among these frames. A `Pong` is answered directly and
/// can overtake that queue, so it is no fence here.
async fn until_replaced(client: &mut LoopbackTransport, request_id: &str) -> Vec<IncomingFrame> {
    tokio::time::timeout(Duration::from_secs(15), async {
        let mut frames = Vec::new();
        loop {
            let frame = next_frame(client).await;
            if matches!(
                &frame,
                IncomingFrame::Control(ControlMessage::ShareKeysReplaced(answer))
                    if answer.request_id == request_id
            ) {
                return frames;
            }
            frames.push(frame);
        }
    })
    .await
    .expect("the replacement is answered")
}

async fn dispatch_item(
    fixture: &Fixture,
    manager: &Manager,
    identifier: i32,
    resource_number: u128,
    label: &str,
    sequence: u32,
) {
    let row = RowData::from_pairs(vec![
        ("id", ColumnValue::text(&identifier.to_string())),
        (
            "resource_namespace_id",
            ColumnValue::text(&resource_namespace().to_string()),
        ),
        (
            "resource_id",
            ColumnValue::text(&resource(resource_number).to_string()),
        ),
        ("label", ColumnValue::text(label)),
    ]);
    let event = PgChangeEvent::new(
        ChangeEvent::insert("public", "items", 3, row, Lsn::new(u64::from(sequence))),
        PgCommitPosition::new(PgLsn(u64::from(sequence)), PgXid(sequence), 1),
    );
    let event = connetto_test_harness::committed_at(event, fixture.commit_now().await);
    manager.dispatch_event(&event).await.expect("dispatch item");
}

/// An anonymous bearer's plain snapshot holds the rows its links reach through core grants.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_anonymous_bearer_snapshot_holds_the_rows_its_links_reach() {
    let fixture = Fixture::acquire().await;
    let clock = ExpiryClock::new();
    let manager = manager(&fixture, &clock).await;
    let mut client = connect(&manager, &clock).await;
    subscribe(&mut client, "plain-items", "SELECT * FROM items").await;
    assert_eq!(
        snapshot_answer(&mut client, "plain-items").await.ids(),
        [11, 22]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_subject_loses_its_membership_snapshot_and_live_rows() {
    let fixture = Fixture::acquire().await;
    let clock = ExpiryClock::new();
    let manager = manager(&fixture, &clock).await;
    let mut client = connect(&manager, &clock).await;
    subscribe(&mut client, LABEL, &query()).await;
    let mut answer = snapshot_answer(&mut client, LABEL).await;
    assert_eq!(answer.ids(), [11, 22]);
    through_pong(&mut client, 101).await;
    clock.advance(Duration::from_secs(1));
    changed_answer(&mut client, LABEL, &mut answer).await;
    assert_eq!(answer.ids(), [22]);
    through_pong(&mut client, 102).await;
    insert_item(&fixture, 31, 1, "expired-late").await;
    insert_item(&fixture, 32, 2, "retained-late").await;
    dispatch_item(&fixture, &manager, 31, 1, "expired-late", 1).await;
    dispatch_item(&fixture, &manager, 32, 2, "retained-late", 2).await;
    changed_answer(&mut client, LABEL, &mut answer).await;
    assert_eq!(answer.ids(), [22, 32]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_replacement_refuses_the_subscription_and_removes_its_routes() {
    let fixture = Fixture::acquire().await;
    let clock = ExpiryClock::new();
    let manager = manager(&fixture, &clock).await;
    let mut client = connect(&manager, &clock).await;
    subscribe(&mut client, LABEL, &query()).await;
    let answer = snapshot_answer(&mut client, LABEL).await;
    assert_eq!(answer.ids(), [11, 22]);
    through_pong(&mut client, 201).await;
    fixture.exec("REVOKE SELECT ON items FROM anon").await;
    clock.advance(Duration::from_secs(1));
    let refusal = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let IncomingFrame::Control(ControlMessage::NonFatalError(refusal)) =
                next_frame(&mut client).await
                && refusal.related_to.as_deref() == Some(LABEL)
            {
                break refusal;
            }
        }
    })
    .await
    .expect("unreadable replacement is refused");
    assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);
    fixture.exec("GRANT SELECT ON items TO anon").await;
    subscribe(&mut client, "still-open", &query()).await;
    let mut restored = snapshot_answer(&mut client, "still-open").await;
    assert_eq!(restored.ids(), [22]);
    through_pong(&mut client, 202).await;
    let shares = ShareFixture::new(connetto_test_harness::ids::user("alice"));
    shares
        .grant(
            fixture.admin(),
            resource(3),
            link(2),
            connetto_schema::authz_role::Role::Reader,
        )
        .await;
    let event =
        connetto_test_harness::committed_at(grant_event(3, 2, 1), fixture.commit_now().await);
    manager
        .dispatch_event(&event)
        .await
        .expect("dispatch grant");
    insert_item(&fixture, 32, 2, "late").await;
    dispatch_item(&fixture, &manager, 32, 2, "late", 2).await;
    // A `Pong` can overtake the grant's resend, so the row itself is the fence.
    tokio::time::timeout(Duration::from_secs(15), async {
        while restored.ids() != [22, 32] {
            let frame = next_frame(&mut client).await;
            if matches!(&frame, IncomingFrame::Bulk(BulkMessage::SnapshotPatch(_))) {
                client
                    .send_control(ControlMessage::AckCredits(AckCredits { credits: 1 }))
                    .await
                    .expect("credit page");
            }
            assert_unrouted(&frame);
            restored.apply(&frame, "still-open");
            assert!(!restored.identifiers.contains(&11));
        }
    })
    .await
    .expect("the granted row arrives");
    for frame in through_pong(&mut client, 203).await {
        assert_unrouted(&frame);
        restored.apply(&frame, "still-open");
    }
    assert_eq!(restored.ids(), [22, 32]);
}

/// Asserts `frame` carries nothing for the refused subscription.
fn assert_unrouted(frame: &IncomingFrame) {
    match frame {
        IncomingFrame::Bulk(BulkMessage::LivePatch(patch)) => {
            assert_ne!(patch.sub_id, LABEL);
        }
        IncomingFrame::Bulk(BulkMessage::SnapshotPatch(patch)) => {
            assert_ne!(patch.sub_id, LABEL);
        }
        IncomingFrame::Control(ControlMessage::AggregateUpdate(update)) => {
            assert_ne!(update.sub_id, LABEL);
        }
        _ => {}
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_a_grant_resends_rows_without_dropping_the_link() {
    use pg_walstream::{EventType, ReplicaIdentity};
    let fixture = Fixture::acquire().await;
    let clock = ExpiryClock::new();
    let manager = manager(&fixture, &clock).await;
    let mut client = connect(&manager, &clock).await;
    subscribe(&mut client, LABEL, &query()).await;
    let mut answer = snapshot_answer(&mut client, LABEL).await;
    assert_eq!(answer.ids(), [11, 22]);
    through_pong(&mut client, 401).await;
    revoke_grants(fixture.admin(), link(2)).await;
    let EventType::Insert { data, .. } = grant_event(2, 2, 1).into_change().event_type else {
        panic!("grant insertion image");
    };
    let event = PgChangeEvent::new(
        ChangeEvent::delete(
            "public",
            "grants",
            2,
            data,
            ReplicaIdentity::Full,
            vec![
                Arc::from("resource_namespace_id"),
                Arc::from("resource_id"),
                Arc::from("resource_kind"),
                Arc::from("organization_namespace_id"),
                Arc::from("organization_id"),
                Arc::from("grantee_namespace_id"),
                Arc::from("grantee_id"),
            ],
            Lsn::new(1),
        ),
        PgCommitPosition::new(PgLsn(1), PgXid(1), 1),
    );
    let event = connetto_test_harness::committed_at(event, fixture.commit_now().await);
    manager
        .dispatch_event(&event)
        .await
        .expect("dispatch removed grant");
    changed_answer(&mut client, LABEL, &mut answer).await;
    assert_eq!(answer.ids(), [11]);
    assert!(!answer.links_dropped);
    assert!(!through_pong(&mut client, 402).await.iter().any(|frame| {
        matches!(
            frame,
            IncomingFrame::Control(ControlMessage::ShareKeysDropped { .. })
        )
    }));
    client
        .send_control(ControlMessage::ReplaceShareKeys(
            connetto_core::messages::ReplaceShareKeys {
                request_id: "retain-live-link".to_owned(),
                keys: vec![Grant::new(clock.grant(FIRST)), Grant::new(SECOND)],
            },
        ))
        .await
        .expect("present unchanged links");
    let frames = until_replaced(&mut client, "retain-live-link").await;
    assert!(!frames.iter().any(|frame| {
        matches!(
            frame,
            IncomingFrame::Control(ControlMessage::FullResyncRequired(_))
        )
    }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_wider_than_a_page_replaces_the_subscription() {
    let fixture = Fixture::acquire().await;
    let clock = ExpiryClock::new();
    let manager =
        manager_reading(&fixture, &clock, TierLimits::anonymous().with_page_bytes(1)).await;
    {
        let mut connection = fixture.admin().get().await.expect("fixture connection");
        diesel::delete(items::table)
            .execute(&mut connection)
            .await
            .expect("clear items");
    }
    revoke_grants(fixture.admin(), link(1)).await;
    revoke_grants(fixture.admin(), link(2)).await;
    let mut client = connect(&manager, &clock).await;
    subscribe(&mut client, LABEL, &query()).await;
    let mut answer = snapshot_answer(&mut client, LABEL).await;
    assert_eq!(answer.ids(), [] as [i64; 0]);
    through_pong(&mut client, 301).await;
    insert_item(&fixture, 41, 3, "first").await;
    insert_item(&fixture, 42, 3, "second").await;
    let shares = ShareFixture::new(connetto_test_harness::ids::user("alice"));
    shares
        .grant(
            fixture.admin(),
            resource(3),
            link(2),
            connetto_schema::authz_role::Role::Reader,
        )
        .await;
    let event =
        connetto_test_harness::committed_at(grant_event(3, 2, 1), fixture.commit_now().await);
    manager
        .dispatch_event(&event)
        .await
        .expect("dispatch grant");
    changed_answer(&mut client, LABEL, &mut answer).await;
    assert_eq!(answer.ids(), [41, 42]);
    assert!(!answer.links_dropped);
}
