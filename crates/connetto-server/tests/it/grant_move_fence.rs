//! A permission change the subscription's snapshot already held replaces nothing (R7).

use std::sync::Arc;
use std::time::Duration;

use connetto_core::auth::Principal;
use connetto_core::messages::{
    BulkMessage, ControlMessage, FullResyncReason, Grant, Handshake, Subscribe, SubscriptionSpec,
};
use connetto_core::test_support::TestGrantChecker;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Cursor, PROTOCOL_VERSION};
use connetto_schema::account_events;
use connetto_schema::authz_account_operation::AccountOperation;
use connetto_server::audit::pg_audit_hook;
use connetto_server::{
    LoopbackTransport, ManagerBuilder, Materializer, NoConnector, PageSpec, ReadFence,
    RequestGuard, SessionManager, SnapshotEstimate, SnapshotPage, SnapshotSource, TermSeedRead,
    loopback, pg_write_target,
};
use connetto_test_harness::fanout::caller_mapping;
use connetto_test_harness::{ConnettoDefaults, Fixture, PUBLICATION, SLOT};
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::RunQueryDsl as _;
use pg_walstream::EventType;
use subql::{
    CdcSource, PgChangeEvent, PgCommitPosition, PgLsn, PgStreamingCdcSource, PgStreamingConfig,
};

const DDL: &str = "CREATE TABLE items (id INT PRIMARY KEY, resource_id UUID, label TEXT); \
    CREATE TABLE plain (id INT PRIMARY KEY, label TEXT);";
const GATED: &str = "items";
const PLAIN: &str = "plain";

const POLICIES: &str = "ALTER TABLE items ENABLE ROW LEVEL SECURITY; \
    CREATE POLICY items_member ON items USING (EXISTS (SELECT 1 FROM resources \
    WHERE resources.namespace_id = 'a18f0000-0000-4000-8000-000000000000'::uuid \
    AND resources.id = items.resource_id));";

/// Serves no rows and no membership under a cursor whose read and fence the test chooses.
#[derive(Clone)]
struct FencedPage {
    cursor: Vec<u8>,
}

impl SnapshotSource for FencedPage {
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
            rows: 1.0,
            width: 8,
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
        _caller: &Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        Ok(SnapshotPage {
            patchset: Vec::new(),
            cursor: Cursor::new(self.cursor.clone()),
            next: None,
            filled: false,
            widest_row: 0,
            rows: 0,
            bytes: 0,
        })
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn term_seed(
        &self,
        _seed_sql: &str,
        _member_table: &str,
        _member_subjects: &[String],
        _member_keys: &[String],
        _caller: &Principal,
    ) -> Result<Option<TermSeedRead>, Self::Error> {
        Ok(Some(TermSeedRead {
            rows: Vec::new(),
            published: Some(true),
        }))
    }
}

type Manager = Arc<SessionManager<FencedPage, connetto_server::Authorization, ConnettoDefaults>>;

fn manager(fixture: &Fixture, snapshot: FencedPage) -> Manager {
    let documents = connetto_translate::Documents::new(
        DDL,
        POLICIES,
        connetto_test_harness::FIXTURE_ROLES,
        connetto_test_harness::FIXTURE_READER,
    );
    let rules = connetto_test_harness::document_rules(documents).expect("policy rules");
    let catalog = connetto_server::schema::catalog(documents).expect("catalog");
    let watchers = connetto_server::WatcherContext::new(
        rules.catalog_arc().as_ref(),
        connetto_core::KindRoles::default(),
        connetto_core::auth::UnsetSettings::default(),
    );
    let authorization = connetto_server::Authorization::new(&rules, fixture.admin().clone())
        .expect("authorization");
    let guard = Arc::new(RequestGuard::default());
    guard.set_audit_hook(pg_audit_hook(fixture.admin().clone()));
    ManagerBuilder::new(
        Materializer::builder(connetto_test_harness::catalog(&catalog))
            .with_deployment(rules.deployment().clone())
            .with_policy_reach(Arc::new(authorization.clone()))
            .with_caller(caller_mapping())
            .build()
            .expect("build materializer"),
        snapshot,
        authorization,
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(
            fixture.admin().clone(),
            connetto_test_harness::catalog(DDL),
        ),
    )
    .with_watchers(watchers)
    .with_guard(guard)
    .build()
}

async fn next_frame<T: Transport>(transport: &mut T) -> IncomingFrame {
    tokio::time::timeout(Duration::from_secs(10), transport.recv())
        .await
        .expect("a frame within ten seconds")
        .expect("recv frame")
        .expect("the connection is open")
}

async fn connect(manager: &Manager) -> LoopbackTransport {
    let (server_end, mut client) = loopback();
    let server = Arc::clone(manager);
    tokio::spawn(async move { server.serve(server_end).await });
    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "grant-move-fence").with_grant(Grant::new(
                r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000001"}"#,
            )),
        ))
        .await
        .expect("send handshake");
    for _ in 0..2 {
        let IncomingFrame::Control(ControlMessage::Challenge(_) | ControlMessage::HandshakeAck(_)) =
            next_frame(&mut client).await
        else {
            panic!("expected the challenge and the handshake ack");
        };
    }
    client
}

/// Subscribe `label` to every row of its table and wait for its snapshot to end.
async fn subscribe<T: Transport>(client: &mut T, label: &str) {
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            sub_id: label.to_owned(),
            spec: SubscriptionSpec::new(format!("SELECT * FROM {label}")),
            snapshot_complete: false,
        }))
        .await
        .expect("send subscribe");
    loop {
        match next_frame(client).await {
            IncomingFrame::Control(ControlMessage::SnapshotEnd(end)) if end.sub_id == label => {
                return;
            }
            IncomingFrame::Control(ControlMessage::NonFatalError(refusal)) => {
                panic!("{label} was refused: {refusal:?}");
            }
            _ => {}
        }
    }
}

/// A snapshot cursor read just after `grant` commits, whose fence holds it, or one read just before, whose fence it is beyond.
fn cursor_around(grant: &PgChangeEvent, held: bool) -> Vec<u8> {
    let position = grant.position();
    let insert = PgLsn(position.commit_lsn().0 + u64::from(held));
    let xmax = position.xid().0 + 1;
    let fence = ReadFence::parse(&format!("{xmax}:{xmax}:"), insert).expect("fence");
    connetto_server::snapshot_cursor(PgCommitPosition::before_commit(insert), Some(&fence))
}

async fn next_insert(source: &mut PgStreamingCdcSource, table_name: &str) -> PgChangeEvent {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let item = source
                .next_item()
                .await
                .expect("read committed change")
                .expect("change stream remains open");
            if let Some(event) = item.into_event()
                && matches!(
                    &event.change().event_type,
                    EventType::Insert { table, .. } if table.as_ref() == table_name
                )
            {
                return event;
            }
        }
    })
    .await
    .expect("receive the requested table insert")
}

/// The subscriptions told of a permission change, with its reason, when `grant` is dispatched after their snapshots, read up to the live patch of a later change to the plain table, and the fixture they ran on.
async fn resends_after_grant(held: bool) -> (Vec<(String, FullResyncReason)>, Fixture) {
    let fixture = Fixture::acquire().await;
    fixture.exec(DDL).await;
    fixture
        .setup_roles(connetto_test_harness::FIXTURE_ROLES)
        .await;
    fixture.exec(POLICIES).await;
    let shares = crate::share_link_fixture::seed(&fixture).await;
    let link = crate::share_link_fixture::link(1);
    connetto_test_harness::share_links::revoke_grants(fixture.admin(), link).await;
    fixture
        .start_replication(&["items", "plain", "grants"])
        .await;
    let catalog = connetto_test_harness::catalog(&crate::share_link_fixture::catalog(DDL));
    let mut source = PgStreamingCdcSource::connect(
        PgStreamingConfig::new(fixture.admin_url(), SLOT, PUBLICATION),
        subql::PgDieselDatabase::clone(&catalog),
    )
    .await
    .expect("connect change stream");
    shares
        .grant(
            fixture.admin(),
            crate::share_link_fixture::resource(1),
            link,
            connetto_schema::authz_role::Role::Reader,
        )
        .await;
    let grant = next_insert(&mut source, "grants").await;
    fixture
        .exec("INSERT INTO plain VALUES (91, 'dispatch-fence')")
        .await;
    let later = next_insert(&mut source, PLAIN).await;
    drop(source);
    let manager = manager(
        &fixture,
        FencedPage {
            cursor: cursor_around(&grant, held),
        },
    );
    let mut client = connect(&manager).await;
    subscribe(&mut client, GATED).await;
    subscribe(&mut client, PLAIN).await;
    manager
        .dispatch_event(&grant)
        .await
        .expect("dispatch grant");
    manager
        .dispatch_event(&later)
        .await
        .expect("dispatch later change");
    let mut resends = Vec::new();
    loop {
        match next_frame(&mut client).await {
            IncomingFrame::Bulk(BulkMessage::LivePatch(patch)) if patch.sub_id == PLAIN => {
                return (resends, fixture);
            }
            IncomingFrame::Control(ControlMessage::FullResyncRequired(notice)) => {
                resends.push((notice.sub_id, notice.reason));
            }
            _ => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_the_snapshot_held_replaces_nothing() {
    assert_eq!(resends_after_grant(true).await.0, []);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_past_the_snapshot_replaces_its_rows() {
    let (resends, _fixture) = resends_after_grant(false).await;
    assert!(
        resends.contains(&(GATED.to_owned(), FullResyncReason::AuthorizationChange)),
        "{resends:?}"
    );
}

/// Each subscription a grant change resends leaves one `permission_change`
/// row naming the grant table, for the anonymous key holder no user.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permission_change_is_recorded_for_each_told_subscription() {
    let (resends, fixture) = resends_after_grant(false).await;
    let told = resends
        .iter()
        .filter(|(_, reason)| *reason == FullResyncReason::AuthorizationChange)
        .count();
    assert_eq!(told, 1, "{resends:?}");
    // The hook writes on its own task, so the row lands shortly after.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    let rows = loop {
        let rows: Vec<(Option<rosetta_uuid::Uuid>, Option<String>)> = account_events::table
            .filter(account_events::operation.eq(AccountOperation::PermissionChange))
            .select((account_events::user_id, account_events::table_name))
            .load(&mut fixture.admin().get().await.expect("connection"))
            .await
            .expect("read the permission changes");
        if rows.len() >= told || std::time::Instant::now() >= deadline {
            break rows;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(rows, [(None, Some("grants".to_owned()))]);
}
