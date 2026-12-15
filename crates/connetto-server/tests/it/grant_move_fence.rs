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
use connetto_server::{
    LoopbackTransport, ManagerBuilder, Materializer, NoConnector, PageSpec, ReadFence,
    SessionManager, SnapshotEstimate, SnapshotPage, SnapshotSource, TermSeedRead, loopback,
    pg_write_target,
};
use connetto_test_harness::fanout::caller_mapping;
use connetto_test_harness::{ConnettoDefaults, Fixture};
use subql::{CdcSource, PgChangeEvent, PgCommitPosition, PgLsn, PgSqliteEmuSource, SourceItem};

const DDL: &str = "CREATE TABLE items (id INT PRIMARY KEY, team INT, label TEXT); \
    CREATE TABLE members (id INT PRIMARY KEY, team INT, subject TEXT); \
    CREATE TABLE item_grants (id INT PRIMARY KEY, team INT, subject TEXT); \
    CREATE TABLE plain (id INT PRIMARY KEY, label TEXT);";
const GATED: &str = "items";
const PLAIN: &str = "plain";

/// `item_grants` reaches `items` only through the row-level security of the `members` rows the `items` policy reads, and that policy compares no caller, so `items` carries no term and a grant move reaches it by resend alone.
const POLICIES: &str = "ALTER TABLE items ENABLE ROW LEVEL SECURITY; \
    CREATE POLICY items_member ON items USING (EXISTS (SELECT 1 FROM members \
    WHERE members.team = items.team)); \
    ALTER TABLE members ENABLE ROW LEVEL SECURITY; \
    CREATE POLICY members_granted ON members USING (EXISTS (SELECT 1 FROM item_grants \
    WHERE item_grants.team = members.team \
    AND item_grants.subject = ANY(string_to_array(current_setting('app.subjects', true), ','))));";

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
        _member_subject: &str,
        _member_keys: &[String],
        _caller: &Principal,
    ) -> Result<Option<TermSeedRead>, Self::Error> {
        Ok(Some(TermSeedRead {
            rows: Vec::new(),
            published: Some(true),
        }))
    }
}

type Manager =
    Arc<SessionManager<FencedPage, connetto_server::Authorization<String>, ConnettoDefaults>>;

fn manager(fixture: &Fixture, snapshot: FencedPage) -> Manager {
    let schema = connetto_server::builder::ServerSchema::new(
        DDL,
        POLICIES,
        connetto_test_harness::FIXTURE_ROLES,
        connetto_test_harness::FIXTURE_READER,
    )
    .with_devices(true);
    let rules =
        connetto_server::rules::Rules::of::<String, ConnettoDefaults>(schema.documents(), true)
            .expect("policy rules");
    let catalog = schema.catalog::<ConnettoDefaults>().expect("catalog");
    let watchers = connetto_server::WatcherContext::new(
        rules.catalog_arc().as_ref(),
        connetto_core::KindRoles::default(),
        connetto_core::auth::UnsetSettings::default(),
    );
    let authorization = connetto_server::Authorization::new(&rules, fixture.admin().clone())
        .expect("authorization");
    ManagerBuilder::new(
        Materializer::builder(&catalog)
            .with_deployment(rules.deployment().clone())
            .with_policy_reach(Arc::new(authorization.clone()))
            .with_caller(caller_mapping())
            .build()
            .expect("build materializer"),
        snapshot,
        authorization,
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), DDL)
            .expect("build write target"),
    )
    .with_watchers(watchers)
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
            Handshake::new(PROTOCOL_VERSION, "grant-move-fence").with_grant(Grant::new("key:a")),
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

/// The one event `sql` commits, in a transaction of its own.
async fn one_change(source: &mut PgSqliteEmuSource, sql: &str) -> PgChangeEvent {
    source.execute_sql(sql).expect("execute dml");
    let mut events = Vec::new();
    while let Some(item) = source.next_item().await.expect("poll source") {
        if let SourceItem::Event(event) = item {
            events.push(event);
        }
    }
    let [event] = <[PgChangeEvent; 1]>::try_from(events).expect("one event per statement");
    event
}

/// A snapshot cursor read just after `grant` commits, whose fence holds it, or one read just before, whose fence it is beyond.
fn cursor_around(grant: &PgChangeEvent, held: bool) -> Vec<u8> {
    let position = grant.position();
    let insert = PgLsn(position.commit_lsn().0 + u64::from(held));
    let xmax = position.xid().0 + 1;
    let fence = ReadFence::parse(&format!("{xmax}:{xmax}:"), insert).expect("fence");
    connetto_server::snapshot_cursor(PgCommitPosition::before_commit(insert), Some(&fence))
}

/// The subscriptions told of a permission change, with its reason, when `grant` is dispatched after their snapshots, read up to the live patch of a later change to the plain table.
async fn resends_after_grant(held: bool) -> Vec<(String, FullResyncReason)> {
    let fixture = Fixture::acquire().await;
    let mut source = PgSqliteEmuSource::open_in_memory(DDL).expect("open change source");
    let grant = one_change(
        &mut source,
        "INSERT INTO item_grants VALUES (1, 7, 'key:a')",
    )
    .await;
    let later = one_change(
        &mut source,
        "INSERT INTO plain VALUES (91, 'dispatch-fence')",
    )
    .await;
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
                return resends;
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
    assert_eq!(resends_after_grant(true).await, []);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_past_the_snapshot_replaces_its_rows() {
    let resends = resends_after_grant(false).await;
    assert!(
        resends.contains(&(GATED.to_owned(), FullResyncReason::AuthorizationChange)),
        "{resends:?}"
    );
}
