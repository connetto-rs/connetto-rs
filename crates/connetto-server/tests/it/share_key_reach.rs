//! Expiry resends only subscriptions reached by the keys setting.

use std::sync::Arc;
use std::time::Duration;

use connetto_core::PROTOCOL_VERSION;
use connetto_core::auth::Principal;
use connetto_core::messages::{
    BulkMessage, ControlMessage, FullResyncReason, FullResyncRequired, Grant, Handshake, Subscribe,
    SubscriptionSpec,
};
use connetto_core::test_support::TestGrantChecker;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_server::{
    LoopbackTransport, ManagerBuilder, Materializer, NoConnector, PageSpec, SessionManager,
    SnapshotEstimate, SnapshotPage, SnapshotSource, loopback, pg_write_target,
};
use connetto_test_harness::change_feed::ChangeFeed;
use connetto_test_harness::{ConnettoDefaults, Fixture};
use tracing::Instrument;

use super::share_key_clock::ExpiryClock;

const DDL: &str = "CREATE TABLE gated (id INT PRIMARY KEY, label TEXT); \
    CREATE TABLE plain (id INT PRIMARY KEY, label TEXT);";
const GATED: &str = "gated";
const PLAIN: &str = "plain";

const POLICIES: &str = "ALTER TABLE gated ENABLE ROW LEVEL SECURITY; \
    CREATE POLICY gated_keys ON gated USING \
    (EXISTS (SELECT 1 FROM resources WHERE resources.namespace_id = \
    'a18f0000-0000-4000-8000-000000000000'::uuid AND resources.id::text = gated.label));";

/// Carries the snapshot's keys in its payload.
#[derive(Clone, Copy)]
struct KeysSnapshot;

impl SnapshotSource for KeysSnapshot {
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
        caller: &Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        Ok(super::share_link_fixture::keys_page(GATED, caller))
    }
}

type Manager = Arc<SessionManager<KeysSnapshot, connetto_server::Authorization, ConnettoDefaults>>;

async fn manager(fixture: &Fixture, clock: &ExpiryClock) -> Manager {
    crate::share_link_fixture::seed(fixture).await;
    let documents = connetto_translate::Documents::new(
        DDL,
        POLICIES,
        connetto_test_harness::FIXTURE_ROLES,
        connetto_test_harness::FIXTURE_READER,
    );
    let rules =
        connetto_test_harness::document_rules::<ConnettoDefaults>(documents).expect("policy rules");
    let catalog = connetto_server::schema::catalog::<ConnettoDefaults>(documents).expect("catalog");
    let watchers = connetto_server::WatcherContext::new(
        rules.catalog_arc().as_ref(),
        connetto_core::KindRoles::default(),
        connetto_core::auth::UnsetSettings::default(),
    );
    let authorization = connetto_server::Authorization::new(&rules, fixture.admin().clone())
        .expect("authorization");
    ManagerBuilder::new(
        Materializer::builder(connetto_test_harness::catalog(&catalog))
            .with_deployment(rules.deployment().clone())
            .with_policy_reach(Arc::new(authorization.clone()))
            .build()
            .expect("build materializer"),
        KeysSnapshot,
        authorization,
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(
            fixture.admin().clone(),
            connetto_test_harness::catalog(DDL),
        ),
    )
    .with_watchers(watchers)
    .with_session(clock.session_config())
    .build()
}

async fn next_frame<T: Transport>(transport: &mut T) -> IncomingFrame {
    tokio::time::timeout(Duration::from_secs(10), transport.recv())
        .await
        .expect("a frame within ten seconds")
        .expect("recv frame")
        .expect("the connection is open")
}

async fn next_control<T: Transport>(transport: &mut T) -> ControlMessage {
    loop {
        if let IncomingFrame::Control(msg) = next_frame(transport).await {
            return msg;
        }
    }
}

async fn connect(manager: &Manager, grants: &[&str]) -> LoopbackTransport {
    let (server_end, mut client) = loopback();
    let server = Arc::clone(manager);
    tokio::spawn(
        async move { server.serve(server_end).await }.instrument(tracing::Span::current()),
    );
    let handshake = Handshake::new(PROTOCOL_VERSION, "share-key-reach")
        .with_grants(grants.iter().map(|grant| Grant::new(*grant)));
    client
        .send_control(ControlMessage::Handshake(handshake))
        .await
        .expect("send handshake");
    let ControlMessage::Challenge(_) = next_control(&mut client).await else {
        panic!("expected the leading challenge");
    };
    let ControlMessage::HandshakeAck(_) = next_control(&mut client).await else {
        panic!("expected the handshake ack");
    };
    client
}

async fn subscribe<T: Transport>(client: &mut T, label: &str, query: &str) {
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: label.to_owned(),
            spec: SubscriptionSpec::new(query),
        }))
        .await
        .expect("send subscribe");
}

/// The control frames up to and including the first `stop` accepts.
async fn controls_until<T: Transport>(
    client: &mut T,
    stop: impl Fn(&ControlMessage) -> bool,
) -> Vec<ControlMessage> {
    let mut seen = Vec::new();
    loop {
        let msg = next_control(client).await;
        let done = stop(&msg);
        seen.push(msg);
        if done {
            return seen;
        }
    }
}

fn is_end(msg: &ControlMessage) -> bool {
    matches!(msg, ControlMessage::SnapshotEnd(_))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_key_reaches_only_the_tables_the_model_gates() {
    let fixture = Fixture::acquire().await;
    let clock = ExpiryClock::new();
    let manager = manager(&fixture, &clock).await;
    let mut client = connect(
        &manager,
        &[
            &clock
                .grant(r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000001"}"#),
            r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000002"}"#,
        ],
    )
    .await;
    subscribe(&mut client, GATED, "SELECT * FROM gated").await;
    controls_until(&mut client, is_end).await;
    subscribe(&mut client, PLAIN, "SELECT * FROM plain").await;
    controls_until(&mut client, is_end).await;
    clock.advance(Duration::from_secs(1));

    let mut frames = Vec::new();
    loop {
        let frame = next_frame(&mut client).await;
        let done = match &frame {
            IncomingFrame::Control(ControlMessage::SnapshotEnd(end)) => end.sub_id == GATED,
            _ => false,
        };
        frames.push(frame);
        if done {
            break;
        }
    }

    let mut feed = ChangeFeed::default();
    let plain = feed.table("plain", &["id"]);
    manager
        .dispatch_event(&feed.one(plain.insert(&[("id", "91"), ("label", "dispatch-fence")])))
        .await
        .expect("dispatch fence");
    loop {
        let frame = next_frame(&mut client).await;
        if let IncomingFrame::Bulk(BulkMessage::LivePatch(patch)) = &frame {
            assert_eq!(patch.sub_id, PLAIN);
            break;
        }
        frames.push(frame);
    }

    let notices: Vec<&FullResyncRequired> = frames
        .iter()
        .filter_map(|frame| match frame {
            IncomingFrame::Control(ControlMessage::FullResyncRequired(notice)) => Some(notice),
            _ => None,
        })
        .collect();
    assert_eq!(
        notices.len(),
        1,
        "one resync, for the table the model gates"
    );
    assert_eq!(notices[0].sub_id, GATED);
    assert_eq!(notices[0].reason, FullResyncReason::AuthorizationChange);

    let pages: Vec<String> = frames
        .iter()
        .filter_map(|frame| match frame {
            IncomingFrame::Bulk(BulkMessage::SnapshotPatch(patch)) if patch.sub_id == GATED => {
                Some(super::share_link_fixture::page_keys(patch))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        pages,
        [
            r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000002"}"#
        ],
        "the resend is read under the keys left"
    );
}
