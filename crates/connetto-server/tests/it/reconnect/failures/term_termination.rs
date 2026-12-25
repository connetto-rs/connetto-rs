//! Terminal frame ordering for terms with hidden membership subscriptions.

use std::future::{Future, ready};

use connetto_core::messages::{FatalErrorReason, Ping};
use connetto_server::CallerMappings;
use connetto_server::session::TermSeedRead;
use subql::backend::Value as PgValue;

use super::*;

const MEMBER_DDL: &str = "CREATE TABLE order_members (order_id INT NOT NULL, user_id UUID NOT NULL, PRIMARY KEY (order_id, user_id)); CREATE TABLE quantity_members (order_id INT NOT NULL, user_id UUID NOT NULL, PRIMARY KEY (order_id, user_id));";
const TERM_QUERY: &str = "SELECT * FROM orders WHERE id IN (SELECT order_id FROM order_members WHERE user_id = current_app_user()) AND quantity IN (SELECT order_id FROM quantity_members WHERE user_id = current_app_user())";
const POLICIES: &str = "ALTER TABLE orders ENABLE ROW LEVEL SECURITY; CREATE POLICY orders_members ON orders FOR ALL USING (id IN (SELECT order_id FROM order_members WHERE user_id = current_setting('app.user_id', true)::uuid) AND quantity IN (SELECT order_id FROM quantity_members WHERE user_id = current_setting('app.user_id', true)::uuid));";

type TermManager =
    SessionManager<MembershipSeed, RosterAuth, ConnettoDefaults, NoConnector, ScriptedOplog>;

struct MembershipSeed;

impl SnapshotSource for MembershipSeed {
    type Error = std::convert::Infallible;

    async fn estimate(
        &self,
        sql: &str,
        binds: &[subql::backend::Value<subql::backend::Postgres>],
        caller: &Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        SeedSnapshot.estimate(sql, binds, caller).await
    }

    async fn snapshot_page(
        &self,
        sql: &str,
        binds: &[subql::backend::Value<subql::backend::Postgres>],
        caller: &Principal,
        page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        SeedSnapshot.snapshot_page(sql, binds, caller, page).await
    }

    fn term_seed(
        &self,
        _sql: &str,
        _table: &str,
        _subject: &str,
        _keys: &[String],
        caller: &Principal,
    ) -> impl Future<Output = Result<Option<TermSeedRead>, Self::Error>> {
        ready(Ok(Some(TermSeedRead {
            rows: (1..=3)
                .map(|id| {
                    (
                        connetto_server::materializer::typed_subscriber(
                            &caller
                                .identity()
                                .expect("identified caller")
                                .user_id
                                .to_string(),
                            subql::backend::ScalarFamily::Uuid,
                        )
                        .expect("the identity is a uuid"),
                        vec![PgValue::Int(id)],
                    )
                })
                .collect(),
            published: Some(true),
        })))
    }
}

async fn term_manager(
    fixture: &Fixture,
) -> (Arc<TermManager>, Arc<Mutex<Script>>, Vec<PgChangeEvent>) {
    let ddl = format!("{PG_DDL} {MEMBER_DDL}");
    let rules =
        connetto_test_harness::document_rules::<connetto_server::defaults::ConnettoDefaults>(
            connetto_translate::Documents::new(
                &ddl,
                POLICIES,
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ),
        )
        .expect("membership rules");
    let catalog = format!("{ddl} {POLICIES} {}", connetto_test_harness::FIXTURE_ROLES);
    let parsed = connetto_test_harness::catalog(&catalog);
    let watchers = connetto_server::WatcherContext::new(
        &parsed,
        connetto_core::KindRoles::default(),
        connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
    );
    let script = Arc::new(Mutex::new(Script::default()));
    let manager = ManagerBuilder::new(
        Materializer::builder(connetto_test_harness::catalog(&catalog))
            .with_deployment(rules.deployment().clone())
            .with_caller(
                CallerMappings::of::<String>(
                    connetto_test_harness::FIXTURE_READER,
                    connetto_core::KindRoles::defaults(),
                    connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
                )
                .expect("the deployment description builds"),
            )
            .build()
            .expect("materializer"),
        MembershipSeed,
        RosterAuth::granting("gone", crate::served_tables(&ddl)),
        test_verifier(),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(
            fixture.admin().clone(),
            connetto_test_harness::catalog(&ddl),
        ),
    )
    .with_watchers(watchers)
    .with_oplog(ScriptedOplog {
        inner: InMemoryOplog::default(),
        script: Arc::clone(&script),
    })
    .build();
    let mut source = ChangeFeed::default();
    let table = source.table("orders", &["id"]);
    let (events, _) = source.commit((1..=3).map(|identifier| {
        let identifier = identifier.to_string();
        table.insert(&[
            ("id", &identifier),
            ("price", &identifier),
            ("quantity", &identifier),
            ("status", "row"),
        ])
    }));
    for event in &events {
        manager.dispatch_event(event).await.expect("dispatch");
    }
    arm(&script, &[], true);
    (manager, script, events)
}

async fn term_client(
    manager: &Arc<TermManager>,
    resume: Cursor,
) -> (LoopbackTransport, SessionTask) {
    let (server, mut client) = loopback();
    let serving = Arc::clone(manager);
    let task = tokio::spawn(async move { serving.serve(server).await });
    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "gone")
                .with_grant(connetto_core::messages::Grant::new(format!(
                    "user:{}",
                    connetto_test_harness::ids::user("gone")
                )))
                .with_cursor(resume)
                .with_cursor_subjects(core::iter::empty::<&str>()),
        ))
        .await
        .expect("handshake");
    assert!(matches!(
        next_control(&mut client).await,
        ControlMessage::Challenge(_)
    ));
    assert!(matches!(
        next_control(&mut client).await,
        ControlMessage::HandshakeAck(_)
    ));
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: "orders".to_owned(),
            spec: SubscriptionSpec::new(TERM_QUERY),
        }))
        .await
        .expect("term subscription");
    (client, task)
}

async fn revoke(manager: &TermManager, client: &mut LoopbackTransport) {
    assert!(
        manager
            .close_session(
                connetto_core::SessionId::from_token_hash(&format!(
                    "user:{}",
                    connetto_test_harness::ids::user("gone")
                )),
                FatalErrorReason::SessionRevoked,
            )
            .await,
        "the revocation finds the session"
    );
    let ControlMessage::FatalError(fatal) = next_control(client).await else {
        panic!("revocation delivers its fatal");
    };
    assert_eq!(fatal.reason, FatalErrorReason::SessionRevoked);
}

async fn expect_closed(client: &mut LoopbackTransport, task: SessionTask) {
    let trailing = tokio::time::timeout(WAIT, client.recv())
        .await
        .expect("the session closes before the deadline")
        .expect("read terminal closure");
    client.close().await.expect("close peer");
    let ended = tokio::time::timeout(WAIT, task)
        .await
        .expect("the session finishes before the deadline")
        .expect("the session did not panic");
    assert!(
        trailing.is_none(),
        "the terminal outcome has a trailing frame {trailing:?}"
    );
    ended.expect("the session closes cleanly");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fatal_during_membership_catchup_opens_no_next_membership() {
    let fixture = acquire_fixture().await;
    tokio::time::timeout(Duration::from_secs(90), async {
        let (manager, script, events) = term_manager(&fixture).await;
        let (arrived, release) = hold_page(&script);
        let (mut client, task) = term_client(&manager, cursor_of(&events[0])).await;
        page_arrived(&arrived).await;
        let (member_arrived, _member_release) = hold_page(&script);
        release.notify_one();
        expect_patches_before_truncate(&mut client, &events[1..]).await;
        expect_catchup_end(&mut client, "orders").await;
        assert!(matches!(
            next_control(&mut client).await,
            ControlMessage::MembershipOpened(_)
        ));
        page_arrived(&member_arrived).await;
        revoke(&manager, &mut client).await;
        expect_closed(&mut client, task).await;
    })
    .await
    .expect("membership termination completes before the deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_term_opens_each_membership_and_keeps_serving() {
    let fixture = acquire_fixture().await;
    tokio::time::timeout(Duration::from_secs(90), async {
        let (manager, script, events) = term_manager(&fixture).await;
        let (arrived, release) = hold_page(&script);
        let (mut client, task) = term_client(&manager, cursor_of(&events[0])).await;
        page_arrived(&arrived).await;
        release.notify_one();
        expect_patches_before_truncate(&mut client, &events[1..]).await;
        expect_catchup_end(&mut client, "orders").await;
        let mut mirrored = std::collections::HashSet::new();
        for _ in 0..2 {
            let ControlMessage::MembershipOpened(opened) = next_control(&mut client).await else {
                panic!("the live term opens its membership");
            };
            expect_catchup_end(&mut client, &opened.sub_id).await;
            mirrored.insert(opened.member_table);
        }
        assert_eq!(
            mirrored,
            std::collections::HashSet::from([
                "order_members".to_owned(),
                "quantity_members".to_owned()
            ])
        );
        client
            .send_control(ControlMessage::Ping(Ping { nonce: 42 }))
            .await
            .expect("ping");
        let ControlMessage::Pong(pong) = next_control(&mut client).await else {
            panic!("the live session keeps serving");
        };
        assert_eq!(pong.nonce, 42);
        client.close().await.expect("close live peer");
        tokio::time::timeout(WAIT, task)
            .await
            .expect("live session ends")
            .expect("live task did not panic")
            .expect("live session closes cleanly");
    })
    .await
    .expect("live term completes before the deadline");
}
