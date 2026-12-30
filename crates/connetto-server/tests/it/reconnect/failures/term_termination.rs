//! Terminal frame ordering for terms with hidden membership subscriptions.

use std::future::{Future, ready};

use connetto_core::messages::{FatalErrorReason, Ping};
use connetto_server::CallerMappings;
use connetto_server::session::TermSeedRead;
use subql::backend::Value as PgValue;

use super::*;

const MEMBER_DDL: &str = "CREATE TABLE order_members (order_id INT NOT NULL, user_id UUID NOT NULL, PRIMARY KEY (order_id, user_id)); CREATE TABLE quantity_members (order_id INT NOT NULL, user_id UUID NOT NULL, PRIMARY KEY (order_id, user_id));";
const TERM_QUERY: &str = "SELECT * FROM orders WHERE id IN (SELECT order_id FROM order_members WHERE user_id = current_app_user()) AND quantity IN (SELECT order_id FROM quantity_members WHERE user_id = current_app_user())";
const MEMBERS_QUERY: &str = "SELECT * FROM orders WHERE id IN (SELECT order_id FROM order_members WHERE user_id = current_app_user())";
const ORDER_MEMBERS: &str = "connetto-membership:order_members";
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
        _subjects: &[String],
        _keys: &[String],
        caller: &Principal,
    ) -> impl Future<Output = Result<Option<TermSeedRead>, Self::Error>> {
        ready(Ok(Some(TermSeedRead {
            rows: (1..=3)
                .map(|id| {
                    (
                        vec![
                            connetto_server::materializer::typed_subscriber(
                                &caller
                                    .identity()
                                    .expect("identified caller")
                                    .user_id
                                    .to_string(),
                                subql::backend::ScalarFamily::Uuid,
                            )
                            .expect("the identity is a uuid"),
                        ],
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
                CallerMappings::of(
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
    completed_memberships: &[&str],
) -> (LoopbackTransport, SessionTask) {
    let (server, mut client) = loopback();
    let serving = Arc::clone(manager);
    let task = tokio::spawn(async move { serving.serve(server).await });
    let mut handshake = Handshake::new(PROTOCOL_VERSION, "gone")
        .with_grant(connetto_core::messages::Grant::new(format!(
            "user:{}",
            connetto_test_harness::ids::user("gone")
        )))
        .with_cursor(resume)
        .with_cursor_subjects(core::iter::empty::<connetto_core::auth::ShareLinkKey>());
    handshake.completed_memberships = completed_memberships
        .iter()
        .map(|table| (*table).to_owned())
        .collect();
    client
        .send_control(ControlMessage::Handshake(handshake))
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

async fn expect_membership_reads(client: &mut LoopbackTransport, completed_memberships: &[&str]) {
    let mut mirrored = std::collections::BTreeSet::new();
    for _ in 0..2 {
        let ControlMessage::MembershipOpened(opened) = next_control(client).await else {
            panic!("expected membership announcement");
        };
        if !completed_memberships.contains(&opened.member_table.as_str()) {
            let ControlMessage::SnapshotBegin(begin) = next_control(client).await else {
                panic!("an incomplete membership needs a snapshot");
            };
            assert_eq!(begin.sub_id, opened.sub_id);
            let BulkMessage::SnapshotPatch(patch) = next_bulk(client).await else {
                panic!("expected membership snapshot data");
            };
            assert_eq!(patch.sub_id, opened.sub_id);
        }
        expect_catchup_end(client, &opened.sub_id).await;
        mirrored.insert(opened.member_table);
    }
    assert_eq!(
        mirrored,
        std::collections::BTreeSet::from([
            "order_members".to_owned(),
            "quantity_members".to_owned(),
        ])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_snapshots_incomplete_memberships_without_reusing_completion() {
    let fixture = acquire_fixture().await;
    tokio::time::timeout(Duration::from_secs(90), async {
        for completed_memberships in [&[][..], &["order_members"][..]] {
            let (manager, _script, events) = term_manager(&fixture).await;
            let (mut client, task) =
                term_client(&manager, cursor_of(&events[0]), completed_memberships).await;
            expect_patches_before_truncate(&mut client, &events[1..]).await;
            expect_catchup_end(&mut client, "orders").await;
            expect_membership_reads(&mut client, completed_memberships).await;
            client
                .send_control(ControlMessage::Unsubscribe(
                    connetto_core::messages::Unsubscribe {
                        sub_id: "orders".to_owned(),
                    },
                ))
                .await
                .expect("unsubscribe term");
            let mut closed = std::collections::BTreeSet::new();
            for _ in 0..2 {
                let ControlMessage::MembershipClosed(ended) = next_control(&mut client).await
                else {
                    panic!("ending the term closes its memberships");
                };
                closed.insert(ended.sub_id);
            }
            assert_eq!(
                closed,
                std::collections::BTreeSet::from([
                    ORDER_MEMBERS.to_owned(),
                    "connetto-membership:quantity_members".to_owned(),
                ])
            );
            client
                .send_control(ControlMessage::Subscribe(Subscribe {
                    snapshot_complete: true,
                    sub_id: "orders".to_owned(),
                    spec: SubscriptionSpec::new(TERM_QUERY),
                }))
                .await
                .expect("reopen term");
            expect_patches_before_truncate(&mut client, &events[1..]).await;
            expect_catchup_end(&mut client, "orders").await;
            expect_membership_reads(&mut client, &[]).await;
            client.close().await.expect("close peer");
            tokio::time::timeout(WAIT, task)
                .await
                .expect("session finishes before deadline")
                .expect("session did not panic")
                .expect("session closed cleanly");
        }
    })
    .await
    .expect("membership reconnect completes before deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fatal_during_membership_catchup_opens_no_next_membership() {
    let fixture = acquire_fixture().await;
    tokio::time::timeout(Duration::from_secs(90), async {
        let (manager, script, events) = term_manager(&fixture).await;
        let (arrived, release) = hold_page(&script);
        let (mut client, task) = term_client(
            &manager,
            cursor_of(&events[0]),
            &["order_members", "quantity_members"],
        )
        .await;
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
        let (mut client, task) = term_client(
            &manager,
            cursor_of(&events[0]),
            &["order_members", "quantity_members"],
        )
        .await;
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

/// Every frame up to the answer of a ping sent now.
async fn frames_through_pong(client: &mut LoopbackTransport, nonce: u64) -> Vec<IncomingFrame> {
    client
        .send_control(ControlMessage::Ping(Ping { nonce }))
        .await
        .expect("ping");
    let mut frames = Vec::new();
    loop {
        match next_frame_bounded(client).await {
            IncomingFrame::Control(ControlMessage::Pong(pong)) if pong.nonce == nonce => {
                return frames;
            }
            frame => frames.push(frame),
        }
    }
}

/// The membership announcements among `frames`, each table with its terms.
fn opened(frames: &[IncomingFrame]) -> Vec<(&str, Vec<&str>)> {
    frames
        .iter()
        .filter_map(|frame| match frame {
            IncomingFrame::Control(ControlMessage::MembershipOpened(opened)) => Some((
                opened.member_table.as_str(),
                opened.terms.iter().map(String::as_str).collect(),
            )),
            _ => None,
        })
        .collect()
}

/// The labels `frames` close, when they carry nothing else.
fn closed(frames: &[IncomingFrame]) -> Vec<&str> {
    frames
        .iter()
        .map(|frame| match frame {
            IncomingFrame::Control(ControlMessage::MembershipClosed(closed)) => {
                closed.sub_id.as_str()
            }
            other => panic!("only a membership's end answers an unsubscribe, got {other:?}"),
        })
        .collect()
}

async fn subscribe_members(client: &mut LoopbackTransport, sub_id: &str) {
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: sub_id.to_owned(),
            spec: SubscriptionSpec::new(MEMBERS_QUERY),
        }))
        .await
        .expect("subscribe");
}

async fn unsubscribe(client: &mut LoopbackTransport, sub_id: &str) {
    client
        .send_control(ControlMessage::Unsubscribe(
            connetto_core::messages::Unsubscribe {
                sub_id: sub_id.to_owned(),
            },
        ))
        .await
        .expect("unsubscribe");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_membership_names_its_terms_and_closes_with_the_last() {
    let fixture = acquire_fixture().await;
    tokio::time::timeout(Duration::from_secs(90), async {
        let (manager, _script, events) = term_manager(&fixture).await;
        let (mut client, _task) = term_client(
            &manager,
            cursor_of(&events[0]),
            &["order_members", "quantity_members"],
        )
        .await;
        let frames = frames_through_pong(&mut client, 1).await;
        assert_eq!(
            opened(&frames),
            [
                ("order_members", vec!["orders"]),
                ("quantity_members", vec!["orders"])
            ]
        );

        subscribe_members(&mut client, "members").await;
        let frames = frames_through_pong(&mut client, 2).await;
        assert_eq!(
            opened(&frames),
            [("order_members", vec!["members", "orders"])],
            "the frame names every term the open subscription serves"
        );

        unsubscribe(&mut client, "orders").await;
        assert_eq!(
            closed(&frames_through_pong(&mut client, 3).await),
            ["connetto-membership:quantity_members"],
            "the other term still reads order_members"
        );
        unsubscribe(&mut client, "members").await;
        assert_eq!(
            closed(&frames_through_pong(&mut client, 4).await),
            [ORDER_MEMBERS]
        );
    })
    .await
    .expect("the terms end before the deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_membership_reopened_after_its_end_is_sent_whole() {
    let fixture = acquire_fixture().await;
    tokio::time::timeout(Duration::from_secs(90), async {
        let (manager, _script, events) = term_manager(&fixture).await;
        let (mut client, _task) = term_client(
            &manager,
            cursor_of(&events[0]),
            &["order_members", "quantity_members"],
        )
        .await;
        let begins = |frames: &[IncomingFrame]| {
            frames
                .iter()
                .filter(|frame| {
                    matches!(frame, IncomingFrame::Control(ControlMessage::SnapshotBegin(begin))
                        if begin.sub_id == ORDER_MEMBERS)
                })
                .count()
        };
        let frames = frames_through_pong(&mut client, 1).await;
        assert_eq!(
            begins(&frames),
            0,
            "the client resumes with the rows it held"
        );
        unsubscribe(&mut client, "orders").await;
        assert_eq!(closed(&frames_through_pong(&mut client, 2).await).len(), 2);

        subscribe_members(&mut client, "members").await;
        let frames = frames_through_pong(&mut client, 3).await;
        assert_eq!(opened(&frames), [("order_members", vec!["members"])]);
        assert_eq!(
            begins(&frames),
            1,
            "the client dropped the rows when the subscription ended"
        );
    })
    .await
    .expect("the membership reopens before the deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_membership_ended_by_itself_is_closed() {
    let fixture = acquire_fixture().await;
    tokio::time::timeout(Duration::from_secs(90), async {
        let (manager, _script, events) = term_manager(&fixture).await;
        let (mut client, _task) = term_client(
            &manager,
            cursor_of(&events[0]),
            &["order_members", "quantity_members"],
        )
        .await;
        frames_through_pong(&mut client, 1).await;
        unsubscribe(&mut client, ORDER_MEMBERS).await;
        assert_eq!(
            closed(&frames_through_pong(&mut client, 2).await),
            [ORDER_MEMBERS]
        );
    })
    .await
    .expect("the membership ends before the deadline");
}
