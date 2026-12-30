use std::collections::BTreeSet;
use std::sync::OnceLock;

use sqlite_diff_rs::{ParsedDiffSet, PatchsetOp, Value};

use super::*;

diesel::table! {
    items (id) {
        id -> Int4,
        label -> Text,
    }
}

type CheckpointManager = Arc<SessionManager<SnapshotAtLogPosition, RosterAuth, ConnettoDefaults>>;

struct SnapshotAtLogPosition {
    inner: connetto_server::PgSnapshotSource,
    cursor: Arc<OnceLock<Cursor>>,
}

impl SnapshotSource for SnapshotAtLogPosition {
    type Error = <connetto_server::PgSnapshotSource as SnapshotSource>::Error;

    async fn estimate(
        &self,
        sql: &str,
        binds: &[subql::backend::Value<subql::backend::Postgres>],
        caller: &Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        self.inner.estimate(sql, binds, caller).await
    }

    async fn snapshot_page(
        &self,
        sql: &str,
        binds: &[subql::backend::Value<subql::backend::Postgres>],
        caller: &Principal,
        page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        let mut page = self.inner.snapshot_page(sql, binds, caller, page).await?;
        page.cursor = self.cursor.get().expect("the fixture has a cursor").clone();
        Ok(page)
    }
}

async fn manager(fixture: &Fixture, credits: u32) -> (CheckpointManager, Cursor) {
    crate::share_link_fixture::seed(fixture).await;
    fixture
        .setup(&[
            "DROP TABLE IF EXISTS items CASCADE",
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_reader') THEN CREATE ROLE app_reader LOGIN PASSWORD 'app_reader'; END IF; END $$",
            "CREATE TABLE items (id INT PRIMARY KEY, label TEXT)",
            "ALTER TABLE items ENABLE ROW LEVEL SECURITY",
            "CREATE POLICY items_p ON items USING (label = 'public' OR EXISTS (SELECT 1 FROM resources WHERE resources.namespace_id = 'a18f0000-0000-4000-8000-000000000000'::uuid AND resources.id::text = items.label))",
            "GRANT USAGE ON SCHEMA public TO app_reader",
            "GRANT SELECT ON items TO app_reader",
        ])
        .await;
    fixture
        .setup_roles(connetto_test_harness::FIXTURE_ROLES)
        .await;
    {
        use diesel::ExpressionMethods as _;
        use diesel_async::RunQueryDsl as _;
        let mut connection = fixture.admin().get().await.expect("fixture connection");
        diesel::insert_into(items::table)
            .values([
                (
                    items::id.eq(1),
                    items::label.eq("a18f0000-0000-4000-8001-000000000001"),
                ),
                (
                    items::id.eq(2),
                    items::label.eq("a18f0000-0000-4000-8001-000000000002"),
                ),
                (items::id.eq(3), items::label.eq("public")),
            ])
            .execute(&mut connection)
            .await
            .expect("seed items");
    }
    let reader = connetto_test_harness::pool_for(&connetto_test_harness::with_user(
        fixture.admin_url(),
        "app_reader",
        "app_reader",
    ))
    .await;
    let cursor = Arc::new(OnceLock::new());
    let catalog = crate::share_link_fixture::catalog(PG_DDL);
    let manager = ManagerBuilder::new(
        Materializer::builder(connetto_test_harness::catalog(&catalog))
            .build()
            .expect("materializer"),
        SnapshotAtLogPosition {
            inner: connetto_server::PgSnapshotSource::new(
                reader,
                connetto_test_harness::catalog(PG_DDL),
            )
            .expect("RLS snapshot source")
            .with_kind_roles(connetto_core::KindRoles::default()),
            cursor: Arc::clone(&cursor),
        },
        RosterAuth::granting_nobody(crate::served_tables(&catalog)),
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(
            fixture.admin().clone(),
            connetto_test_harness::catalog(PG_DDL),
        ),
    )
    .with_oplog(InMemoryOplog::default())
    .with_session(SessionConfig::new().with_initial_credits(credits))
    .build();
    let mut feed = ChangeFeed::default();
    let items = feed.table("items", &["id"]);
    let (events, _) = feed.commit([
        items.insert(&[("id", "1"), ("label", "key:a")]),
        items.insert(&[("id", "2"), ("label", "key:b")]),
        items.insert(&[("id", "3"), ("label", "public")]),
    ]);
    let mut at = None;
    for event in events {
        manager
            .dispatch_event(&event)
            .await
            .expect("dispatch event");
        at = event.checkpoint();
    }
    let position = Cursor::new(
        Position {
            system: TimelineHistory::default().system(),
            timeline: 1,
            at: at.expect("source position"),
        }
        .to_cursor_bytes(),
    );
    cursor.set(position.clone()).expect("initialize cursor");
    (manager, position)
}

async fn connect(
    manager: &CheckpointManager,
    keys: &[&str],
    resume: Option<(&Cursor, Option<&[&str]>)>,
) -> LoopbackTransport {
    let (server_end, mut client) = loopback();
    let server = Arc::clone(manager);
    tokio::spawn(async move { server.serve(server_end).await });
    let mut handshake = Handshake::new(PROTOCOL_VERSION, "checkpoint")
        .with_grants(keys.iter().map(|key| Grant::new(*key)));
    if let Some((cursor, subjects)) = resume {
        handshake = handshake.with_cursor(cursor.clone());
        if let Some(subjects) = subjects {
            handshake = handshake.with_cursor_subjects(
                subjects
                    .iter()
                    .map(|subject| serde_json::from_str(subject).expect("share link")),
            );
        }
    }
    client
        .send_control(ControlMessage::Handshake(handshake))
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
    client
}

fn ids(payload: &[u8]) -> BTreeSet<i64> {
    let bytes = zstd::decode_all(payload).expect("decompress snapshot");
    let ParsedDiffSet::Patchset(set) = ParsedDiffSet::parse(&bytes).expect("patchset") else {
        panic!("a snapshot carries a patchset");
    };
    set.iter()
        .filter_map(|op| match op {
            PatchsetOp::Insert { values, .. } => match values.first() {
                Some(Value::Integer(id)) => Some(*id),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

async fn read_query(
    client: &mut LoopbackTransport,
    label: &str,
    sql: &str,
    nonce: u64,
) -> (BTreeSet<i64>, bool) {
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: label.to_owned(),
            spec: SubscriptionSpec::new(sql),
        }))
        .await
        .expect("send subscription");
    client
        .send_control(ControlMessage::Ping(Ping { nonce }))
        .await
        .expect("send replay fence");
    let mut rows = BTreeSet::new();
    let mut resynced = false;
    loop {
        match next_frame(client).await {
            IncomingFrame::Bulk(BulkMessage::SnapshotPatch(patch)) => {
                assert_eq!(patch.sub_id, label);
                rows.extend(ids(&patch.patchset_zstd));
            }
            IncomingFrame::Control(ControlMessage::FullResyncRequired(notice)) => {
                assert_eq!(notice.sub_id, label);
                assert_eq!(notice.reason, FullResyncReason::AuthorizationChange);
                resynced = true;
            }
            IncomingFrame::Control(ControlMessage::Pong(pong)) if pong.nonce == nonce => {
                return (rows, resynced);
            }
            _ => {}
        }
    }
}

async fn swap_without_credit(client: &mut LoopbackTransport, id: &str, keys: &[&str]) {
    swap(client, id, keys).await;
    loop {
        match next_frame(client).await {
            IncomingFrame::Control(ControlMessage::ShareKeysReplaced(answer)) => {
                assert_eq!(answer.request_id, id);
                return;
            }
            IncomingFrame::Bulk(_) | IncomingFrame::Control(ControlMessage::SnapshotEnd(_)) => {
                panic!("replacement delivery waits for credit");
            }
            IncomingFrame::Control(_) => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_known_empty_checkpoint_retains_ordinary_catchup() {
    let fixture = Fixture::acquire().await;
    let (manager, cursor) = manager(&fixture, 1).await;
    let mut original = connect(&manager, &[], None).await;
    assert_eq!(
        read_query(&mut original, "items", "SELECT * FROM items", 103)
            .await
            .0,
        BTreeSet::from([3]),
    );
    drop(original);

    let mut resumed = connect(&manager, &[], Some((&cursor, Some(&[])))).await;
    let (rows, resynced) = read_query(&mut resumed, "items", "SELECT * FROM items", 104).await;
    assert!(!resynced);
    assert!(rows.is_empty(), "no changes follow the covered cursor");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unfinished_replacements_restore_each_subscription_after_repeated_key_changes() {
    let fixture = Fixture::acquire().await;
    let (manager, cursor) = manager(&fixture, 2).await;
    let left = "SELECT * FROM items WHERE id < 3";
    let right = "SELECT * FROM items WHERE id > 1";
    let mut original = connect(
        &manager,
        &[r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000001"}"#],
        None,
    )
    .await;
    assert_eq!(
        read_query(&mut original, "left", left, 105).await.0,
        BTreeSet::from([1])
    );
    assert_eq!(
        read_query(&mut original, "right", right, 106).await.0,
        BTreeSet::from([3])
    );
    swap_without_credit(
        &mut original,
        "to-b",
        &[r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000002"}"#],
    )
    .await;
    drop(original);

    let mut first = connect(
        &manager,
        &[r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000002"}"#],
        Some((&cursor, None)),
    )
    .await;
    assert_eq!(
        read_query(&mut first, "left", left, 107).await,
        (BTreeSet::from([2]), true)
    );
    assert_eq!(
        read_query(&mut first, "right", right, 108).await,
        (BTreeSet::from([2, 3]), true)
    );
    swap_without_credit(
        &mut first,
        "to-a",
        &[r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000001"}"#],
    )
    .await;
    swap_without_credit(
        &mut first,
        "back-to-b",
        &[r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000002"}"#],
    )
    .await;
    drop(first);

    let mut second = connect(
        &manager,
        &[r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000002"}"#],
        Some((&cursor, None)),
    )
    .await;
    assert_eq!(
        read_query(&mut second, "left", left, 109).await,
        (BTreeSet::from([2]), true)
    );
    assert_eq!(
        read_query(&mut second, "right", right, 110).await,
        (BTreeSet::from([2, 3]), true)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_change_invalidates_known_coverage_for_subscriptions_replayed_later() {
    let fixture = Fixture::acquire().await;
    let (manager, cursor) = manager(&fixture, 2).await;
    let public = "SELECT * FROM items WHERE id = 3";
    let private = "SELECT * FROM items WHERE id < 3";
    let mut original = connect(
        &manager,
        &[r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000002"}"#],
        None,
    )
    .await;
    assert_eq!(
        read_query(&mut original, "public", public, 301).await.0,
        BTreeSet::from([3]),
    );
    assert_eq!(
        read_query(&mut original, "private", private, 302).await.0,
        BTreeSet::from([2]),
    );
    drop(original);

    let mut resumed = connect(
        &manager,
        &[r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000002"}"#],
        Some((
            &cursor,
            Some(&[r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000002"}"#]),
        )),
    )
    .await;
    assert_eq!(
        read_query(&mut resumed, "public", public, 303).await,
        (BTreeSet::new(), false),
    );
    for (id, key) in [
        (
            "away",
            r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000001"}"#,
        ),
        (
            "back",
            r#"{"namespace_id":"a18f0000-0000-4000-8000-000000000000","id":"a18f0000-0000-4000-8002-000000000002"}"#,
        ),
    ] {
        swap(&mut resumed, id, &[key]).await;
        controls_until(&mut resumed, is_answer(id)).await;
    }
    resumed
        .send_control(ControlMessage::AckCredits(AckCredits { credits: 4 }))
        .await
        .expect("credit the late subscription");
    assert_eq!(
        read_query(&mut resumed, "private", private, 304).await,
        (BTreeSet::from([2]), true),
    );
}
