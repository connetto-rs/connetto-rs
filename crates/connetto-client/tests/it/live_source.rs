//! The loop every framework hook runs over a live source (R116).

use connetto_client::{
    ClientBuilder, ClientError, ClientEvent, ConnettoClient, DataDir, Lifetime, LiveHandle,
    LiveQuery, LiveSource, LiveSpec, MemoryRefreshStore, SyncSchema, Watchable, follow,
};
use connetto_core::messages::{
    ControlMessage, DurableAlert, DurableAnswer, DurableBoundary, DurableCause, DurableChanged,
    DurableDeclare, DurableListAnswer, DurableOutcome, DurableRefusal, DurableRetired,
    DurableState, FullResyncReason, FullResyncRequired, Pong, Retirement, SnapshotBegin,
    SnapshotEnd, SubscriptionSpec, TabDeclaration, TabDeclarationConflict, TabDeclare,
    TabDeclareAnswer, TabDeclareOutcome, TabRelease,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::traits::IncomingFrame;
use connetto_core::traits::{MaybeSend, Transport};
use diesel::prelude::*;
use tempfile::{TempDir, tempdir};
use tokio::sync::{mpsc, oneshot};

use super::support::{NeverDial, Script};

const DDL: &str = "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)";
/// A device-private tier, so the test can add a table the drain refuses.
const TIER_DDL: &str = "CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT)";

/// The bound on every wait, which only detects a hang.
const BOUND: core::time::Duration = core::time::Duration::from_secs(5);

diesel::table! {
    /// Synced test table.
    items (id) {
        /// Item identifier, the primary key
        id -> Integer,
        /// Optional item label
        label -> Nullable<Text>,
    }
}

#[derive(Queryable, Selectable, Debug, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[diesel(table_name = items)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Item {
    id: i32,
    label: Option<String>,
}

/// Every item, by id.
#[derive(serde::Serialize, serde::Deserialize)]
struct AllItems;

impl LiveSpec for AllItems {
    const NAME: &'static str = "all_items";
    type Row = Item;
    type Handle = LiveQuery<Item>;

    fn query<T>(&self) -> impl Watchable<T, Item, Handle = LiveQuery<Item>> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        items::table.order(items::id)
    }
}

/// A running client that never reaches a server, with its pump spawned.
async fn offline_client(dir: &TempDir) -> ConnettoClient<Script> {
    let credential = super::support::held("tester");
    let store = super::support::key_store(&credential).await;
    let schema = local_schema();
    let conn = ClientBuilder::new(schema, NeverDial::<Script>::default())
        .signed_in(credential)
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .open_driven()
        .await
        .expect("open with no server");
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    client
}

fn local_schema() -> SyncSchema {
    SyncSchema::new(
        SchemaBundle::new(
            "-- connetto:major 1",
            "",
            connetto_core::ReplicaCopy::new(
                DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some(TIER_DDL),
        )
        .expect("the source declares major 1"),
    )
}

/// Follow every item on its own task, its snapshots and its ending error on
/// the returned channels.
fn spawn_follow(
    client: &ConnettoClient<Script>,
) -> (
    tokio::task::JoinHandle<()>,
    mpsc::UnboundedReceiver<Vec<Item>>,
    oneshot::Receiver<ClientError>,
) {
    let (snapshot_sender, snapshots) = mpsc::unbounded_channel();
    let (failure_sender, failure) = oneshot::channel();
    let following = tokio::spawn(follow(
        client.clone(),
        AllItems,
        connetto_client::Lifetime::Element,
        move |rows, retirement| {
            assert_eq!(retirement, None);
            snapshot_sender
                .send(rows)
                .expect("the test holds the receiver");
        },
        move |error| {
            failure_sender
                .send(error)
                .expect("the test holds the receiver");
        },
    ));
    (following, snapshots, failure)
}

async fn next_snapshot(snapshots: &mut mpsc::UnboundedReceiver<Vec<Item>>) -> Vec<Item> {
    tokio::time::timeout(BOUND, snapshots.recv())
        .await
        .expect("a snapshot within the bound")
        .expect("the loop holds the sender")
}

/// The loop writes the first snapshot and each change, then the error that
/// ends the feed, and returns.
#[tokio::test]
async fn follow_writes_each_snapshot_then_the_error_that_ends_the_feed() {
    let dir = tempdir().expect("temp dir");
    let client = offline_client(&dir).await;
    let (following, mut snapshots, failure) = spawn_follow(&client);

    assert_eq!(next_snapshot(&mut snapshots).await, Vec::new());
    client
        .with_conn(|conn| {
            diesel::insert_into(items::table)
                .values((items::id.eq(1), items::label.eq("first")))
                .execute(conn.conn())
        })
        .await
        .expect("gate not locked")
        .expect("insert");
    assert_eq!(
        next_snapshot(&mut snapshots).await,
        vec![Item {
            id: 1,
            label: Some("first".to_owned()),
        }]
    );

    // A keyless tier table stops the pump at its next drain, as a fault does.
    client
        .with_conn(|conn| {
            diesel::connection::SimpleConnection::batch_execute(
                conn.conn(),
                "CREATE TABLE connetto_local.loose (label TEXT)",
            )
        })
        .await
        .expect("gate not locked")
        .expect("the application creates its own table");
    let ended = tokio::time::timeout(BOUND, failure)
        .await
        .expect("the ending error within the bound")
        .expect("the loop writes the ending error");
    assert!(
        matches!(ended, ClientError::Stopped(_)),
        "the stopped pump ends the feed: {ended:?}"
    );
    tokio::time::timeout(BOUND, following)
        .await
        .expect("the loop returns within the bound")
        .expect("the loop does not panic");
    assert!(
        snapshots.recv().await.is_none(),
        "nothing is written after the ending error"
    );
}

/// Dropping the loop, as a framework does when its component goes, releases
/// the watch it followed.
#[tokio::test]
async fn dropping_the_loop_releases_its_watch() {
    let dir = tempdir().expect("temp dir");
    let client = offline_client(&dir).await;
    let mut events = client.events();
    let (following, mut snapshots, _failure) = spawn_follow(&client);
    next_snapshot(&mut snapshots).await;
    let declared: Vec<String> = client
        .with_conn(|conn| conn.declared_subscriptions().expect("declared"))
        .await
        .expect("gate not locked")
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    let [watch] = declared.as_slice() else {
        panic!("the loop declares one watch: {declared:?}");
    };

    following.abort();
    let released = tokio::time::timeout(BOUND, async {
        loop {
            if let ClientEvent::WatchReleased { sub_id } = events.recv().await.expect("events") {
                return sub_id;
            }
        }
    })
    .await
    .expect("a watch released within the bound");
    assert_eq!(&released, watch);
}

#[tokio::test]
async fn stored_source_release_retires_handles_and_removes_the_listing() {
    let directory = tempdir().expect("directory");
    let client = offline_client(&directory).await;
    let mut handle = LiveSource::subscribe(&client, AllItems, Lifetime::Kept)
        .await
        .expect("stored");
    assert_eq!(
        LiveSource::declarations(&client).await.expect("listing"),
        vec![("all_items".to_owned(), "null".to_owned())]
    );
    LiveSource::release(&client, &AllItems)
        .await
        .expect("release");
    tokio::time::timeout(BOUND, async {
        while handle.retirement() != Some(Retirement::Retired(DurableCause::Released)) {
            handle.changed().await.expect("retirement");
        }
    })
    .await
    .expect("released within bound");
    assert_eq!(
        LiveSource::declarations(&client).await.expect("listing"),
        []
    );
    LiveSource::release(&client, &AllItems)
        .await
        .expect("unknown release");
}

#[tokio::test]
async fn anonymous_client_refuses_stored_lifetimes_but_allows_app_handles() {
    let connection =
        ClientBuilder::new(super::support::bundle(DDL), NeverDial::<Script>::default())
            .open_driven()
            .expect("anonymous replica");
    let (client, pump) = ConnettoClient::with_pump(connection);
    let pump = tokio::spawn(pump);
    for lifetime in [Lifetime::Kept, Lifetime::Waking(DurableAlert::App)] {
        assert!(matches!(
            client.live(AllItems, lifetime).await,
            Err(ClientError::DeclarationNeedsLogin)
        ));
    }
    let first = client.live(AllItems, Lifetime::App).await.expect("app");
    let second = client
        .live(AllItems, Lifetime::App)
        .await
        .expect("same app");
    assert_eq!(first.snapshot(), second.snapshot());
    assert_eq!(client.declarations().await.expect("listing"), []);
    pump.abort();
}

#[tokio::test]
async fn worker_keeps_local_queries_but_refuses_waking_them() {
    let mut worker = ClientBuilder::new(local_schema(), NeverDial::<Script>::default())
        .signed_in(super::support::held("worker"))
        .open_driven()
        .expect("worker");
    let mut request = tab_declaration(Lifetime::Waking(DurableAlert::App));
    request.spec = SubscriptionSpec::new("SELECT * FROM connetto_local.drafts");
    assert!(matches!(
        worker.declare_for_tab(request.clone()).await.outcome,
        TabDeclareOutcome::Refused(_)
    ));
    assert_eq!(worker.declarations().expect("listing"), []);
    request.lifetime = Lifetime::Kept;
    assert_eq!(
        worker.declare_for_tab(request).await.outcome,
        TabDeclareOutcome::Stored(None)
    );
    assert_eq!(
        worker.declarations().expect("listing"),
        vec![("all_items".to_owned(), "null".to_owned())]
    );
}

fn tab_declaration(lifetime: Lifetime) -> TabDeclare {
    TabDeclare {
        request_id: "declaration-worker".to_owned(),
        name: "all_items".to_owned(),
        key: "null".to_owned(),
        spec: SubscriptionSpec::new("SELECT * FROM items"),
        lifetime,
    }
}

#[tokio::test]
async fn worker_refuses_anonymous_and_nonstored_tab_declarations() {
    let mut anonymous =
        ClientBuilder::new(super::support::bundle(DDL), NeverDial::<Script>::default())
            .open_driven()
            .expect("anonymous");
    assert_eq!(
        anonymous
            .declare_for_tab(tab_declaration(Lifetime::Kept))
            .await,
        TabDeclareAnswer {
            request_id: "declaration-worker".to_owned(),
            outcome: TabDeclareOutcome::Anonymous,
        }
    );
    let mut worker =
        ClientBuilder::new(super::support::bundle(DDL), NeverDial::<Script>::default())
            .signed_in(super::support::held("worker"))
            .open_driven()
            .expect("worker");
    for lifetime in [Lifetime::Element, Lifetime::App] {
        assert!(matches!(
            worker.declare_for_tab(tab_declaration(lifetime)).await.outcome,
            TabDeclareOutcome::Refused(detail) if detail.contains("only a Kept or Waking")
        ));
    }
    assert_eq!(worker.declarations().expect("listing"), []);
}

#[tokio::test]
async fn worker_redeclaration_keeps_one_listing_and_release_removes_its_cause() {
    let mut worker =
        ClientBuilder::new(super::support::bundle(DDL), NeverDial::<Script>::default())
            .signed_in(super::support::held("worker"))
            .open_driven()
            .expect("worker");
    for lifetime in [
        Lifetime::Kept,
        Lifetime::Kept,
        Lifetime::Waking(DurableAlert::App),
        Lifetime::Waking(DurableAlert::Fixed("changed".to_owned())),
        Lifetime::Kept,
    ] {
        let mut request = tab_declaration(lifetime);
        request.spec = SubscriptionSpec::new("SELECT * FROM items WHERE id > 0");
        assert_eq!(
            worker.declare_for_tab(request).await.outcome,
            TabDeclareOutcome::Stored(None)
        );
        assert_eq!(
            worker.declaration_causes().expect("causes"),
            vec![TabDeclaration {
                name: "all_items".to_owned(),
                key: "null".to_owned(),
                retirement: None,
            }]
        );
    }
    for _ in 0..2 {
        assert_eq!(
            worker
                .release_for_tab(TabRelease {
                    request_id: "release-worker".to_owned(),
                    name: "all_items".to_owned(),
                    key: "null".to_owned(),
                })
                .await,
            TabDeclareAnswer {
                request_id: "release-worker".to_owned(),
                outcome: TabDeclareOutcome::Stored(Some(Retirement::Retired(
                    DurableCause::Released
                ))),
            }
        );
        assert_eq!(worker.declarations().expect("listing"), []);
        assert_eq!(worker.declaration_causes().expect("causes"), []);
    }
}

#[tokio::test]
async fn relay_declaration_answers_preserve_caller_errors() {
    for outcome in [
        TabDeclareOutcome::Locked,
        TabDeclareOutcome::Anonymous,
        TabDeclareOutcome::Refused("worker refusal".to_owned()),
    ] {
        let (client, script, pump) =
            super::support::relay_tab_of(super::support::bundle(DDL)).await;
        let call = {
            let client = client.clone();
            tokio::spawn(async move { client.live(AllItems, Lifetime::Kept).await })
        };
        let request = tokio::time::timeout(
            BOUND,
            script.until_sent(1, |message| match message {
                ControlMessage::TabDeclare(request) => Some(request.clone()),
                _ => None,
            }),
        )
        .await
        .expect("declaration request");
        assert_eq!(request.name, "all_items");
        assert_eq!(request.key, "null");
        assert_eq!(request.lifetime, Lifetime::Kept);
        script.say(IncomingFrame::Control(ControlMessage::TabDeclareAnswer(
            TabDeclareAnswer {
                request_id: request.request_id,
                outcome: outcome.clone(),
            },
        )));
        let result = tokio::time::timeout(BOUND, call)
            .await
            .expect("answer")
            .expect("task");
        match outcome {
            TabDeclareOutcome::Locked => assert!(matches!(result, Err(ClientError::Locked))),
            TabDeclareOutcome::Anonymous => {
                assert!(matches!(result, Err(ClientError::DeclarationNeedsLogin)));
            }
            TabDeclareOutcome::Refused(expected) => {
                assert!(matches!(result, Err(ClientError::Session(actual)) if actual == expected));
            }
            TabDeclareOutcome::Stored(_) => unreachable!(),
        }
        assert_eq!(client.declarations().await.expect("listing"), []);
        pump.abort();
    }
}

#[tokio::test]
async fn relay_release_refusal_leaves_the_declaration_listed() {
    let (client, script, pump) = super::support::relay_tab_of(super::support::bundle(DDL)).await;
    let mut events = client.events();
    script.say(IncomingFrame::Control(ControlMessage::TabDeclaration(
        TabDeclaration {
            name: "all_items".to_owned(),
            key: "null".to_owned(),
            retirement: None,
        },
    )));
    tokio::time::timeout(BOUND, async {
        loop {
            if let ClientEvent::Declaration { name, key, .. } = events.recv().await.expect("event")
                && name == "all_items"
                && key == "null"
            {
                break;
            }
        }
    })
    .await
    .expect("listed event");
    let release = {
        let client = client.clone();
        tokio::spawn(async move { client.release(&AllItems).await })
    };
    let request = tokio::time::timeout(
        BOUND,
        script.until_sent(1, |message| match message {
            ControlMessage::TabRelease(request) => Some(request.clone()),
            _ => None,
        }),
    )
    .await
    .expect("release request");
    script.say(IncomingFrame::Control(ControlMessage::TabDeclareAnswer(
        TabDeclareAnswer {
            request_id: request.request_id,
            outcome: TabDeclareOutcome::Refused("release refused".to_owned()),
        },
    )));
    assert!(matches!(
        tokio::time::timeout(BOUND, release).await.expect("answer").expect("task"),
        Err(ClientError::Session(detail)) if detail == "release refused"
    ));
    assert_eq!(
        client.declarations().await.expect("listing"),
        vec![("all_items".to_owned(), "null".to_owned())]
    );
    pump.abort();
}

#[tokio::test]
async fn relay_send_failures_do_not_store_or_release_declarations_locally() {
    let script = Script::default();
    script.say(super::support::handshake_ack());
    let mut connection = ClientBuilder::new(
        super::support::bundle(DDL).relay_mirror(),
        NeverDial::<Script>::default(),
    )
    .with_client_id("tab")
    .open_driven()
    .expect("mirror");
    connection
        .attach(script.clone())
        .await
        .expect("relay connected");
    let (client, _pump) = ConnettoClient::with_pump(connection);
    let handle = client.live(AllItems, Lifetime::App).await.expect("handle");
    script.hang_up();
    assert!(matches!(
        tokio::time::timeout(BOUND, client.live(AllItems, Lifetime::Kept))
            .await
            .expect("declaration send bound"),
        Err(ClientError::Transport(_))
    ));
    assert!(matches!(
        tokio::time::timeout(BOUND, client.release(&AllItems))
            .await
            .expect("release send bound"),
        Err(ClientError::Transport(_))
    ));
    assert_eq!(client.declarations().await.expect("listing"), []);
    assert_eq!(handle.retirement(), None);
    assert_eq!(
        script.sent(|message| match message {
            ControlMessage::TabDeclare(request) => Some(request.name.clone()),
            ControlMessage::TabRelease(request) => Some(request.name.clone()),
            _ => None,
        }),
        vec!["all_items".to_owned(), "all_items".to_owned()]
    );
}

#[tokio::test]
async fn relay_disconnection_fails_the_pending_declaration() {
    let (client, script, pump) = super::support::relay_tab_of(super::support::bundle(DDL)).await;
    let call = {
        let client = client.clone();
        tokio::spawn(async move { client.live(AllItems, Lifetime::Kept).await })
    };
    tokio::time::timeout(
        BOUND,
        script.until_sent(1, |message| match message {
            ControlMessage::TabDeclare(request) => Some(request.request_id.clone()),
            _ => None,
        }),
    )
    .await
    .expect("declaration request");
    script.hang_up();
    assert!(matches!(
        tokio::time::timeout(BOUND, call)
            .await
            .expect("disconnection")
            .expect("task"),
        Err(ClientError::Transport(_))
    ));
    pump.abort();
}

#[tokio::test]
async fn releasing_an_unanswered_waking_declaration_reports_a_replacement_conflict() {
    let script = durable_script();
    let connection = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(script.clone()),
    )
    .signed_in(super::support::held("worker"))
    .connect_driven()
    .await
    .expect("connected");
    let (client, pump) = ConnettoClient::with_pump(connection);
    let pump = tokio::spawn(pump);
    let mut events = client.events();
    let mut handle = client
        .live(AllItems, Lifetime::Waking(DurableAlert::App))
        .await
        .expect("waking");
    let request = tokio::time::timeout(
        BOUND,
        script.until_sent(1, |message| match message {
            ControlMessage::DurableDeclare(request) => Some(request.clone()),
            _ => None,
        }),
    )
    .await
    .expect("declaration request");
    client
        .release(&AllItems)
        .await
        .expect("release while pending");
    client.release(&AllItems).await.expect("repeated release");
    assert_eq!(client.declarations().await.expect("listing"), []);
    script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: request.request_id,
            outcome: DurableOutcome::Declared { instance: 73 },
        },
    )));
    let release = tokio::time::timeout(
        BOUND,
        script.until_sent(1, |message| match message {
            ControlMessage::DurableRelease(request) => Some(request.clone()),
            _ => None,
        }),
    )
    .await
    .expect("instance release");
    assert_eq!(release.observed, 73);
    assert_eq!(release.name, AllItems::NAME);
    script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: release.request_id,
            outcome: DurableOutcome::Conflict { current: 74 },
        },
    )));
    tokio::time::timeout(BOUND, async {
        loop {
            if let ClientEvent::DeclarationConflict { name, key, current } =
                events.recv().await.expect("event")
            {
                assert_eq!(
                    (name.as_str(), key.as_str(), current),
                    ("all_items", "null", 74)
                );
                break;
            }
        }
    })
    .await
    .expect("replacement conflict");
    tokio::time::timeout(BOUND, async {
        while handle.retirement() != Some(Retirement::Retired(DurableCause::Released)) {
            handle.changed().await.expect("retirement");
        }
    })
    .await
    .expect("released handle");
    assert_eq!(client.declarations().await.expect("listing"), []);
    pump.abort();
}

#[derive(serde::Deserialize)]
struct UnserializableItems;

impl serde::Serialize for UnserializableItems {
    fn serialize<Serializer>(
        &self,
        _serializer: Serializer,
    ) -> Result<Serializer::Ok, Serializer::Error>
    where
        Serializer: serde::Serializer,
    {
        Err(serde::ser::Error::custom("invalid declaration key"))
    }
}

impl LiveSpec for UnserializableItems {
    const NAME: &'static str = "unserializable_items";
    type Row = Item;
    type Handle = LiveQuery<Item>;

    fn query<T>(&self) -> impl Watchable<T, Item, Handle = LiveQuery<Item>> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        items::table.order(items::id)
    }
}

#[tokio::test]
async fn unserializable_specs_cannot_create_or_release_stored_declarations() {
    let directory = tempdir().expect("directory");
    let client = offline_client(&directory).await;
    let element = client
        .live(UnserializableItems, Lifetime::Element)
        .await
        .expect("element");
    assert_eq!(element.rows(), []);
    assert!(matches!(
        client.live(UnserializableItems, Lifetime::Kept).await,
        Err(ClientError::Session(detail)) if detail.contains("invalid declaration key")
    ));
    assert!(matches!(
        client.release(&UnserializableItems).await,
        Err(ClientError::Session(detail)) if detail.contains("invalid declaration key")
    ));
    assert_eq!(client.declarations().await.expect("listing"), []);
}

fn durable_script() -> Script {
    let script = Script::default();
    let IncomingFrame::Control(ControlMessage::HandshakeAck(mut acknowledgement)) =
        super::support::handshake_ack()
    else {
        unreachable!();
    };
    acknowledgement.durable = true;
    script.say(IncomingFrame::Control(ControlMessage::HandshakeAck(
        acknowledgement,
    )));
    script
}

async fn answered_through(
    worker: &mut connetto_client::ConnettoConnection<Script>,
    script: &Script,
    nonce: u64,
) {
    script.say(IncomingFrame::Control(ControlMessage::Pong(Pong { nonce })));
    tokio::time::timeout(BOUND, async {
        loop {
            if worker.pump_one().await.expect("pump") == (ClientEvent::Pong { nonce }) {
                break;
            }
        }
    })
    .await
    .expect("correlated answer");
    worker
        .process_share_keys(false)
        .await
        .expect("drive protocol work");
}

async fn declared_worker() -> (connetto_client::ConnettoConnection<Script>, Script) {
    let script = durable_script();
    let mut worker = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(script.clone()),
    )
    .signed_in(super::support::held("worker"))
    .connect_driven()
    .await
    .expect("connected");
    assert_eq!(
        worker
            .declare_for_tab(tab_declaration(Lifetime::Waking(DurableAlert::App)))
            .await
            .outcome,
        TabDeclareOutcome::Stored(None)
    );
    let request = last_declare(&script);
    script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: request.request_id,
            outcome: DurableOutcome::Declared { instance: 73 },
        },
    )));
    answered_through(&mut worker, &script, 401).await;
    (worker, script)
}

fn last_declare(script: &Script) -> DurableDeclare {
    script
        .sent(|message| match message {
            ControlMessage::DurableDeclare(request) => Some(request.clone()),
            _ => None,
        })
        .pop()
        .expect("declaration sent")
}

fn tab_release() -> TabRelease {
    TabRelease {
        request_id: "release-worker".to_owned(),
        name: "all_items".to_owned(),
        key: "null".to_owned(),
    }
}

#[tokio::test]
async fn identical_waking_declarations_share_the_pending_and_accepted_server_instance() {
    let script = durable_script();
    let mut worker = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(script.clone()),
    )
    .signed_in(super::support::held("worker"))
    .connect_driven()
    .await
    .expect("connected");
    for _ in 0..2 {
        assert_eq!(
            worker
                .declare_for_tab(tab_declaration(Lifetime::Waking(DurableAlert::App)))
                .await
                .outcome,
            TabDeclareOutcome::Stored(None)
        );
    }
    let request = last_declare(&script);
    script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: request.request_id.clone(),
            outcome: DurableOutcome::Declared { instance: 73 },
        },
    )));
    answered_through(&mut worker, &script, 424).await;
    assert_eq!(
        worker
            .declare_for_tab(tab_declaration(Lifetime::Waking(DurableAlert::App)))
            .await
            .outcome,
        TabDeclareOutcome::Stored(None)
    );
    assert_eq!(
        script.sent(|message| match message {
            ControlMessage::DurableDeclare(request) => Some(request.request_id.clone()),
            _ => None,
        }),
        vec![request.request_id]
    );
    assert_eq!(
        worker.declarations().expect("listing"),
        vec![("all_items".to_owned(), "null".to_owned())]
    );
    assert_eq!(
        worker.release_for_tab(tab_release()).await.outcome,
        TabDeclareOutcome::Stored(Some(Retirement::Retired(DurableCause::Released)))
    );
    assert_eq!(
        script.sent(|message| match message {
            ControlMessage::DurableRelease(request) => Some(request.observed),
            _ => None,
        }),
        vec![73]
    );
}

#[tokio::test]
async fn waking_redeclaration_cancels_an_unsent_release_or_replaces_an_ended_instance() {
    for sent in [false, true] {
        let (mut worker, script) = declared_worker().await;
        if !sent {
            worker.disconnect();
        }
        assert_eq!(
            worker.release_for_tab(tab_release()).await.outcome,
            TabDeclareOutcome::Stored(Some(Retirement::Retired(DurableCause::Released)))
        );
        assert_eq!(
            worker
                .declare_for_tab(tab_declaration(Lifetime::Waking(DurableAlert::App)))
                .await
                .outcome,
            TabDeclareOutcome::Stored(None)
        );
        assert_eq!(
            worker.declarations().expect("listing"),
            vec![("all_items".to_owned(), "null".to_owned())]
        );
        if sent {
            let release = script
                .sent(|message| match message {
                    ControlMessage::DurableRelease(request) => Some(request.clone()),
                    _ => None,
                })
                .pop()
                .expect("release sent");
            script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
                DurableAnswer {
                    request_id: release.request_id,
                    outcome: DurableOutcome::Ended,
                },
            )));
            answered_through(&mut worker, &script, 402).await;
            let replacement = last_declare(&script);
            assert_eq!(replacement.observed, None);
            assert_eq!(replacement.alert, DurableAlert::App);
            assert_ne!(replacement.request_id, "release-worker");
        } else {
            let resumed = durable_script();
            worker.attach(resumed.clone()).await.expect("reconnect");
            answered_through(&mut worker, &resumed, 403).await;
            assert_eq!(
                resumed.sent(|message| match message {
                    ControlMessage::DurableRelease(request) => Some(request.observed),
                    _ => None,
                }),
                [] as [u64; 0]
            );
            assert_eq!(
                resumed.sent(|message| match message {
                    ControlMessage::DurableDeclare(request) => Some(request.observed),
                    _ => None,
                }),
                [] as [Option<u64>; 0]
            );
            let listed = resumed.sent(|message| match message {
                ControlMessage::DurableList(request) => Some(request.declarations.clone()),
                _ => None,
            });
            assert_eq!(listed[0][0].name, "all_items");
        }
    }
}

#[tokio::test]
async fn refused_replacements_preserve_the_stored_query_and_server_instance_until_retry() {
    use diesel::connection::SimpleConnection;

    for (operation, table) in [
        ("UPDATE", "_connetto_declaration"),
        ("UPDATE", "_connetto_subscription"),
        ("INSERT", "_connetto_declaration_hold"),
    ] {
        let (mut worker, script) = declared_worker().await;
        let subscriptions = worker.declared_subscriptions().expect("subscriptions");
        worker
            .conn()
            .batch_execute(&format!(
                "CREATE TEMP TRIGGER refuse_replacement BEFORE {operation} ON main.{table} \
                 BEGIN SELECT RAISE(ABORT, 'replacement storage refused'); END"
            ))
            .expect("install refusal");
        let mut request = tab_declaration(Lifetime::Waking(DurableAlert::Fixed(
            "replacement".to_owned(),
        )));
        request.spec = SubscriptionSpec::new("SELECT * FROM items WHERE id > 0");
        assert!(matches!(
            worker.declare_for_tab(request.clone()).await.outcome,
            TabDeclareOutcome::Refused(detail) if detail.contains("replacement storage refused")
        ));
        worker
            .conn()
            .batch_execute("DROP TRIGGER refuse_replacement")
            .expect("restore storage");
        assert_eq!(
            worker.declared_subscriptions().expect("subscriptions"),
            subscriptions
        );
        assert_eq!(
            worker.declaration_causes().expect("causes"),
            vec![TabDeclaration {
                name: request.name.clone(),
                key: request.key.clone(),
                retirement: None,
            }]
        );
        assert_eq!(
            worker.declare_for_tab(request.clone()).await.outcome,
            TabDeclareOutcome::Stored(None)
        );
        let replacement = last_declare(&script);
        assert_eq!(replacement.observed, Some(73));
        assert_eq!(replacement.spec, request.spec);
        assert_eq!(
            replacement.alert,
            DurableAlert::Fixed("replacement".to_owned())
        );
    }
}

#[tokio::test]
async fn changing_a_query_and_alert_replaces_the_observed_instance() {
    let (mut worker, script) = declared_worker().await;
    let mut request = tab_declaration(Lifetime::Waking(DurableAlert::Fixed("changed".to_owned())));
    request.spec = SubscriptionSpec::new("SELECT * FROM items WHERE id > 3");
    assert_eq!(
        worker.declare_for_tab(request.clone()).await.outcome,
        TabDeclareOutcome::Stored(None)
    );
    let replacement = last_declare(&script);
    assert_eq!(replacement.spec, request.spec);
    assert_eq!(replacement.alert, DurableAlert::Fixed("changed".to_owned()));
    assert_eq!(replacement.observed, Some(73));
    script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: replacement.request_id,
            outcome: DurableOutcome::Declared { instance: 74 },
        },
    )));
    answered_through(&mut worker, &script, 404).await;
    assert_eq!(
        worker.declaration_causes().expect("causes"),
        vec![TabDeclaration {
            name: "all_items".to_owned(),
            key: "null".to_owned(),
            retirement: None,
        }]
    );
}

#[tokio::test]
async fn retirement_after_a_refused_end_preserves_kept_and_forgets_released_declarations() {
    for keep in [false, true] {
        let (mut worker, script) = declared_worker().await;
        if keep {
            assert_eq!(
                worker
                    .declare_for_tab(tab_declaration(Lifetime::Kept))
                    .await
                    .outcome,
                TabDeclareOutcome::Stored(None)
            );
        } else {
            worker.release_for_tab(tab_release()).await;
        }
        let request = script
            .sent(|message| match message {
                ControlMessage::DurableKeep(request) | ControlMessage::DurableRelease(request) => {
                    Some(request.clone())
                }
                _ => None,
            })
            .pop()
            .expect("end sent");
        script.say(IncomingFrame::Control(ControlMessage::DurableRetired(
            DurableRetired {
                instance: 73,
                cause: DurableCause::Engine,
            },
        )));
        answered_through(&mut worker, &script, 405).await;
        script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
            DurableAnswer {
                request_id: request.request_id,
                outcome: DurableOutcome::Refused(DurableRefusal::Expired),
            },
        )));
        script.say(IncomingFrame::Control(ControlMessage::DurableRetired(
            DurableRetired {
                instance: 73,
                cause: DurableCause::Engine,
            },
        )));
        answered_through(&mut worker, &script, 406).await;
        let expected = if keep {
            vec![TabDeclaration {
                name: "all_items".to_owned(),
                key: "null".to_owned(),
                retirement: None,
            }]
        } else {
            Vec::new()
        };
        assert_eq!(worker.declaration_causes().expect("causes"), expected);
    }
}

#[tokio::test]
async fn stale_list_answers_cannot_restore_released_or_changed_declarations() {
    for forget in [false, true] {
        let (mut worker, _) = declared_worker().await;
        worker.disconnect();
        let resumed = durable_script();
        worker.attach(resumed.clone()).await.expect("reattached");
        answered_through(&mut worker, &resumed, 407).await;
        let list = resumed
            .sent(|message| match message {
                ControlMessage::DurableList(request) => Some(request.clone()),
                _ => None,
            })
            .pop()
            .expect("list sent");
        if forget {
            worker.release_for_tab(tab_release()).await;
        } else {
            worker
                .declare_for_tab(tab_declaration(Lifetime::Kept))
                .await;
        }
        let end = resumed
            .sent(|message| match message {
                ControlMessage::DurableKeep(request) | ControlMessage::DurableRelease(request) => {
                    Some(request.clone())
                }
                _ => None,
            })
            .pop()
            .expect("end sent");
        resumed.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
            DurableAnswer {
                request_id: end.request_id,
                outcome: DurableOutcome::Ended,
            },
        )));
        resumed.say(IncomingFrame::Control(ControlMessage::DurableListAnswer(
            DurableListAnswer {
                request_id: list.request_id,
                states: vec![DurableState::Retired(DurableCause::PoliciesChanged)],
            },
        )));
        answered_through(&mut worker, &resumed, 408).await;
        assert_eq!(
            worker.declaration_causes().expect("causes"),
            if forget {
                Vec::new()
            } else {
                vec![TabDeclaration {
                    name: "all_items".to_owned(),
                    key: "null".to_owned(),
                    retirement: None,
                }]
            }
        );
    }
}

#[tokio::test]
async fn malformed_list_answers_fail_without_forgetting_declarations() {
    let (mut worker, _) = declared_worker().await;
    worker.disconnect();
    let resumed = durable_script();
    worker.attach(resumed.clone()).await.expect("reattached");
    answered_through(&mut worker, &resumed, 409).await;
    let list = resumed
        .sent(|message| match message {
            ControlMessage::DurableList(request) => Some(request.clone()),
            _ => None,
        })
        .pop()
        .expect("list sent");
    resumed.say(IncomingFrame::Control(ControlMessage::DurableListAnswer(
        DurableListAnswer {
            request_id: list.request_id,
            states: Vec::new(),
        },
    )));
    let result = tokio::time::timeout(BOUND, worker.pump_one())
        .await
        .expect("bounded protocol error");
    assert!(
        matches!(result, Err(ClientError::Protocol(detail)) if detail.contains("another number"))
    );
    assert_eq!(
        worker.declarations().expect("listing"),
        vec![("all_items".to_owned(), "null".to_owned())]
    );
}

#[tokio::test]
async fn incompatible_durable_answers_report_protocol_errors() {
    let (mut worker, script) = declared_worker().await;
    worker.release_for_tab(tab_release()).await;
    let request = script
        .sent(|message| match message {
            ControlMessage::DurableRelease(request) => Some(request.clone()),
            _ => None,
        })
        .pop()
        .expect("release sent");
    answered_through(&mut worker, &script, 410).await;
    script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: request.request_id,
            outcome: DurableOutcome::Declared { instance: 74 },
        },
    )));
    let result = tokio::time::timeout(BOUND, worker.pump_one())
        .await
        .expect("bounded protocol error");
    assert!(
        matches!(result, Err(ClientError::Protocol(detail)) if detail.contains("Release") && detail.contains("Declared"))
    );
    assert_eq!(worker.declarations().expect("listing"), []);
}

#[tokio::test]
async fn duplicate_answers_and_unknown_retirements_leave_the_declaration_unchanged() {
    let (mut worker, script) = declared_worker().await;
    let request = last_declare(&script);
    script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: request.request_id,
            outcome: DurableOutcome::Refused(DurableRefusal::Unsupported),
        },
    )));
    script.say(IncomingFrame::Control(ControlMessage::DurableRetired(
        DurableRetired {
            instance: 999,
            cause: DurableCause::PoliciesChanged,
        },
    )));
    answered_through(&mut worker, &script, 411).await;
    assert_eq!(
        worker.declaration_causes().expect("causes"),
        vec![TabDeclaration {
            name: "all_items".to_owned(),
            key: "null".to_owned(),
            retirement: None,
        }]
    );
    worker.release_for_tab(tab_release()).await;
    let request = script
        .sent(|message| match message {
            ControlMessage::DurableRelease(request) => Some(request.clone()),
            _ => None,
        })
        .pop()
        .expect("release sent");
    assert_eq!(request.observed, 73);
}

#[tokio::test]
async fn an_unhosted_refusal_is_redeclared_on_a_hosted_reconnect() {
    let script = durable_script();
    let mut worker = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(script.clone()),
    )
    .signed_in(super::support::held("worker"))
    .connect_driven()
    .await
    .expect("connected");
    worker
        .declare_for_tab(tab_declaration(Lifetime::Waking(DurableAlert::App)))
        .await;
    let request = last_declare(&script);
    script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: request.request_id,
            outcome: DurableOutcome::Refused(DurableRefusal::Unhosted),
        },
    )));
    answered_through(&mut worker, &script, 412).await;
    assert_eq!(
        worker.declaration_causes().expect("causes")[0].retirement,
        Some(Retirement::Refused(DurableRefusal::Unhosted))
    );
    worker.disconnect();
    let resumed = durable_script();
    worker.attach(resumed.clone()).await.expect("reattached");
    answered_through(&mut worker, &resumed, 413).await;
    assert_eq!(last_declare(&resumed).observed, None);
    assert_eq!(
        worker.declaration_causes().expect("causes")[0].retirement,
        None
    );
}

#[tokio::test]
async fn unread_boundaries_are_acknowledged_only_after_rows_are_covered_and_never_after_retirement()
{
    for retired in [false, true] {
        let (mut worker, _) = declared_worker().await;
        worker.disconnect();
        let resumed = durable_script();
        worker.attach(resumed.clone()).await.expect("reattached");
        answered_through(&mut worker, &resumed, 414).await;
        let list = resumed
            .sent(|message| match message {
                ControlMessage::DurableList(request) => Some(request.clone()),
                _ => None,
            })
            .pop()
            .expect("list sent");
        let boundary = DurableBoundary::new(700, 9);
        resumed.say(IncomingFrame::Control(ControlMessage::DurableListAnswer(
            DurableListAnswer {
                request_id: list.request_id,
                states: vec![DurableState::Live {
                    instance: 74,
                    unread: Some(boundary),
                }],
            },
        )));
        answered_through(&mut worker, &resumed, 415).await;
        assert_eq!(
            resumed.sent(|message| match message {
                ControlMessage::DurableAcknowledge(answer) => Some(answer.instance),
                _ => None,
            }),
            [] as [u64; 0]
        );
        if retired {
            resumed.say(IncomingFrame::Control(ControlMessage::DurableRetired(
                DurableRetired {
                    instance: 74,
                    cause: DurableCause::PoliciesChanged,
                },
            )));
        }
        let subscriptions = resumed.sent(|message| match message {
            ControlMessage::Subscribe(request) => Some(request.sub_id.clone()),
            _ => None,
        });
        assert!(!subscriptions.is_empty(), "the declaration follows rows");
        for subscription in subscriptions {
            resumed.say(IncomingFrame::Control(ControlMessage::SnapshotBegin(
                SnapshotBegin {
                    sub_id: subscription.clone(),
                },
            )));
            resumed.say(IncomingFrame::Control(ControlMessage::SnapshotEnd(
                SnapshotEnd {
                    sub_id: subscription,
                    cursor: connetto_core::Cursor::new(vec![42]),
                },
            )));
        }
        answered_through(&mut worker, &resumed, 416).await;
        for nonce in resumed.sent(|message| match message {
            ControlMessage::Ping(request) => Some(request.nonce),
            _ => None,
        }) {
            resumed.say(IncomingFrame::Control(ControlMessage::Pong(Pong { nonce })));
        }
        answered_through(&mut worker, &resumed, 417).await;
        worker
            .process_share_keys(false)
            .await
            .expect("repeat protocol work");
        let acknowledgements = resumed.sent(|message| match message {
            ControlMessage::DurableAcknowledge(answer) => Some((answer.instance, answer.through)),
            _ => None,
        });
        assert_eq!(
            acknowledgements,
            if retired {
                Vec::new()
            } else {
                vec![(74, boundary)]
            }
        );
        assert_eq!(
            worker.declaration_causes().expect("causes")[0].retirement,
            retired.then_some(Retirement::Retired(DurableCause::PoliciesChanged))
        );
    }
}

/// A server frame naming `through` as the newest change of `instance`.
fn changed(instance: u64, through: DurableBoundary) -> IncomingFrame {
    IncomingFrame::Control(ControlMessage::DurableChanged(DurableChanged {
        instance,
        through,
    }))
}

/// The acknowledgements `script` carried, in order.
fn acknowledged(script: &Script) -> Vec<(u64, DurableBoundary)> {
    script.sent(|message| match message {
        ControlMessage::DurableAcknowledge(answer) => Some((answer.instance, answer.through)),
        _ => None,
    })
}

/// Deliver an empty snapshot of `subscription`.
fn snapshot(script: &Script, subscription: &str, cursor: u8) {
    script.say(IncomingFrame::Control(ControlMessage::SnapshotBegin(
        SnapshotBegin {
            sub_id: subscription.to_owned(),
        },
    )));
    script.say(IncomingFrame::Control(ControlMessage::SnapshotEnd(
        SnapshotEnd {
            sub_id: subscription.to_owned(),
            cursor: connetto_core::Cursor::new(vec![cursor]),
        },
    )));
}

/// Answer every ping `script` carried.
fn answer_pings(script: &Script) {
    for nonce in script.sent(|message| match message {
        ControlMessage::Ping(request) => Some(request.nonce),
        _ => None,
    }) {
        script.say(IncomingFrame::Control(ControlMessage::Pong(Pong { nonce })));
    }
}

/// A reattached worker whose rows are current, its list answered with `unread` after the server sent `early`, and its declaration's subscription.
async fn current_worker(
    early: Option<DurableBoundary>,
    unread: Option<DurableBoundary>,
) -> (connetto_client::ConnettoConnection<Script>, Script, String) {
    let (mut worker, _) = declared_worker().await;
    worker.disconnect();
    let script = durable_script();
    worker.attach(script.clone()).await.expect("reattached");
    answered_through(&mut worker, &script, 500).await;
    if let Some(early) = early {
        script.say(changed(73, early));
    }
    let list = script
        .sent(|message| match message {
            ControlMessage::DurableList(request) => Some(request.clone()),
            _ => None,
        })
        .pop()
        .expect("list sent");
    script.say(IncomingFrame::Control(ControlMessage::DurableListAnswer(
        DurableListAnswer {
            request_id: list.request_id,
            states: vec![DurableState::Live {
                instance: 73,
                unread,
            }],
        },
    )));
    let subscription = script
        .sent(|message| match message {
            ControlMessage::Subscribe(request) => Some(request.sub_id.clone()),
            _ => None,
        })
        .pop()
        .expect("the declaration follows rows");
    snapshot(&script, &subscription, 42);
    answered_through(&mut worker, &script, 501).await;
    answer_pings(&script);
    answered_through(&mut worker, &script, 502).await;
    (worker, script, subscription)
}

#[tokio::test]
async fn a_change_is_acknowledged_while_connected_and_on_screen() {
    let (mut worker, script, _) = Box::pin(current_worker(None, None)).await;
    assert_eq!(acknowledged(&script), []);
    let first = DurableBoundary::new(700, 9);
    script.say(changed(73, first));
    answered_through(&mut worker, &script, 503).await;
    assert_eq!(acknowledged(&script), [(73, first)]);
    let second = DurableBoundary::new(800, 10);
    script.say(changed(73, second));
    answered_through(&mut worker, &script, 504).await;
    assert_eq!(acknowledged(&script), [(73, first), (73, second)]);
}

#[tokio::test]
async fn changes_behind_a_hidden_application_are_acknowledged_when_it_returns() {
    let (mut worker, script, _) = Box::pin(current_worker(None, None)).await;
    worker.set_presence(false).await.expect("hidden");
    let newest = DurableBoundary::new(900, 11);
    script.say(changed(73, DurableBoundary::new(800, 10)));
    script.say(changed(73, newest));
    script.say(changed(74, newest));
    script.say(changed(75, newest));
    script.say(IncomingFrame::Control(ControlMessage::DurableRetired(
        DurableRetired {
            instance: 75,
            cause: DurableCause::PoliciesChanged,
        },
    )));
    answered_through(&mut worker, &script, 503).await;
    assert_eq!(acknowledged(&script), []);
    worker.set_presence(true).await.expect("on screen");
    assert_eq!(acknowledged(&script), [(73, newest), (74, newest)]);
    worker.set_presence(true).await.expect("still on screen");
    assert_eq!(acknowledged(&script), [(73, newest), (74, newest)]);
}

#[tokio::test]
async fn a_change_during_a_resync_is_acknowledged_once_the_rows_are_replaced() {
    let (mut worker, script, subscription) = Box::pin(current_worker(None, None)).await;
    script.say(IncomingFrame::Control(ControlMessage::FullResyncRequired(
        FullResyncRequired {
            sub_id: subscription.clone(),
            reason: FullResyncReason::SnapshotInterrupted,
        },
    )));
    let boundary = DurableBoundary::new(700, 9);
    script.say(changed(73, boundary));
    answered_through(&mut worker, &script, 503).await;
    worker.set_presence(true).await.expect("on screen");
    assert_eq!(acknowledged(&script), []);
    snapshot(&script, &subscription, 43);
    answered_through(&mut worker, &script, 504).await;
    assert_eq!(acknowledged(&script), [(73, boundary)]);
}

#[tokio::test]
async fn an_older_list_answer_does_not_replace_a_newer_change() {
    let newer = DurableBoundary::new(800, 2);
    let (_worker, script, _) = Box::pin(current_worker(
        Some(newer),
        Some(DurableBoundary::new(700, 9)),
    ))
    .await;
    assert_eq!(acknowledged(&script), [(73, newer)]);
}

#[tokio::test]
async fn a_disconnect_forgets_the_changes_it_held() {
    let (mut worker, script, _) = Box::pin(current_worker(None, None)).await;
    worker.set_presence(false).await.expect("hidden");
    script.say(changed(73, DurableBoundary::new(700, 9)));
    answered_through(&mut worker, &script, 503).await;
    worker.disconnect();
    let resumed = durable_script();
    worker.attach(resumed.clone()).await.expect("reattached");
    worker.set_presence(true).await.expect("on screen");
    assert_eq!(acknowledged(&resumed), []);
}

#[tokio::test]
async fn a_refused_declare_after_release_does_not_restore_the_declaration() {
    let script = durable_script();
    let mut worker = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(script.clone()),
    )
    .signed_in(super::support::held("worker"))
    .connect_driven()
    .await
    .expect("connected");
    worker
        .declare_for_tab(tab_declaration(Lifetime::Waking(DurableAlert::App)))
        .await;
    let request = last_declare(&script);
    worker.release_for_tab(tab_release()).await;
    script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: request.request_id,
            outcome: DurableOutcome::Refused(DurableRefusal::Limit),
        },
    )));
    answered_through(&mut worker, &script, 418).await;
    assert_eq!(worker.declarations().expect("listing"), []);
    assert_eq!(worker.declaration_causes().expect("causes"), []);
    assert_eq!(
        script.sent(|message| match message {
            ControlMessage::DurableRelease(request) => Some(request.observed),
            _ => None,
        }),
        [] as [u64; 0]
    );
}

#[tokio::test]
async fn retirement_of_an_unsettled_replacement_preserves_the_requested_query() {
    let (mut worker, script) = declared_worker().await;
    let mut request = tab_declaration(Lifetime::Waking(DurableAlert::Fixed(
        "replacement".to_owned(),
    )));
    request.spec = SubscriptionSpec::new("SELECT * FROM items WHERE id > 3");
    assert_eq!(
        worker.declare_for_tab(request.clone()).await.outcome,
        TabDeclareOutcome::Stored(None)
    );
    let replacement = last_declare(&script);
    script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: replacement.request_id,
            outcome: DurableOutcome::Unsettled,
        },
    )));
    script.say(IncomingFrame::Control(ControlMessage::DurableRetired(
        DurableRetired {
            instance: 73,
            cause: DurableCause::Engine,
        },
    )));
    answered_through(&mut worker, &script, 419).await;
    assert_eq!(
        worker.declaration_causes().expect("causes")[0].retirement,
        None
    );
    worker.disconnect();
    let resumed = durable_script();
    worker.attach(resumed.clone()).await.expect("reattached");
    answered_through(&mut worker, &resumed, 420).await;
    let replacement = last_declare(&resumed);
    assert_eq!(replacement.observed, None);
    assert_eq!(replacement.spec, request.spec);
    assert_eq!(
        replacement.alert,
        DurableAlert::Fixed("replacement".to_owned())
    );
}

#[tokio::test]
async fn a_disconnected_release_remains_unlisted_and_is_sent_again_on_reconnect() {
    let (mut worker, script) = declared_worker().await;
    script.hang_up();
    assert!(matches!(
        worker.release_for_tab(tab_release()).await.outcome,
        TabDeclareOutcome::Refused(detail) if detail.contains("gone")
    ));
    assert!(!worker.is_connected());
    assert_eq!(worker.declarations().expect("listing"), []);
    let resumed = durable_script();
    worker.attach(resumed.clone()).await.expect("reattached");
    answered_through(&mut worker, &resumed, 422).await;
    let request = resumed
        .sent(|message| match message {
            ControlMessage::DurableRelease(request) => Some(request.clone()),
            _ => None,
        })
        .pop()
        .expect("release resent");
    assert_eq!(request.observed, 73);
    resumed.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: request.request_id,
            outcome: DurableOutcome::Ended,
        },
    )));
    answered_through(&mut worker, &resumed, 423).await;
    assert_eq!(worker.declaration_causes().expect("causes"), []);
}

/// The ids of the subscriptions the worker sent for its tabs' declarations.
fn own_subscriptions(script: &Script) -> Vec<String> {
    script.sent(|message| match message {
        ControlMessage::Subscribe(subscribe) if subscribe.sub_id.starts_with("declared-") => {
            Some(subscribe.sub_id.clone())
        }
        _ => None,
    })
}

#[tokio::test]
async fn a_released_tab_declaration_ends_its_own_subscription_at_once() {
    let (mut worker, script) = declared_worker().await;
    let own = own_subscriptions(&script);
    assert_eq!(own.len(), 1, "the declaration subscribes its own query");
    assert_eq!(
        worker.release_for_tab(tab_release()).await.outcome,
        TabDeclareOutcome::Stored(Some(Retirement::Retired(DurableCause::Released)))
    );
    assert_eq!(
        script.sent(|message| match message {
            ControlMessage::Unsubscribe(unsubscribe) => Some(unsubscribe.sub_id.clone()),
            _ => None,
        }),
        own
    );
}

#[tokio::test]
async fn a_disconnected_tab_release_never_subscribes_its_own_query_again() {
    let (mut worker, script) = declared_worker().await;
    script.hang_up();
    worker.release_for_tab(tab_release()).await;
    let resumed = durable_script();
    worker.attach(resumed.clone()).await.expect("reattached");
    answered_through(&mut worker, &resumed, 424).await;
    assert_eq!(own_subscriptions(&resumed), [] as [String; 0]);
}

#[tokio::test]
async fn a_relayed_declaration_conflict_reaches_the_tab() {
    let (client, script, pump) = super::support::relay_tab_of(super::support::bundle(DDL)).await;
    let mut events = client.events();
    script.say(IncomingFrame::Control(
        ControlMessage::TabDeclarationConflict(TabDeclarationConflict {
            name: "all_items".to_owned(),
            key: "null".to_owned(),
            current: 91,
        }),
    ));
    let raised = tokio::time::timeout(BOUND, async {
        loop {
            if let ClientEvent::DeclarationConflict { name, key, current } =
                events.recv().await.expect("event")
            {
                break (name, key, current);
            }
        }
    })
    .await
    .expect("conflict raised");
    assert_eq!(raised, ("all_items".to_owned(), "null".to_owned(), 91));
    pump.abort();
}

#[tokio::test]
async fn reconnect_listing_redeclares_lost_instances_and_preserves_policy_retirement() {
    for state in [
        DurableState::Unknown,
        DurableState::Retired(DurableCause::Engine),
        DurableState::Retired(DurableCause::PoliciesChanged),
    ] {
        let script = durable_script();
        let mut worker = ClientBuilder::new(
            super::support::bundle(DDL),
            super::support::Once::new(script.clone()),
        )
        .signed_in(super::support::held("worker"))
        .connect_driven()
        .await
        .expect("connected");
        assert_eq!(
            worker
                .declare_for_tab(tab_declaration(Lifetime::Waking(DurableAlert::App)))
                .await
                .outcome,
            TabDeclareOutcome::Stored(None)
        );
        let request = script
            .sent(|message| match message {
                ControlMessage::DurableDeclare(request) => Some(request.clone()),
                _ => None,
            })
            .pop()
            .expect("declaration sent");
        script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
            DurableAnswer {
                request_id: request.request_id,
                outcome: DurableOutcome::Declared { instance: 73 },
            },
        )));
        answered_through(&mut worker, &script, 101).await;
        worker.disconnect();
        let resumed = durable_script();
        worker.attach(resumed.clone()).await.expect("reconnected");
        answered_through(&mut worker, &resumed, 102).await;
        let list = resumed
            .sent(|message| match message {
                ControlMessage::DurableList(request) => Some(request.clone()),
                _ => None,
            })
            .pop()
            .expect("list sent");
        assert_eq!(list.declarations.len(), 1);
        assert_eq!(list.declarations[0].name, "all_items");
        resumed.say(IncomingFrame::Control(ControlMessage::DurableListAnswer(
            DurableListAnswer {
                request_id: "unrelated-list".to_owned(),
                states: Vec::new(),
            },
        )));
        let retired = state == DurableState::Retired(DurableCause::PoliciesChanged);
        resumed.say(IncomingFrame::Control(ControlMessage::DurableListAnswer(
            DurableListAnswer {
                request_id: list.request_id,
                states: vec![state],
            },
        )));
        answered_through(&mut worker, &resumed, 103).await;
        assert_eq!(
            worker.declaration_causes().expect("causes"),
            vec![TabDeclaration {
                name: "all_items".to_owned(),
                key: "null".to_owned(),
                retirement: retired.then_some(Retirement::Retired(DurableCause::PoliciesChanged)),
            }]
        );
        let redeclared = resumed.sent(|message| match message {
            ControlMessage::DurableDeclare(request) => Some(request.observed),
            _ => None,
        });
        if retired {
            assert_eq!(redeclared, []);
        } else {
            assert_eq!(redeclared, vec![None]);
        }
    }
}

#[tokio::test]
async fn unsettled_and_rate_limited_declarations_are_retried_without_retirement() {
    for outcome in [
        DurableOutcome::Unsettled,
        DurableOutcome::RateLimited { retry_after_ms: 0 },
    ] {
        let script = durable_script();
        let mut worker = ClientBuilder::new(
            super::support::bundle(DDL),
            super::support::Once::new(script.clone()),
        )
        .signed_in(super::support::held("worker"))
        .connect_driven()
        .await
        .expect("connected");
        worker
            .declare_for_tab(tab_declaration(Lifetime::Waking(DurableAlert::App)))
            .await;
        let request = script
            .sent(|message| match message {
                ControlMessage::DurableDeclare(request) => Some(request.clone()),
                _ => None,
            })
            .pop()
            .expect("declaration sent");
        let unsettled = outcome == DurableOutcome::Unsettled;
        script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
            DurableAnswer {
                request_id: request.request_id,
                outcome,
            },
        )));
        answered_through(&mut worker, &script, 201).await;
        assert_eq!(
            worker.declaration_causes().expect("causes"),
            vec![TabDeclaration {
                name: "all_items".to_owned(),
                key: "null".to_owned(),
                retirement: None,
            }]
        );
        let attempts = script.sent(|message| match message {
            ControlMessage::DurableDeclare(request) => Some(request.observed),
            _ => None,
        });
        assert_eq!(
            attempts,
            if unsettled {
                vec![None]
            } else {
                vec![None, None]
            }
        );
        worker.disconnect();
        let resumed = durable_script();
        worker.attach(resumed.clone()).await.expect("reattached");
        answered_through(&mut worker, &resumed, 202).await;
        assert_eq!(
            resumed.sent(|message| match message {
                ControlMessage::DurableDeclare(request) =>
                    Some((request.name.clone(), request.observed)),
                _ => None,
            }),
            vec![("all_items".to_owned(), None)]
        );
    }
}

#[tokio::test]
async fn moving_an_unanswered_waking_declaration_to_kept_preserves_it_after_refusal() {
    let script = durable_script();
    let mut worker = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(script.clone()),
    )
    .signed_in(super::support::held("worker"))
    .connect_driven()
    .await
    .expect("connected");
    worker
        .declare_for_tab(tab_declaration(Lifetime::Waking(DurableAlert::App)))
        .await;
    let request = script
        .sent(|message| match message {
            ControlMessage::DurableDeclare(request) => Some(request.clone()),
            _ => None,
        })
        .pop()
        .expect("declaration sent");
    assert_eq!(
        worker
            .declare_for_tab(tab_declaration(Lifetime::Kept))
            .await
            .outcome,
        TabDeclareOutcome::Stored(None)
    );
    script.say(IncomingFrame::Control(ControlMessage::DurableAnswer(
        DurableAnswer {
            request_id: request.request_id,
            outcome: DurableOutcome::Refused(DurableRefusal::Unsupported),
        },
    )));
    answered_through(&mut worker, &script, 301).await;
    assert_eq!(
        worker.declaration_causes().expect("causes"),
        vec![TabDeclaration {
            name: "all_items".to_owned(),
            key: "null".to_owned(),
            retirement: None,
        }]
    );
    assert_eq!(
        script.sent(|message| match message {
            ControlMessage::DurableKeep(request) => Some(request.observed),
            _ => None,
        }),
        [] as [u64; 0]
    );
    worker
        .release_for_tab(TabRelease {
            request_id: "release-kept".to_owned(),
            name: "all_items".to_owned(),
            key: "null".to_owned(),
        })
        .await;
    assert_eq!(worker.declarations().expect("listing"), []);
}

#[tokio::test]
async fn duplicate_relay_answers_cannot_settle_another_request_or_duplicate_listings() {
    let (client, script, pump) = super::support::relay_tab_of(super::support::bundle(DDL)).await;
    let mut events = client.events();
    let declaration = {
        let client = client.clone();
        tokio::spawn(async move { client.live(AllItems, Lifetime::Kept).await })
    };
    let request = tokio::time::timeout(
        BOUND,
        script.until_sent(1, |message| match message {
            ControlMessage::TabDeclare(request) => Some(request.clone()),
            _ => None,
        }),
    )
    .await
    .expect("declaration request");
    let stated = TabDeclaration {
        name: request.name,
        key: request.key,
        retirement: None,
    };
    script.say(IncomingFrame::Control(ControlMessage::TabDeclaration(
        stated.clone(),
    )));
    script.say(IncomingFrame::Control(ControlMessage::TabDeclareAnswer(
        TabDeclareAnswer {
            request_id: request.request_id.clone(),
            outcome: TabDeclareOutcome::Stored(None),
        },
    )));
    let _handle = tokio::time::timeout(BOUND, declaration)
        .await
        .expect("answer")
        .expect("task")
        .expect("stored");
    let release = {
        let client = client.clone();
        tokio::spawn(async move { client.release(&AllItems).await })
    };
    let release_request = tokio::time::timeout(
        BOUND,
        script.until_sent(1, |message| match message {
            ControlMessage::TabRelease(request) => Some(request.clone()),
            _ => None,
        }),
    )
    .await
    .expect("release request");
    script.say(IncomingFrame::Control(ControlMessage::TabDeclareAnswer(
        TabDeclareAnswer {
            request_id: request.request_id,
            outcome: TabDeclareOutcome::Refused("late refusal".to_owned()),
        },
    )));
    script.say(IncomingFrame::Control(ControlMessage::TabDeclaration(
        stated.clone(),
    )));
    script.say(IncomingFrame::Control(ControlMessage::TabDeclaration(
        TabDeclaration {
            name: "unknown".to_owned(),
            key: "null".to_owned(),
            retirement: Some(Retirement::Retired(DurableCause::Released)),
        },
    )));
    script.say(IncomingFrame::Control(ControlMessage::Pong(Pong {
        nonce: 421,
    })));
    tokio::time::timeout(BOUND, async {
        while events.recv().await.expect("event") != (ClientEvent::Pong { nonce: 421 }) {}
    })
    .await
    .expect("correlated answer");
    assert!(
        !release.is_finished(),
        "only its own answer settles the release"
    );
    assert_eq!(
        client.declarations().await.expect("listing"),
        vec![(stated.name.clone(), stated.key.clone())]
    );
    script.say(IncomingFrame::Control(ControlMessage::TabDeclaration(
        TabDeclaration {
            retirement: Some(Retirement::Retired(DurableCause::Released)),
            ..stated
        },
    )));
    script.say(IncomingFrame::Control(ControlMessage::TabDeclareAnswer(
        TabDeclareAnswer {
            request_id: release_request.request_id,
            outcome: TabDeclareOutcome::Stored(Some(Retirement::Retired(DurableCause::Released))),
        },
    )));
    tokio::time::timeout(BOUND, release)
        .await
        .expect("answer")
        .expect("task")
        .expect("released");
    assert_eq!(client.declarations().await.expect("listing"), []);
    pump.abort();
}

#[tokio::test]
async fn relay_release_updates_the_listing_and_open_handles() {
    let (client, script, pump) = super::support::relay_tab_of(super::support::bundle(DDL)).await;
    let call = {
        let client = client.clone();
        tokio::spawn(async move {
            client
                .live(AllItems, Lifetime::Waking(DurableAlert::App))
                .await
        })
    };
    let request = tokio::time::timeout(
        BOUND,
        script.until_sent(1, |message| match message {
            ControlMessage::TabDeclare(request) => Some(request.clone()),
            _ => None,
        }),
    )
    .await
    .expect("declaration request");
    let retirement = Some(Retirement::Refused(DurableRefusal::Unsupported));
    script.say(IncomingFrame::Control(ControlMessage::TabDeclaration(
        TabDeclaration {
            name: request.name.clone(),
            key: request.key.clone(),
            retirement,
        },
    )));
    script.say(IncomingFrame::Control(ControlMessage::TabDeclareAnswer(
        TabDeclareAnswer {
            request_id: request.request_id,
            outcome: TabDeclareOutcome::Stored(retirement),
        },
    )));
    let mut handle = tokio::time::timeout(BOUND, call)
        .await
        .expect("answer")
        .expect("task")
        .expect("stored");
    assert_eq!(handle.retirement(), retirement);
    assert_eq!(
        client.declarations().await.expect("listing"),
        vec![(request.name.clone(), request.key.clone())]
    );
    let release = {
        let client = client.clone();
        tokio::spawn(async move { LiveSource::release(&client, &AllItems).await })
    };
    let release_request = tokio::time::timeout(
        BOUND,
        script.until_sent(1, |message| match message {
            ControlMessage::TabRelease(request) => Some(request.clone()),
            _ => None,
        }),
    )
    .await
    .expect("release request");
    assert_eq!(release_request.name, request.name);
    assert_eq!(release_request.key, request.key);
    let retirement = Some(Retirement::Retired(DurableCause::Released));
    script.say(IncomingFrame::Control(ControlMessage::TabDeclaration(
        TabDeclaration {
            name: release_request.name,
            key: release_request.key,
            retirement,
        },
    )));
    script.say(IncomingFrame::Control(ControlMessage::TabDeclareAnswer(
        TabDeclareAnswer {
            request_id: release_request.request_id,
            outcome: TabDeclareOutcome::Stored(retirement),
        },
    )));
    tokio::time::timeout(BOUND, release)
        .await
        .expect("release answer")
        .expect("task")
        .expect("released");
    tokio::time::timeout(BOUND, async {
        while handle.retirement() != retirement {
            handle.changed().await.expect("retirement");
        }
    })
    .await
    .expect("retired handle");
    assert_eq!(
        LiveSource::declarations(&client).await.expect("listing"),
        []
    );
    pump.abort();
}
