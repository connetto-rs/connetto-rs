//! R20 step 4: an empty result says which kind of empty it is.
//!
//! A replica that has never reached a server cannot serve rows nobody has ever
//! fetched, and returning an empty list for that is indistinguishable from a
//! dataset that really is empty. The application has to tell "you have no
//! items" from "we could not load your items", so the live handle carries the
//! difference.
//!
//! The discriminating case is a first sync that delivers no rows at all.
//! Nothing refreshes, because no watched table changed, so a caller would be
//! told "never fetched" forever about a set that was fetched and found empty.

use std::collections::VecDeque;
use std::future::{Future, ready};
use std::sync::{Arc, Mutex};

use connetto_client::reconnect::ReconnectPolicy;
use connetto_client::{
    ClientBuilder, ClientEvent, ConnettoClient, DataDir, MemoryRefreshStore, SyncSchema,
};
use connetto_core::messages::{
    BulkMessage, ControlMessage, SnapshotBegin, SnapshotEnd, SubscriptionSpec,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::traits::{IncomingFrame, Transport};
use diesel::prelude::*;
use tempfile::tempdir;

use super::support::handshake_ack as ack;

const DDL: &str = "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)";
const TIER_DDL: &str = "CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT)";
/// The major line the schema source declares.
const SOURCE: &str = "-- connetto:major 1";

diesel::table! {
    /// Synced test table.
    items (id) {
        /// Item identifier, the primary key
        id -> Integer,
        /// Optional item label
        label -> Nullable<Text>,
    }
}

diesel::table! {
    /// Device-private test table, never synced by design.
    drafts (id) {
        /// Draft identifier, the primary key
        id -> Integer,
        /// Draft text
        body -> Nullable<Text>,
    }
}

#[derive(Queryable, Selectable, Debug, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[diesel(table_name = drafts)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Draft {
    id: i32,
    body: Option<String>,
}

#[derive(Queryable, Selectable, Debug, PartialEq, Clone, serde::Serialize, serde::Deserialize)]
#[diesel(table_name = items)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Item {
    id: i32,
    label: Option<String>,
}

/// A transport handing out a scripted sequence of frames, then going quiet
/// without closing.
///
/// Going quiet matters: a transport that reports end of stream is a closed
/// one, which would drop the wire and end the run. A real idle socket simply
/// has nothing to say yet, so this one stays pending until the script grows.
#[derive(Clone, Default)]
struct Script {
    frames: Arc<Mutex<VecDeque<IncomingFrame>>>,
    subscribes: Arc<Mutex<Vec<String>>>,
}

impl Script {
    fn with(frames: Vec<IncomingFrame>) -> Self {
        Self {
            frames: Arc::new(Mutex::new(frames.into())),
            subscribes: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn say(&self, frame: IncomingFrame) {
        self.frames.lock().expect("script lock").push_back(frame);
    }
}

impl Transport for Script {
    type Error = std::convert::Infallible;

    fn send_control(
        &mut self,
        message: ControlMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> {
        if let ControlMessage::Subscribe(subscribe) = message {
            self.subscribes
                .lock()
                .expect("subscribes lock")
                .push(subscribe.spec.query);
        }
        ready(Ok(()))
    }

    fn send_bulk(
        &mut self,
        _message: BulkMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> {
        ready(Ok(()))
    }

    fn recv(&mut self) -> impl Future<Output = Result<Option<IncomingFrame>, Self::Error>> {
        let frames = Arc::clone(&self.frames);
        async move {
            loop {
                if let Some(frame) = frames.lock().expect("script lock").pop_front() {
                    return Ok(Some(frame));
                }
                tokio::task::yield_now().await;
            }
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> {
        ready(Ok(()))
    }
}

/// The refusal a dialer that is down for its first attempt hands back.
#[derive(Debug, thiserror::Error)]
#[error("the server is down")]
struct FirstDialDown;

fn tier_schema() -> SyncSchema {
    SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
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

/// Wait for the pump to report the named event, so the assertions that follow
/// read state the pump has finished writing.
async fn until(events: &mut tokio::sync::broadcast::Receiver<ClientEvent>, sub: &str) {
    loop {
        match events.recv().await.expect("events") {
            ClientEvent::SnapshotEnd { sub_id } if sub_id == sub => return,
            _ => {}
        }
    }
}

/// A first sync that finds nothing still ends the "never fetched" state.
///
/// Both halves are load-bearing. Before the snapshot the empty list means the
/// rows were never fetched, and after it the identical empty list means there
/// are none.
#[tokio::test]
async fn an_empty_first_sync_still_counts_as_having_synced() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");
    let store = super::support::key_store(&credential).await;

    let script = Script::with(vec![ack()]);
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<Script>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("open the replica");
    conn.attach(script.clone())
        .await
        .expect("attach the script");
    assert!(
        !conn.has_ever_synced(),
        "a handshake is not data: nothing has been fetched yet"
    );

    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let mut events = client.events();

    let query = client
        .live(Items, connetto_client::Lifetime::Element)
        .await
        .expect("watch the synced table");
    assert!(
        query.rows().is_empty(),
        "nothing has arrived, so there is nothing to show"
    );
    assert!(
        query.never_synced(),
        "empty here means the rows were never fetched"
    );

    // The server answers, and finds nothing. No patch, so no watched table
    // changes and no live query refreshes: only the cursor moves.
    script.say(IncomingFrame::Control(ControlMessage::SnapshotBegin(
        SnapshotBegin {
            sub_id: query.sub_id().to_owned(),
        },
    )));
    script.say(IncomingFrame::Control(ControlMessage::SnapshotEnd(
        SnapshotEnd {
            sub_id: query.sub_id().to_owned(),
            cursor: connetto_core::Cursor::from(vec![0, 0, 0, 0, 0, 0, 0, 9]),
        },
    )));
    until(&mut events, query.sub_id()).await;
    // The event is broadcast from inside the pump's state lock, so taking that
    // lock is the barrier proving the whole iteration finished. Without it the
    // assertions below race the rest of the step.
    client.with_conn(|_| ()).await.expect("gate not locked");

    assert!(
        query.rows().is_empty(),
        "the server had nothing, so the rows are still empty"
    );
    assert!(
        !query.never_synced(),
        "but this empty list was fetched, and the application can now say so"
    );
}

/// A query over device-private tables alone never reports never-synced,
/// because its rows never came from a server and never will.
///
/// Without this, every draft an offline user typed would be presented as
/// possibly-missing data, which is the opposite of what a device-private table
/// is for.
#[tokio::test]
async fn device_private_rows_do_not_wait_on_a_server() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");
    let store = super::support::key_store(&credential).await;

    let mut conn = ClientBuilder::new(
        tier_schema(),
        super::support::NeverDial::<Script>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("open the replica");
    assert!(!conn.has_ever_synced(), "no server was ever reached");
    diesel::insert_into(drafts::table)
        .values((drafts::id.eq(1), drafts::body.eq("typed offline")))
        .execute(conn.conn())
        .expect("write a draft with no server");

    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);

    let query = client
        .live(Drafts, connetto_client::Lifetime::Element)
        .await
        .expect("watch the device-private table");
    assert_eq!(
        query.rows(),
        vec![Draft {
            id: 1,
            body: Some("typed offline".to_owned()),
        }],
        "the draft is there, server or no server"
    );
    assert!(
        !query.never_synced(),
        "these rows never depended on a server, so nothing about them is unfetched"
    );
}

/// A device-private app with no server and no way to reach one keeps working:
/// a later local write still refreshes the live query.
///
/// The pump is what refreshes, and with nothing to read and no transport to
/// find it would be easy to let it end. Then the first screen would render and
/// nothing would ever update again, which is the failure mode an offline-first
/// application would notice last.
#[tokio::test]
async fn local_writes_keep_refreshing_with_no_server_and_no_way_to_get_one() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");
    let store = super::support::key_store(&credential).await;

    let conn = ClientBuilder::new(
        tier_schema(),
        super::support::NeverDial::<Script>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("open the replica");
    // No reconnect driver: nothing can ever attach a transport to this client.
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);

    let mut query = client
        .live(Drafts, connetto_client::Lifetime::Element)
        .await
        .expect("watch");
    assert!(
        query.rows().is_empty(),
        "nothing has been written to the tier yet"
    );

    // Wait until the pump has run a full step and reported where it stands, so
    // the write below lands on a settled pump rather than racing its first
    // iteration. Without this the test passes even when the pump ends, because
    // one refresh happens before it does.
    let mut events = client.events();
    loop {
        if matches!(
            events.recv().await.expect("events"),
            ClientEvent::SyncStatus(_)
        ) {
            break;
        }
    }

    client
        .with_conn(|conn| {
            diesel::insert_into(drafts::table)
                .values((drafts::id.eq(1), drafts::body.eq("written later")))
                .execute(conn.conn())
                .expect("write a draft");
        })
        .await
        .expect("gate not locked");

    tokio::time::timeout(core::time::Duration::from_secs(5), query.changed())
        .await
        .expect("the pump is still running and noticed the write")
        .expect("changed");
    assert_eq!(
        query.rows(),
        vec![Draft {
            id: 1,
            body: Some("written later".to_owned()),
        }]
    );
}

/// Watching a synced table with no server reachable answers from the replica,
/// says the rows may be incomplete, and reaches the server when one arrives.
///
/// This is the whole offline story in one place. Before step 5 the call itself
/// failed, because declaring a subscription put a frame on a socket that did
/// not exist, so an application whose first screen mounts a query could not
/// start at all without a server.
#[tokio::test]
async fn a_query_watched_with_no_server_answers_and_then_subscribes() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");
    let store = super::support::key_store(&credential).await;

    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<Script>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("open with no server");
    diesel::insert_into(items::table)
        .values((items::id.eq(1), items::label.eq("from a previous run")))
        .execute(conn.conn())
        .expect("seed the replica");

    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);

    let query = client
        .live(Items, connetto_client::Lifetime::Element)
        .await
        .expect("watching a synced table must not need a server");
    assert_eq!(
        query.rows(),
        vec![Item {
            id: 1,
            label: Some("from a previous run".to_owned()),
        }],
        "the replica answers on its own"
    );
    assert!(
        query.never_synced(),
        "and says the answer may be missing rows this device never fetched"
    );

    drop(query);
    drop(client);
}

/// The same declaration, carried onto the first transport the reconnect driver
/// finds. A run that starts before its server ends up subscribed without the
/// application declaring anything twice.
#[tokio::test]
async fn a_run_that_starts_before_its_server_ends_up_subscribed() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");
    let store = super::support::key_store(&credential).await;
    let script = Script::with(vec![ack()]);
    let factory = {
        let script = script.clone();
        let down = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
        move || {
            let script = script.clone();
            let down = down.clone();
            async move {
                if down.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    Err(FirstDialDown)
                } else {
                    Ok(script)
                }
            }
        }
    };
    let (client, pump) = ClientBuilder::new(super::support::bundle(DDL), factory)
        .with_reconnect(
            ReconnectPolicy::new()
                .with_initial_backoff(core::time::Duration::from_millis(5))
                .with_max_backoff(core::time::Duration::from_millis(20))
                .with_max_attempts(Some(20)),
        )
        .with_sleeper(|d| tokio::time::sleep(d))
        .signed_in(credential)
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .connect_with_pump()
        .await
        .expect("connect with the reconnect driver");
    tokio::spawn(pump);
    let mut events = client.client().events();

    let query = client
        .client()
        .live(Items, connetto_client::Lifetime::Element)
        .await
        .expect("watching must not need a server");
    assert!(query.never_synced(), "no server has answered yet");

    // The driver finds the transport on its own, and the declaration rides it.
    loop {
        if matches!(
            events.recv().await.expect("events"),
            ClientEvent::Reconnected
        ) {
            break;
        }
    }
    assert_eq!(
        *script.subscribes.lock().expect("subscribes lock"),
        vec!["SELECT `items`.`id`, `items`.`label` FROM `items` ORDER BY `items`.`id`".to_owned()],
        "the query declared before the server existed reached it unprompted"
    );
}

/// Dropping the last handle starts a countdown instead of unsubscribing, so
/// navigating away and back inside the grace pays no fresh snapshot.
///
/// The subscription staying declared is the observable: before this, the last
/// drop unsubscribed at once and the record went with it.
#[tokio::test]
async fn a_dropped_watch_keeps_its_subscription_for_the_grace() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");
    let store = super::support::key_store(&credential).await;

    let conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<Script>::default(),
    )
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

    let query = client
        .live(Items, connetto_client::Lifetime::Element)
        .await
        .expect("watch");
    // A second, differently shaped query over the same table. It holds its own
    // subscription, so dropping the first genuinely releases one, and its
    // refresh is the barrier proving the pump finished the drop pass.
    let mut probe = client
        .live(PositiveItems, connetto_client::Lifetime::Element)
        .await
        .expect("probe");
    assert_eq!(
        client
            .with_conn(|conn| conn.declared_subscriptions().expect("declared"))
            .await
            .expect("gate not locked")
            .len(),
        2
    );
    drop(query);

    client
        .with_conn(|conn| {
            diesel::insert_into(items::table)
                .values((items::id.eq(1), items::label.eq("wake the pump")))
                .execute(conn.conn())
                .expect("write");
        })
        .await
        .expect("gate not locked");
    tokio::time::timeout(core::time::Duration::from_secs(5), probe.changed())
        .await
        .expect("the pump completed an iteration")
        .expect("changed");

    assert_eq!(
        client
            .with_conn(|conn| conn.declared_subscriptions().expect("declared"))
            .await
            .expect("gate not locked")
            .len(),
        2,
        "the dropped handle's subscription outlives it for the grace"
    );

    // And re-watching it finds the same subscription rather than minting a
    // second one for the same query.
    let again = client
        .live(Items, connetto_client::Lifetime::Element)
        .await
        .expect("re-watch");
    assert_eq!(
        client
            .with_conn(|conn| conn.declared_subscriptions().expect("declared"))
            .await
            .expect("gate not locked")
            .len(),
        2,
        "re-watching re-claims rather than declaring a second time"
    );
    drop(again);
    drop(probe);
}

/// The last handle of a watch dropping raises `WatchReleased` naming the watch,
/// once its grace starts, and a handle dropped while another still shares the
/// watch raises nothing.
#[tokio::test]
async fn the_last_handle_dropping_raises_watch_released_for_its_watch() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");
    let store = super::support::key_store(&credential).await;

    let conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<Script>::default(),
    )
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
    let mut events = client.events();

    let shared_first = client
        .live(Items, connetto_client::Lifetime::Element)
        .await
        .expect("watch");
    let shared_second = client
        .live(Items, connetto_client::Lifetime::Element)
        .await
        .expect("watch the same query");
    let shared = declared_ids(&client).await;
    let other = client
        .live(PositiveItems, connetto_client::Lifetime::Element)
        .await
        .expect("watch another query");
    let mut both = declared_ids(&client).await;
    assert_eq!(shared.len(), 1, "two identical watches share one watch");
    both.retain(|id| !shared.contains(id));
    let [other_id] = both.as_slice() else {
        panic!("the second query declares its own watch: {both:?}");
    };

    // The first sharer goes before the other query's only handle, so its drop
    // has been drained by the time the other's release is raised.
    drop(shared_first);
    drop(other);
    assert_eq!(
        &next_release(&mut events).await,
        other_id,
        "a watch another handle still shares is not released"
    );

    drop(shared_second);
    assert_eq!(
        next_release(&mut events).await,
        shared[0],
        "the last sharer dropping releases the shared watch"
    );
}

/// A release the replica refuses fails the call that drains it, and the watch
/// is not reported released, since its grace never started.
#[tokio::test]
async fn a_release_the_replica_refuses_fails_the_drain_and_raises_nothing() {
    use diesel::connection::SimpleConnection;

    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");
    let store = super::support::key_store(&credential).await;

    let conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<Script>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("open with no server");
    // The pump is never run, so the ping below is the only drain and the
    // refusal surfaces there.
    let (client, _pump) = ConnettoClient::with_pump(conn);
    let mut events = client.events();

    let watch = client
        .live(Items, connetto_client::Lifetime::Element)
        .await
        .expect("watch");
    client
        .with_conn(|conn| {
            conn.conn()
                .batch_execute(
                    "CREATE TEMP TRIGGER refuse_release BEFORE UPDATE ON main._connetto_subscription \
                     BEGIN SELECT RAISE(ABORT, 'the replica refuses'); END",
                )
                .expect("install the refusal");
        })
        .await
        .expect("gate not locked");
    drop(watch);

    let refused = client.ping(1).await.expect_err("the release is refused");
    assert!(
        refused.to_string().contains("the replica refuses"),
        "the drain fails on the refused release, not on the missing server: {refused:?}"
    );
    assert!(
        !core::iter::from_fn(|| events.try_recv().ok())
            .any(|event| matches!(event, ClientEvent::WatchReleased { .. })),
        "a release that did not happen is not reported"
    );
}

/// The ids of every declared subscription, sorted.
async fn declared_ids(client: &ConnettoClient<Script>) -> Vec<String> {
    let mut ids: Vec<String> = client
        .with_conn(|conn| conn.declared_subscriptions().expect("declared"))
        .await
        .expect("gate not locked")
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    ids.sort_unstable();
    ids
}

/// The watch named by the next `WatchReleased`, waited on for at most 5 s.
async fn next_release(events: &mut tokio::sync::broadcast::Receiver<ClientEvent>) -> String {
    tokio::time::timeout(core::time::Duration::from_secs(5), async {
        loop {
            if let ClientEvent::WatchReleased { sub_id } = events.recv().await.expect("events") {
                return sub_id;
            }
        }
    })
    .await
    .expect("a watch was released within 5 s")
}

/// A kept declaration survives an offline restart.
#[tokio::test]
async fn a_kept_declaration_survives_a_restart_with_no_server() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");

    let query = {
        let store = super::support::key_store(&credential).await;
        let conn = ClientBuilder::new(
            super::support::bundle(DDL),
            super::support::NeverDial::<Script>::default(),
        )
        .signed_in(credential.clone())
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .open_driven()
        .await
        .expect("open with no server");
        let (client, pump) = ConnettoClient::with_pump(conn);
        let pump = tokio::spawn(pump);
        client
            .live(Items, connetto_client::Lifetime::Kept)
            .await
            .expect("keeping must not need a server");
        assert_eq!(
            client.declarations().await.expect("declarations"),
            vec![("Items".to_owned(), "null".to_owned())]
        );
        let query = client
            .with_conn(|connection| {
                connection
                    .declared_subscriptions()
                    .expect("subscriptions")
                    .remove(0)
                    .1
                    .query
            })
            .await
            .expect("connection");
        client.close().await;
        pump.await.expect("pump");
        query
    };
    let store = super::support::key_store(&credential).await;
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<Script>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("reopen");
    assert_eq!(
        conn.declarations().expect("declarations"),
        vec![("Items".to_owned(), "null".to_owned())],
        "the declaration outlived the process that made it"
    );

    // And it is what the first connection re-declares.
    let script = Script::with(vec![ack()]);
    conn.attach(script.clone()).await.expect("attach");
    assert_eq!(
        *script.subscribes.lock().expect("subscribes lock"),
        vec![query],
        "the declaration reached the first server"
    );

    let (client, _pump) = ConnettoClient::with_pump(conn);
    client.release(&Items).await.expect("release");
    assert!(
        client
            .declarations()
            .await
            .expect("declarations")
            .is_empty(),
        "release removes the stored declaration"
    );
}

/// A subscription past its grace is not re-declared on the next connection,
/// and one still live beside it is.
///
/// Both halves matter. Sending nothing at all would pass a test that only
/// checked the expired one, so a live sibling has to travel in the same
/// attach. Releasing a zero-grace subscription makes it expire immediately.
#[tokio::test]
async fn a_subscription_past_its_grace_is_not_re_declared() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");
    let store = super::support::key_store(&credential).await;

    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<Script>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("open with no server");

    let ended = SubscriptionSpec::new("SELECT * FROM items WHERE id = 1");
    let live = SubscriptionSpec::new("SELECT * FROM items WHERE id = 2");
    conn.subscribe_spec_with_grace("wire-1", ended.clone(), core::time::Duration::ZERO)
        .await
        .expect("declare the one that will end");
    conn.subscribe_spec("wire-2", live.clone())
        .await
        .expect("declare the one that stays");

    conn.release_subscription("wire-1").expect("release");
    assert_eq!(
        conn.declared_subscriptions().expect("declared").len(),
        2,
        "both are still recorded until the next attach reads them"
    );

    let script = Script::with(vec![ack()]);
    conn.attach(script.clone()).await.expect("attach");

    assert_eq!(
        *script.subscribes.lock().expect("subscribes lock"),
        vec![live.query.clone()],
        "only the live subscription reached the server"
    );
    assert_eq!(
        conn.declared_subscriptions().expect("declared"),
        vec![("wire-2".to_owned(), live)],
        "and the ended one is gone rather than lingering"
    );
}

/// R45 step 1: a watch the previous run died still holding starts its
/// countdown at launch, so an abandoned one retires instead of being
/// re-declared for ever.
///
/// Such a record has no stop moment, because nothing released it: the process
/// simply ended. Left unanchored it reads live on every attach and `expired`
/// can never return it, so the server keeps a subscription nobody asked for
/// and the rows it covers can never be evicted.
///
/// The zero-grace watch is the half observable without waiting five minutes,
/// and it is also the contract: one that asked for no grace and died held is
/// dropped at once. A kept declaration must survive the same restart.
#[tokio::test]
async fn a_watch_the_previous_run_died_holding_starts_its_countdown_at_launch() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");

    let abandoned = SubscriptionSpec::new("SELECT * FROM items WHERE id = 1");
    let kept = SubscriptionSpec::new("SELECT * FROM items WHERE id = 2");
    let packed = {
        let store = super::support::key_store(&credential).await;
        let mut conn = ClientBuilder::new(
            super::support::bundle(DDL),
            super::support::NeverDial::<Script>::default(),
        )
        .signed_in(credential.clone())
        .durable(
            DataDir::new(dir.path().to_path_buf()),
            store,
            MemoryRefreshStore::default(),
        )
        .open_driven()
        .await
        .expect("open with no server");
        conn.subscribe_spec_with_grace("wire-1", abandoned, core::time::Duration::ZERO)
            .await
            .expect("declare the zero-grace watch");
        conn.subscribe_spec("wire-2", kept.clone())
            .await
            .expect("declare the one whose grace is still running");
        let (client, _pump) = ConnettoClient::with_pump(conn);
        let _packed = client
            .live(ItemById { id: 3 }, connetto_client::Lifetime::Kept)
            .await
            .expect("keep item");
        client
            .with_conn(|connection| {
                connection
                    .declared_subscriptions()
                    .expect("subscriptions")
                    .into_iter()
                    .find(|(identifier, _)| identifier == "wire-3")
                    .expect("kept subscription")
                    .1
            })
            .await
            .expect("connection")
    };

    let store = super::support::key_store(&credential).await;
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<Script>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("reopen");
    let script = Script::with(vec![ack()]);
    conn.attach(script.clone()).await.expect("attach");

    assert_eq!(
        *script.subscribes.lock().expect("subscribes lock"),
        vec![kept.query.clone(), packed.query.clone()],
        "the abandoned zero-grace watch is not re-declared, and the two that \
         still want their rows are"
    );
    assert_eq!(
        conn.declared_subscriptions()
            .expect("declared")
            .into_iter()
            .map(|(sub_id, _)| sub_id)
            .collect::<Vec<_>>(),
        vec!["wire-2".to_owned(), "wire-3".to_owned()],
        "and the abandoned record is forgotten rather than lingering"
    );
    assert_eq!(
        conn.declarations().expect("declarations"),
        vec![("item_by_id".to_owned(), r#"{"id":3}"#.to_owned())],
        "the kept declaration survives launch"
    );
}

/// The other half of the same launch anchor: the countdown exists so the UI
/// has time to re-claim, and re-claiming costs nothing.
///
/// Guards the anchor rather than demonstrating the defect, which is why it
/// passes before the fix too. Retiring the record at launch, or anchoring it
/// with no grace, would both satisfy the test above and fail this one.
#[tokio::test]
async fn a_re_claim_inside_the_grace_mints_no_second_subscription() {
    let dir = tempdir().expect("temp dir");
    let credential = super::support::held("tester");

    {
        let store = super::support::key_store(&credential).await;
        let conn = ClientBuilder::new(
            super::support::bundle(DDL),
            super::support::NeverDial::<Script>::default(),
        )
        .signed_in(credential.clone())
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
        let watching = client
            .live(Items, connetto_client::Lifetime::Element)
            .await
            .expect("watch");
        // Died holding it: the handle never runs its drop, so nothing releases
        // the subscription and its record keeps no stop moment.
        core::mem::forget(watching);
    }

    let store = super::support::key_store(&credential).await;
    let conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<Script>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("reopen");
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let again = client
        .live(Items, connetto_client::Lifetime::Element)
        .await
        .expect("re-watch the query the previous run died holding");

    assert_eq!(
        client
            .with_conn(|conn| conn.declared_subscriptions().expect("declared"))
            .await
            .expect("gate not locked")
            .into_iter()
            .map(|(sub_id, _)| sub_id)
            .collect::<Vec<_>>(),
        vec!["wire-1".to_owned()],
        "the screen mounting again re-claimed the record rather than minting a \
         second subscription for the same query"
    );
    assert!(
        client
            .with_conn(|conn| conn.expired_subscriptions().expect("expired"))
            .await
            .expect("gate not locked")
            .is_empty(),
        "and a re-claimed record is no longer counting down"
    );
    drop(again);
}

super::support::live_spec!(
    Items,
    Item,
    connetto_client::LiveQuery<Item>,
    items::table.order(items::id)
);

super::support::live_spec!(
    Drafts,
    Draft,
    connetto_client::LiveQuery<Draft>,
    drafts::table.order(drafts::id)
);

super::support::live_spec!(
    PositiveItems,
    Item,
    connetto_client::LiveQuery<Item>,
    items::table.filter(items::id.gt(0))
);

#[derive(serde::Serialize, serde::Deserialize)]
struct ItemById {
    id: i32,
}

impl connetto_client::LiveSpec for ItemById {
    const NAME: &'static str = "item_by_id";
    type Row = Item;
    type Handle = connetto_client::LiveQuery<Item>;

    fn query<T>(
        &self,
    ) -> impl connetto_client::Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: connetto_core::traits::Transport + connetto_core::traits::MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        items::table.filter(items::id.eq(self.id))
    }
}
