//! Grouped live specs track PostgreSQL changes and restore cached answers offline.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use connetto_client::{
    ClientBuilder, ClientEvent, ConnettoClient, ConnettoConnection, DataDir, Grant,
    MemoryRefreshStore,
};
use connetto_core::test_support::TestGrantChecker;
use connetto_server::{
    AbuseConfig, ManagerBuilder, Materializer, PgReadConnector, PgSnapshotSource, RequestGuard,
    RuntimeWritableCatalog, SessionManager, ThrottleConfig, TierLimits, WebSocketTransport,
    pg_write_target,
};
use connetto_test_harness::{ConnettoDefaults, Fixture, RosterAuth, committed_at};
use diesel::prelude::*;

super::support::live_spec!(
    StatusCounts,
    (Option<String>, i64),
    connetto_client::LiveGroups<Option<String>, i64>,
    orders::table
        .group_by(orders::status)
        .select((orders::status, diesel::dsl::count_star()))
);
super::support::live_spec!(
    ClassifiedStatusCounts,
    (Option<String>, i64),
    connetto_client::LiveGroups<Option<String>, i64>,
    connetto_client::Groups::new(by_status())
);
super::support::live_spec!(
    TopTwo,
    TopOrder,
    connetto_client::LiveRows<TopOrder>,
    connetto_client::Rows::new(
        orders::table
            .order(orders::id.desc())
            .limit(2)
            .select((orders::id, orders::status))
    )
);
use subql::{CdcSource, PgSqliteEmuSource, SourceItem};
use tokio::net::{TcpListener, TcpStream};

const PG_DDL: &str = "-- connetto:major 1\nCREATE TABLE orders (id INT PRIMARY KEY, status TEXT);";
// `IF NOT EXISTS` because `connect` replays the caller's DDL on every open.
const SQLITE_DDL: &str = "CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, status TEXT);";

diesel::table! {
    orders (id) {
        id -> BigInt,
        status -> Nullable<Text>,
    }
}

/// A manager whose computed subscriptions read through connetto's connector.
type Manager = SessionManager<PgSnapshotSource, RosterAuth, ConnettoDefaults, PgReadConnector>;

fn manager(fixture: &Fixture) -> Arc<Manager> {
    let guard = Arc::new(RequestGuard::new(
        ThrottleConfig::default()
            .with_identified(TierLimits::identified().with_read_timeout(Duration::from_secs(30))),
        AbuseConfig::default(),
    ));
    let pool = fixture.admin().clone();
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(PgReadConnector::with_session_setup(pool.clone()))
        .build()
        .expect("build materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    ManagerBuilder::new(
        materializer,
        PgSnapshotSource::from_ddl(pool.clone(), PG_DDL).expect("snapshot source"),
        // A grouped count is global, so the row policy never sees it.
        RosterAuth::granting("token", tables),
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(pool.clone()),
        pg_write_target::<ConnettoDefaults>(pool, PG_DDL).expect("build write target"),
    )
    .with_guard(guard)
    .build()
}

/// Serve one session on a fresh localhost listener.
async fn spawn_server(
    manager: Arc<Manager>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        let _ = manager.serve(transport).await;
    });
    (addr, server)
}

/// Connect a client over a real WebSocket against the durable replica the
/// credential names inside `dir`.
async fn connect(
    addr: std::net::SocketAddr,
    client_id: &str,
    dir: &std::path::Path,
) -> ConnettoConnection<WebSocketTransport<TcpStream>> {
    let credential = super::support::held_grant(
        Grant::new(format!(
            "user:938198f9-8fc3-50d8-9bc2-35a4df153963#{client_id}"
        )),
        "token",
    );
    let store = super::support::key_store(&credential).await;
    let mut conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("open replica");
    let stream = TcpStream::connect(addr).await.expect("connect");
    let transport = WebSocketTransport::connect("ws://127.0.0.1/", stream)
        .await
        .expect("ws connect");
    conn.attach(transport).await.expect("client connect");
    conn
}

/// The typed grouped query every test watches: one count per status.
fn by_status() -> impl diesel::query_builder::Query<
    SqlType = (
        diesel::sql_types::Nullable<diesel::sql_types::Text>,
        diesel::sql_types::BigInt,
    ),
> + diesel::query_builder::QueryFragment<diesel::sqlite::Sqlite> {
    orders::table
        .group_by(orders::status)
        .select((orders::status, diesel::dsl::count_star()))
}

/// Run `sql` on the emulated source and dispatch every event it produced.
async fn apply(
    fixture: &Fixture,
    source: &mut PgSqliteEmuSource,
    manager: &Arc<Manager>,
    sql: &str,
) {
    source.execute_sql(sql).expect("execute dml");
    let at = fixture.commit_now().await;
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager
            .dispatch_event(&committed_at(event, at))
            .await
            .expect("dispatch");
    }
}

/// Await the next map change, bounded so a wedged path fails, not hangs.
async fn next_change(groups: &mut connetto_client::LiveGroups<Option<String>, i64>) {
    tokio::time::timeout(Duration::from_secs(5), groups.changed())
        .await
        .expect("map change timed out")
        .expect("driver alive");
}

fn entry(status: &str, count: i64) -> (Option<String>, i64) {
    (Some(status.to_owned()), count)
}

/// R84 step 1's live half: the seed arrives as a typed map, a fold delta
/// moves one entry, a group born on the change stream appears under its own
/// key, and an emptied one leaves the map.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grouped_watch_maintains_one_entry_per_group() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP TABLE IF EXISTS orders CASCADE").await;
    fixture
        .exec("CREATE TABLE orders (id INT PRIMARY KEY, status TEXT)")
        .await;
    fixture
        .exec("INSERT INTO orders VALUES (1, 'open'), (2, 'open')")
        .await;
    let manager = manager(&fixture);
    let (addr, server) = spawn_server(Arc::clone(&manager)).await;

    let dir = tempfile::tempdir().expect("temp dir");
    let conn = connect(addr, "grouped", dir.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let mut events = client.events();

    let mut groups = client
        .live(StatusCounts, connetto_client::Lifetime::Element)
        .await
        .expect("live groups");
    assert!(groups.map().is_empty(), "nothing has arrived yet");

    // The seeded group arrives as one keyed upsert and lands in the map.
    tokio::select! {
        () = next_change(&mut groups) => {}
        refused = async {
            loop {
                if let Ok(ClientEvent::NonFatal { detail, .. }) = events.recv().await {
                    break detail;
                }
            }
        } => panic!("the grouped subscription was refused: {refused}"),
    }
    assert_eq!(
        groups.map(),
        HashMap::from([entry("open", 2)]),
        "the seed is the fixture's one group"
    );
    assert!(groups.as_of_secs().is_some(), "the map carries its as-of");

    // A fold delta moves the existing entry.
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    apply(
        &fixture,
        &mut source,
        &manager,
        "INSERT INTO orders VALUES (4, 'open')",
    )
    .await;
    next_change(&mut groups).await;
    assert_eq!(groups.map(), HashMap::from([entry("open", 3)]));

    // A group born on the change stream appears beside it.
    apply(
        &fixture,
        &mut source,
        &manager,
        "INSERT INTO orders VALUES (100, 'done')",
    )
    .await;
    next_change(&mut groups).await;
    assert_eq!(
        groups.map(),
        HashMap::from([entry("open", 3), entry("done", 1)]),
    );

    // Emptying the young group removes exactly its entry.
    apply(
        &fixture,
        &mut source,
        &manager,
        "DELETE FROM orders WHERE id = 100",
    )
    .await;
    next_change(&mut groups).await;
    assert_eq!(groups.map(), HashMap::from([entry("open", 3)]));

    drop(groups);
    drop(client);
    server.await.expect("join server");
}

/// R84 step 1's resting half, R83's done-when extended to groups: a client
/// restarted offline shows the last synced map from the resting table, not an
/// empty one, before any reconnect.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_reads_the_last_synced_map_from_the_resting_table() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP TABLE IF EXISTS orders CASCADE").await;
    fixture
        .exec("CREATE TABLE orders (id INT PRIMARY KEY, status TEXT)")
        .await;
    fixture
        .exec("INSERT INTO orders VALUES (1, 'open'), (2, 'done')")
        .await;
    let manager = manager(&fixture);
    let (addr, server) = spawn_server(Arc::clone(&manager)).await;

    let dir = tempfile::tempdir().expect("temp dir");

    // First run: watch, see the seeded map, and let the pump rest it. Driven
    // through `with_pump` so the reopen waits for a fully closed connection.
    let conn = connect(addr, "resting", dir.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    let pump = tokio::spawn(pump);
    let mut groups = client
        .live(ClassifiedStatusCounts, connetto_client::Lifetime::Element)
        .await
        .expect("watch groups");
    while groups.map().len() < 2 {
        next_change(&mut groups).await;
    }
    assert_eq!(
        groups.map(),
        HashMap::from([entry("open", 1), entry("done", 1)]),
    );
    drop(groups);
    drop(client);
    pump.await.expect("first pump ends");
    server.abort();

    // Restart offline against the same file, before any server is reachable.
    let credential = super::support::held_grant(
        Grant::new("user:938198f9-8fc3-50d8-9bc2-35a4df153963#resting"),
        "token",
    );
    let store = super::support::key_store(&credential).await;
    let conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("reopen offline");
    assert!(!conn.is_connected(), "the restart reaches no server");
    let (client, pump) = ConnettoClient::with_pump(conn);
    let pump = tokio::spawn(pump);
    let groups = client
        .live(ClassifiedStatusCounts, connetto_client::Lifetime::Element)
        .await
        .expect("watch groups offline");
    assert_eq!(
        groups.map(),
        HashMap::from([entry("open", 1), entry("done", 1)]),
        "the last synced map rests through the restart, read before any reconnect",
    );
    assert!(
        groups.as_of_secs().is_some(),
        "the rested map carries its as-of time",
    );
    drop(groups);
    drop(client);
    pump.await.expect("second pump ends");
}

/// One answer row of the top-orders window, loaded through diesel from the
/// window's `(id, status)` columns in select order.
#[derive(Debug, Clone, PartialEq, diesel::Queryable, serde::Serialize, serde::Deserialize)]
struct TopOrder {
    id: i64,
    status: Option<String>,
}

/// R84 step 2: a row-shaped query the server computes (here a latest-N
/// window, which registers as a whole re-read) renders as a live answer that
/// is replaced whole on every move, and a restart with no server reachable
/// reads the last synced answer from the resting table.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_shaped_watch_replaces_the_answer_whole() {
    let fixture = Fixture::acquire().await;
    fixture.exec("DROP TABLE IF EXISTS orders CASCADE").await;
    fixture
        .exec("CREATE TABLE orders (id INT PRIMARY KEY, status TEXT)")
        .await;
    fixture
        .exec("INSERT INTO orders VALUES (1, 'a'), (2, 'b'), (3, 'c')")
        .await;
    let manager = manager(&fixture);
    let (addr, server) = spawn_server(Arc::clone(&manager)).await;

    let dir = tempfile::tempdir().expect("temp dir");
    let conn = connect(addr, "rows", dir.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    let pump = tokio::spawn(pump);

    let mut top = client
        .live(TopTwo, connetto_client::Lifetime::Element)
        .await
        .expect("watch rows");
    let expect = |ids: &[(i64, &str)]| {
        ids.iter()
            .map(|(id, status)| TopOrder {
                id: *id,
                status: Some((*status).to_owned()),
            })
            .collect::<Vec<_>>()
    };

    // The first answer arrives whole, newest first, possibly before `watch_rows` returns.
    let first = expect(&[(3, "c"), (2, "b")]);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while top.rows() != first {
        tokio::time::timeout_at(deadline, top.changed())
            .await
            .expect("first answer timed out")
            .expect("driver alive");
    }
    assert!(top.as_of_secs().is_some(), "the answer carries its as-of");

    // A new row enters the window: the change stream triggers a re-read
    // against the fixture, whose data moved the same way, and the answer is
    // replaced whole.
    fixture.exec("INSERT INTO orders VALUES (100, 'z')").await;
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    apply(
        &fixture,
        &mut source,
        &manager,
        "INSERT INTO orders VALUES (100, 'z')",
    )
    .await;
    tokio::time::timeout(Duration::from_secs(5), top.changed())
        .await
        .expect("re-read timed out")
        .expect("driver alive");
    assert_eq!(top.rows(), expect(&[(100, "z"), (3, "c")]));

    drop(top);
    drop(client);
    pump.await.expect("first pump ends");
    server.abort();

    // Restart offline against the same file: the last synced answer rests.
    let credential = super::support::held_grant(
        Grant::new("user:938198f9-8fc3-50d8-9bc2-35a4df153963#rows"),
        "token",
    );
    let store = super::support::key_store(&credential).await;
    let conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("reopen offline");
    assert!(!conn.is_connected(), "the restart reaches no server");
    let (client, pump) = ConnettoClient::with_pump(conn);
    let pump = tokio::spawn(pump);
    let top = client
        .live(TopTwo, connetto_client::Lifetime::Element)
        .await
        .expect("watch rows offline");
    assert_eq!(
        top.rows(),
        expect(&[(100, "z"), (3, "c")]),
        "the last synced answer rests through the restart, read before any reconnect",
    );
    drop(top);
    drop(client);
    pump.await.expect("second pump ends");
}
