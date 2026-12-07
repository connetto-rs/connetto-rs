//! Docker-free end-to-end loop: the real client against the real server.
//!
//! Runs a `connetto-server` in-process over a localhost WebSocket, backed by the
//! SQLite emulator standing in for Postgres CDC, and drives the real
//! `connetto-client` through it:
//!
//! 1. subscribe and apply the initial snapshot into the local replica;
//! 2. receive and apply a live insert driven through the emulator;
//! 3. write locally through the client's managed connection and `push`, and see
//!    the mutation land on the server's write target.
//!
//! Reads on both sides go through typed diesel queries; backend DML stays SQL.
//!
//! Needs Docker: the fixture starts its own Postgres.

#![expect(
    clippy::too_many_lines,
    reason = "the test walks its scenario in order and a split would hide the sequence"
)]

use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use connetto_client::{
    AffectedRow, ClientBuilder, ClientEvent, ConnettoClient, ConnettoConnection, DataDir, Grant,
    KeyValue, LiveQuery, MemoryRefreshStore, RawSql, Watchable,
};
use connetto_core::messages::{
    AggregateChange, MutationRejectReason, SUBSCRIPTION_REFUSED, SqliteValue,
};
use connetto_core::{Cursor, test_support::TestGrantChecker, traits::HandshakeAuthority};
use connetto_server::{
    ConnettoReadSetup, InMemoryOplog, ManagerBuilder, Materializer, NoConnector, Oplog,
    OplogConfig, PageSpec, PgOplog, RuntimeWritableCatalog, SessionConfig, SessionManager,
    SnapshotEstimate, SnapshotPage, SnapshotSource, WebSocketTransport, pg_write_target,
};
use connetto_test_harness::wire_tables::orders_table;
use connetto_test_harness::{ConnettoDefaults, Fixture, RosterAuth, WITHHELD_ID};
use diesel::prelude::*;
use diesel::sql_query;
use sqlite_diff_rs::{DiffOps, Insert, PatchSet, SimpleTable, Value};
use subql::backend::{Postgres, ScalarFamily, Value as PgValue};
use subql::reexec::{
    AsyncConnector, FailureClass, ReadQuery, RowPage, ScalarRowError, Snapshot as ConnectorRead,
};
use subql::{CdcSource, PgCommitPosition, PgLsn, PgSnapshotFence, PgSqliteEmuSource, SourceItem};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

const PG_DDL: &str =
    "CREATE TABLE orders (id INT PRIMARY KEY, price FLOAT, quantity INT, status TEXT);";
// `IF NOT EXISTS` because `connect` replays the caller's DDL on every open, so
// a test that reopens one replica across two server runs would otherwise fail
// there rather than at what it is testing.
const SQLITE_DDL: &str = "CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, price REAL, \
                          quantity INTEGER, status TEXT);";
const QUERY: &str = "SELECT * FROM orders WHERE quantity > 0";

fn test_verifier() -> Arc<dyn HandshakeAuthority> {
    Arc::new(TestGrantChecker)
}

/// Internal helper struct to hold snapshot data for test doubles.
struct SnapshotData {
    patchset: Vec<u8>,
    cursor: Cursor,
}

/// The one-row `orders` seed snapshot both snapshot sources serve, so a
/// recording source and the plain seed stay byte-identical.
fn seed_snapshot() -> SnapshotData {
    let table = orders_table();
    let insert = Insert::<_, String, Vec<u8>>::from(table)
        .set(0, Value::Integer(1))
        .expect("set id")
        .set(1, Value::Real(1.0))
        .expect("set price")
        .set(2, Value::Integer(3))
        .expect("set quantity")
        .set(3, Value::Text("seed".to_owned()))
        .expect("set status");
    let patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new()
        .insert(insert)
        .build();
    SnapshotData {
        patchset,
        cursor: Cursor::new(Vec::new()),
    }
}

/// A snapshot source returning one seed row, standing in for the rows a real
/// Connector would read from Postgres at snapshot time.
struct SeedSnapshot;

impl SnapshotSource for SeedSnapshot {
    type Error = std::convert::Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        Ok(SnapshotEstimate {
            rows: 0.0,
            width: 0,
        })
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn snapshot_page(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        let snapshot = seed_snapshot();
        Ok(SnapshotPage {
            patchset: snapshot.patchset,
            cursor: snapshot.cursor,
            next: None,
            filled: false,
            widest_row: 0,
            rows: 0,
            bytes: 0,
        })
    }
}

/// The resume position `CursoredSeed` names, so the assertions can say which
/// cursor they mean rather than testing merely for absence.
const SEED_CURSOR: u64 = 42;

/// The one-row seed under a non-empty cursor.
///
/// Every other source here leaves the cursor empty, and the client skips
/// persisting an empty one, so a source that carries a real resume position is
/// what makes the durability question observable at all.
struct CursoredSeed;

impl SnapshotSource for CursoredSeed {
    type Error = std::convert::Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        Ok(SnapshotEstimate {
            rows: 0.0,
            width: 0,
        })
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn snapshot_page(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        let snapshot = seed_snapshot();
        Ok(SnapshotPage {
            patchset: snapshot.patchset,
            cursor: Cursor::new(SEED_CURSOR.to_be_bytes().to_vec()),
            next: None,
            filled: false,
            widest_row: 0,
            rows: 0,
            bytes: 0,
        })
    }
}

/// A snapshot source that serves the one-row seed and records every
/// subscription's `select_sql`, so a test can count how many distinct wire
/// subscriptions actually reached the server.
#[derive(Clone)]
struct RecordingSeed {
    seen: Arc<Mutex<Vec<String>>>,
}

impl SnapshotSource for RecordingSeed {
    type Error = std::convert::Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        Ok(SnapshotEstimate {
            rows: 0.0,
            width: 0,
        })
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn snapshot_page(
        &self,
        select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        if let Ok(mut seen) = self.seen.lock() {
            seen.push(select_sql.to_owned());
        }
        let snapshot = seed_snapshot();
        Ok(SnapshotPage {
            patchset: snapshot.patchset,
            cursor: snapshot.cursor,
            next: None,
            filled: false,
            widest_row: 0,
            rows: 0,
            bytes: 0,
        })
    }
}

diesel::table! {
    /// Orders table, primary key id.
    orders (id) {
        /// Order identifier, the primary key.
        id -> diesel::sql_types::BigInt,
        /// Unit price per item.
        price -> diesel::sql_types::Double,
        /// Number of items in the order.
        quantity -> diesel::sql_types::BigInt,
        /// Order state as a string.
        status -> diesel::sql_types::Text,
    }
}
diesel::table! {
    /// Metrics table, primary key id.
    metrics (id) {
        /// Observation identifier, the primary key.
        id -> diesel::sql_types::BigInt,
        /// Timestamp when the observation was recorded.
        seen -> diesel::sql_types::Timestamp,
    }
}

#[derive(Queryable, QueryableByName, Selectable, Debug, PartialEq, Clone)]
#[diesel(table_name = orders)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Order {
    id: i64,
    price: f64,
    quantity: i64,
    status: String,
}

fn order(id: i64, price: f64, quantity: i64, status: &str) -> Order {
    Order {
        id,
        price,
        quantity,
        status: status.to_owned(),
    }
}

fn orders(conn: &mut SqliteConnection) -> Vec<Order> {
    orders::table
        .order(orders::id)
        .select(Order::as_select())
        .load(conn)
        .expect("read orders")
}

// A second synced table exercising strongly typed, non-trivial columns through
// watch_fn: a `rosetta_uuid::Uuid` primary key (stored as a SQLite BLOB, the
// same client-authored key strategy the demos use) and a `bool` flag. The
// materializer and emulator see `BYTEA` (which pg2sqlite maps to BLOB, wire
// identical to a real `uuid` column) and `BOOLEAN`; the client replica stores
// BLOB and INTEGER.
const GADGETS_PG_DDL: &str =
    "CREATE TABLE gadgets (id BYTEA PRIMARY KEY, active BOOLEAN NOT NULL, label TEXT NOT NULL);";
const GADGETS_SQLITE_DDL: &str = "CREATE TABLE gadgets (id BLOB PRIMARY KEY NOT NULL, active \
                                  INTEGER NOT NULL, label TEXT NOT NULL);";

diesel::table! {
    /// Gadgets table, primary key id.
    gadgets (id) {
        /// Gadget identifier, the primary key.
        id -> rosetta_uuid::sql_types::Uuid,
        /// Whether the gadget is currently active.
        active -> diesel::sql_types::Bool,
        /// Descriptive label for the gadget.
        label -> diesel::sql_types::Text,
    }
}

#[derive(Queryable, Selectable, Debug, PartialEq, Clone)]
#[diesel(table_name = gadgets)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Gadget {
    id: rosetta_uuid::Uuid,
    active: bool,
    label: String,
}

fn gadget(id: rosetta_uuid::Uuid, active: bool, label: &str) -> Gadget {
    Gadget {
        id,
        active,
        label: label.to_owned(),
    }
}

/// A snapshot source serving a fixed set of typed `gadgets` rows, so the
/// rich-type `watch_fn` test starts from a known replica. Each row's uuid key is
/// encoded to its 16-byte blob and the bool to 0 or 1, the exact wire shapes a
/// real Postgres `uuid` and `boolean` column emit.
struct GadgetSeed {
    rows: Vec<Gadget>,
}

impl SnapshotSource for GadgetSeed {
    type Error = std::convert::Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        Ok(SnapshotEstimate {
            rows: 0.0,
            width: 0,
        })
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn snapshot_page(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        let mut patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new();
        for row in &self.rows {
            let table = SimpleTable::new(
                "gadgets",
                &[("id", ""), ("active", ""), ("label", "")],
                &[0],
            );
            let insert = Insert::<_, String, Vec<u8>>::from(table)
                .set(0, Value::Blob(<[u8; 16]>::from(row.id).to_vec()))
                .expect("set id")
                .set(1, Value::Integer(i64::from(row.active)))
                .expect("set active")
                .set(2, Value::Text(row.label.clone()))
                .expect("set label");
            patchset = patchset.insert(insert);
        }
        Ok(SnapshotPage {
            patchset: patchset.build(),
            cursor: Cursor::new(Vec::new()),
            next: None,
            filled: false,
            widest_row: 0,
            rows: 0,
            bytes: 0,
        })
    }
}

/// A snapshot source that reports when its read starts and holds it open until
/// the test releases it, so a change can commit inside the subscribe window.
/// Carried over from the R28 reproduction: the window is controlled rather
/// than raced.
struct GatedSnapshot {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    rows: Vec<Order>,
}

impl SnapshotSource for GatedSnapshot {
    type Error = std::convert::Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        Ok(SnapshotEstimate {
            rows: 0.0,
            width: 0,
        })
    }

    async fn snapshot_page(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        self.entered.notify_one();
        self.release.notified().await;
        let mut patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new();
        for row in &self.rows {
            let table = orders_table();
            let insert = Insert::<_, String, Vec<u8>>::from(table)
                .set(0, Value::Integer(row.id))
                .expect("set id")
                .set(1, Value::Real(row.price))
                .expect("set price")
                .set(2, Value::Integer(row.quantity))
                .expect("set quantity")
                .set(3, Value::Text(row.status.clone()))
                .expect("set status");
            patchset = patchset.insert(insert);
        }
        Ok(SnapshotPage {
            patchset: patchset.build(),
            cursor: Cursor::new(Vec::new()),
            next: None,
            filled: false,
            widest_row: 0,
            rows: 0,
            bytes: 0,
        })
    }
}

fn gadgets_write_target(fixture: &Fixture) -> connetto_server::PgWriteTarget<ConnettoDefaults> {
    pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), GADGETS_PG_DDL)
        .expect("build write target")
}

fn server_write_target(fixture: &Fixture) -> connetto_server::PgWriteTarget<ConnettoDefaults> {
    pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target")
}

/// A Postgres write target seeded with one `orders` row at `status`, standing in
/// for a server whose version already moved past the client's snapshot basis.
async fn seeded_orders_target(
    fixture: &Fixture,
    status: &str,
) -> connetto_server::PgWriteTarget<ConnettoDefaults> {
    reset_orders(fixture).await;
    let mut conn = fixture.admin().get().await.expect("admin connection");
    diesel_async::RunQueryDsl::execute(
        diesel::insert_into(pg_orders::orders::table).values((
            pg_orders::orders::id.eq(1_i32),
            pg_orders::orders::price.eq(1.0_f64),
            pg_orders::orders::quantity.eq(3_i32),
            pg_orders::orders::status.eq(status),
        )),
        &mut *conn,
    )
    .await
    .expect("seed order");
    pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target")
}

// The server write target schema (Postgres): INT maps to Integer (i32),
// narrower than the client replica's BigInt.
mod pg_orders {
    diesel::table! {
        /// Orders table, primary key id.
        orders (id) {
            /// Order identifier, the primary key.
            id -> diesel::sql_types::Integer,
            /// Unit price per item.
            price -> diesel::sql_types::Double,
            /// Number of items in the order.
            quantity -> diesel::sql_types::Integer,
            /// Order state as a string.
            status -> diesel::sql_types::Text,
        }
    }
}

/// Reset the fixture to a fresh `orders` table with the watermark provisioned.
async fn reset_orders(fixture: &Fixture) {
    fixture
        .setup(&[
            "DROP TABLE IF EXISTS orders CASCADE",
            "DROP TABLE IF EXISTS _connetto_writers, _connetto_settled CASCADE",
            "CREATE TABLE orders (id INT PRIMARY KEY, price FLOAT, quantity INT, status TEXT)",
        ])
        .await;
    connetto_test_harness::provision_writers(fixture.admin()).await;
}

/// The server target's orders, read as admin, mapped to the client `Order`.
async fn server_orders(fixture: &Fixture) -> Vec<Order> {
    let mut conn = fixture.admin().get().await.expect("admin connection");
    let query = pg_orders::orders::table
        .order(pg_orders::orders::id)
        .select((
            pg_orders::orders::id,
            pg_orders::orders::price,
            pg_orders::orders::quantity,
            pg_orders::orders::status,
        ));
    let rows: Vec<(i32, f64, i32, String)> = diesel_async::RunQueryDsl::load(query, &mut *conn)
        .await
        .expect("read server orders");
    rows.into_iter()
        .map(|(id, price, quantity, status)| {
            order(i64::from(id), price, i64::from(quantity), &status)
        })
        .collect()
}

/// Pump the client until it observes an event matching `pred`, applying every
/// frame in between.
async fn pump_until(
    client: &mut ConnettoConnection<WebSocketTransport<TcpStream>>,
    pred: impl Fn(&ClientEvent) -> bool,
) -> ClientEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let event = tokio::time::timeout_at(deadline, client.pump_one())
            .await
            .expect("client pump timed out")
            .expect("client pump failed");
        assert_ne!(event, ClientEvent::Closed, "connection closed early");
        if pred(&event) {
            return event;
        }
    }
}

/// Apply every frame that arrives within `window`, then stop, returning the
/// events seen. For assertions about what did or did not reach the replica,
/// where waiting for a named event would hang precisely in the failing case.
async fn pump_for(
    client: &mut ConnettoConnection<WebSocketTransport<TcpStream>>,
    window: Duration,
) -> Vec<ClientEvent> {
    let deadline = tokio::time::Instant::now() + window;
    let mut seen = Vec::new();
    while let Ok(event) = tokio::time::timeout_at(deadline, client.pump_one()).await {
        let event = event.expect("client pump failed");
        assert_ne!(event, ClientEvent::Closed, "connection closed early");
        seen.push(event);
    }
    seen
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_syncs_snapshot_live_and_uploads_a_mutation() {
    let fixture = Fixture::acquire().await;
    reset_orders(&fixture).await;
    // Server: orders is writable so client mutations apply; snapshot seeds one row.
    let writable = RuntimeWritableCatalog::builder().writable("orders").build();
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(writable)
        .build()
        .expect("build materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        server_write_target(&fixture),
    )
    .build();

    // Serve one connection over a localhost WebSocket.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    // Client: connect over the socket with a file-backed local replica.
    let db = tempfile::tempdir().expect("temp dir");
    let credential = super::support::held("token");
    let store = super::support::key_store(&credential).await;
    let mut client = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(db.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("client open");
    let stream = TcpStream::connect(addr).await.expect("connect");
    let transport = WebSocketTransport::connect("ws://127.0.0.1/", stream)
        .await
        .expect("ws connect");
    client.attach(transport).await.expect("client connect");

    // Subscribe and apply the initial snapshot.
    client.subscribe("orders", QUERY).await.expect("subscribe");
    pump_until(&mut client, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed")],
        "snapshot seed row reached the local replica",
    );

    // Drive a live insert through the emulator and apply it on the client.
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (7, 9.5, 5, 'paid')")
        .expect("insert 7");
    source
        .execute_sql(&format!(
            "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 1, 'withheld')"
        ))
        .expect("emu insert withheld");
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager
            .dispatch_event(&event)
            .await
            .expect("dispatch event");
    }
    pump_until(&mut client, |e| matches!(e, ClientEvent::LivePatch { .. })).await;
    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed"), order(7, 9.5, 5, "paid")],
        "live insert reached the local replica",
    );

    // Write locally through the managed connection; the outbox records it.
    sql_query("INSERT INTO orders (id, price, quantity, status) VALUES (9, 2.0, 1, 'local')")
        .execute(client.conn())
        .expect("local insert");
    let seq = client
        .push()
        .await
        .expect("push")
        .expect("a mutation was sent");
    assert_eq!(seq, 1, "first mutation carries client_seq 1");

    // Barrier: the pong proves the server handled the mutation frames first.
    client.ping(1).await.expect("ping");
    pump_until(
        &mut client,
        |e| matches!(e, ClientEvent::Pong { nonce } if *nonce == 1),
    )
    .await;

    // The uploaded write landed on the server's write target.
    assert_eq!(
        server_orders(&fixture).await,
        vec![order(9, 2.0, 1, "local")],
        "the client's local write was uploaded and applied on the server",
    );
    // And it is present locally too.
    assert_eq!(
        orders(client.conn()),
        vec![
            order(1, 1.0, 3, "seed"),
            order(7, 9.5, 5, "paid"),
            order(9, 2.0, 1, "local"),
        ],
        "the local write is visible in the local replica",
    );

    // A mutation targeting the withheld key is refused by the auth policy.
    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(WITHHELD_ID),
            orders::price.eq(0.0_f64),
            orders::quantity.eq(1_i64),
            orders::status.eq("withheld"),
        ))
        .execute(client.conn())
        .expect("optimistic withheld insert");
    let withheld_seq = client
        .push()
        .await
        .expect("push")
        .expect("withheld mutation sent");
    assert_eq!(withheld_seq, 2, "withheld mutation carries client_seq 2");
    let refused = pump_until(&mut client, |e| {
        matches!(e, ClientEvent::MutationRejected { .. })
    })
    .await;
    assert!(
        matches!(&refused, ClientEvent::MutationRejected { rows, .. }
            if rows.iter().any(|r| r.key.contains(&KeyValue::Int(WITHHELD_ID)))),
        "the withheld row mutation was refused",
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

/// Drive `next_event` until an event matches `pred`, accumulating every table
/// name reported changed along the way.
async fn step_until(
    client: &mut ConnettoConnection<WebSocketTransport<TcpStream>>,
    pred: impl Fn(&ClientEvent) -> bool,
) -> Vec<String> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut changed = Vec::new();
    loop {
        let step = tokio::time::timeout_at(deadline, client.next_event())
            .await
            .expect("client step timed out")
            .expect("client step failed");
        assert_ne!(step.event, ClientEvent::Closed, "connection closed early");
        changed.extend(step.changed_tables);
        if pred(&step.event) {
            return changed;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_autosubmits_writes_and_reports_changed_tables() {
    let fixture = Fixture::acquire().await;
    reset_orders(&fixture).await;
    // Same wiring as the primary test: orders is writable, the snapshot seeds one
    // row.
    let writable = RuntimeWritableCatalog::builder().writable("orders").build();
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(writable)
        .build()
        .expect("build materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        server_write_target(&fixture),
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let credential = super::support::held("token");
    let store = super::support::key_store(&credential).await;
    let mut client = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(db.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("client open");
    let stream = TcpStream::connect(addr).await.expect("connect");
    let transport = WebSocketTransport::connect("ws://127.0.0.1/", stream)
        .await
        .expect("ws connect");
    client.attach(transport).await.expect("client connect");

    // The snapshot arrives through next_event, which reports the changed table.
    client.subscribe("orders", QUERY).await.expect("subscribe");
    let changed = step_until(&mut client, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    assert!(
        changed.iter().any(|t| t == "orders"),
        "snapshot apply reports orders as changed",
    );
    assert_eq!(orders(client.conn()), vec![order(1, 1.0, 3, "seed")]);

    // A live insert is applied and reported through next_event.
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (7, 9.5, 5, 'paid')")
        .expect("insert 7");
    source
        .execute_sql(&format!(
            "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 1, 'withheld')"
        ))
        .expect("emu insert withheld");
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager
            .dispatch_event(&event)
            .await
            .expect("dispatch event");
    }
    let changed = step_until(&mut client, |e| matches!(e, ClientEvent::LivePatch { .. })).await;
    assert!(
        changed.iter().any(|t| t == "orders"),
        "live insert reports orders as changed",
    );
    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed"), order(7, 9.5, 5, "paid")],
    );

    // Auto-submit: write locally without an explicit push. The next loop step
    // flushes it (uploading to the server) while applying the queued live patch.
    sql_query("INSERT INTO orders (id, price, quantity, status) VALUES (9, 2.0, 1, 'local')")
        .execute(client.conn())
        .expect("local insert");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (8, 4.0, 2, 'more')")
        .expect("insert 8");
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager
            .dispatch_event(&event)
            .await
            .expect("dispatch event");
    }
    step_until(&mut client, |e| matches!(e, ClientEvent::LivePatch { .. })).await;

    // Barrier: the pong proves the server handled the auto-submitted mutation.
    client.ping(1).await.expect("ping");
    step_until(
        &mut client,
        |e| matches!(e, ClientEvent::Pong { nonce } if *nonce == 1),
    )
    .await;

    // The local write reached the server's write target without a push() call.
    assert_eq!(
        server_orders(&fixture).await,
        vec![order(9, 2.0, 1, "local")],
        "the local write auto-submitted through next_event",
    );
    assert_eq!(
        orders(client.conn()),
        vec![
            order(1, 1.0, 3, "seed"),
            order(7, 9.5, 5, "paid"),
            order(8, 4.0, 2, "more"),
            order(9, 2.0, 1, "local"),
        ],
    );

    // A mutation targeting the withheld key is refused by the auth policy.
    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(WITHHELD_ID),
            orders::price.eq(0.0_f64),
            orders::quantity.eq(1_i64),
            orders::status.eq("withheld"),
        ))
        .execute(client.conn())
        .expect("optimistic withheld insert");
    client
        .flush()
        .await
        .expect("flush")
        .expect("withheld mutation submitted");
    let refused = pump_until(&mut client, |e| {
        matches!(e, ClientEvent::MutationRejected { .. })
    })
    .await;
    assert!(
        matches!(&refused, ClientEvent::MutationRejected { rows, .. }
            if rows.iter().any(|r| r.key.contains(&KeyValue::Int(WITHHELD_ID)))),
        "the withheld row mutation was refused",
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_is_a_diesel_connection() {
    let fixture = Fixture::acquire().await;
    reset_orders(&fixture).await;
    // orders is writable so the client mutation applies. No subscription is
    // needed: this exercises the diesel Connection impl and auto-submit.
    let writable = RuntimeWritableCatalog::builder().writable("orders").build();
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(writable)
        .build()
        .expect("build materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        server_write_target(&fixture),
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let credential = super::support::held("token");
    let store = super::support::key_store(&credential).await;
    let mut client = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(db.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("client open");
    let stream = TcpStream::connect(addr).await.expect("connect");
    let transport = WebSocketTransport::connect("ws://127.0.0.1/", stream)
        .await
        .expect("ws connect");
    client.attach(transport).await.expect("client connect");

    // Write through the diesel Connection impl: a typed insert runs on
    // `&mut client` directly, with no `.conn()` and no manual push.
    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(15_i64),
            orders::price.eq(3.5_f64),
            orders::quantity.eq(2_i64),
            orders::status.eq("typed"),
        ))
        .execute(&mut client)
        .expect("typed insert through the connection");

    // Read back through the LoadConnection impl on `&mut client`.
    assert_eq!(
        orders::table
            .order(orders::id)
            .select(Order::as_select())
            .load::<Order>(&mut client)
            .expect("typed load"),
        vec![order(15, 3.5, 2, "typed")],
        "the typed write is visible through a typed load on the connection",
    );

    // The commit hook marked the write dirty; flush auto-submits it.
    let seq = client
        .flush()
        .await
        .expect("flush")
        .expect("a mutation was auto-submitted");
    assert_eq!(seq, 1, "first auto-submitted mutation carries client_seq 1");

    // Barrier: the pong proves the server handled the mutation.
    client.ping(1).await.expect("ping");
    pump_until(
        &mut client,
        |e| matches!(e, ClientEvent::Pong { nonce } if *nonce == 1),
    )
    .await;

    // The write reached the server's write target through the diesel connection.
    assert_eq!(
        server_orders(&fixture).await,
        vec![order(15, 3.5, 2, "typed")],
        "the typed write auto-submitted to the server",
    );

    // A mutation targeting the withheld key is refused by the auth policy.
    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(WITHHELD_ID),
            orders::price.eq(0.0_f64),
            orders::quantity.eq(1_i64),
            orders::status.eq("withheld"),
        ))
        .execute(&mut client)
        .expect("optimistic withheld insert");
    client
        .flush()
        .await
        .expect("flush")
        .expect("withheld mutation submitted");
    let refused = pump_until(&mut client, |e| {
        matches!(e, ClientEvent::MutationRejected { .. })
    })
    .await;
    assert!(
        matches!(&refused, ClientEvent::MutationRejected { rows, .. }
            if rows.iter().any(|r| r.key.contains(&KeyValue::Int(WITHHELD_ID)))),
        "the withheld row mutation was refused",
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_write_rolls_back_locally() {
    let fixture = Fixture::acquire().await;
    // A materializer with no writable tables rejects every client mutation, so
    // the optimistic local write must be undone when the reject arrives.
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let target = server_write_target(&fixture);
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let credential = super::support::held("token");
    let store = super::support::key_store(&credential).await;
    let mut client = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(db.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("client open");
    let stream = TcpStream::connect(addr).await.expect("connect");
    let transport = WebSocketTransport::connect("ws://127.0.0.1/", stream)
        .await
        .expect("ws connect");
    client.attach(transport).await.expect("client connect");

    // Optimistic local write through the connection.
    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(99_i64),
            orders::price.eq(1.0_f64),
            orders::quantity.eq(1_i64),
            orders::status.eq("nope"),
        ))
        .execute(&mut client)
        .expect("optimistic insert");
    assert_eq!(
        orders::table
            .order(orders::id)
            .select(Order::as_select())
            .load::<Order>(&mut client)
            .expect("load"),
        vec![order(99, 1.0, 1, "nope")],
        "the optimistic write is visible locally before the server responds",
    );

    // Auto-submit, then pump the rejection. Handling the reject rolls it back.
    client
        .flush()
        .await
        .expect("flush")
        .expect("a mutation was submitted");
    let event = pump_until(&mut client, |e| {
        matches!(e, ClientEvent::MutationRejected { .. })
    })
    .await;
    assert_eq!(
        event,
        ClientEvent::MutationRejected {
            writer: client.bound_writer().expect("bound writer"),
            client_seq: 1,
            reason: MutationRejectReason::SchemaMismatch,
            rows: vec![AffectedRow {
                table: "orders".to_owned(),
                key: vec![KeyValue::Int(99)],
            }],
        },
        "the reject event names the reason and the rolled-back row by table and primary key",
    );

    // The server-rejected write was undone on the client.
    assert_eq!(
        orders::table
            .order(orders::id)
            .select(Order::as_select())
            .load::<Order>(&mut client)
            .expect("load"),
        Vec::<Order>::new(),
        "the rejected write was rolled back locally",
    );

    // A mutation targeting the withheld key is also refused (withheld overrides
    // the writable catalog, but both are denied here regardless).
    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(WITHHELD_ID),
            orders::price.eq(0.0_f64),
            orders::quantity.eq(1_i64),
            orders::status.eq("withheld"),
        ))
        .execute(&mut client)
        .expect("optimistic withheld insert");
    client
        .flush()
        .await
        .expect("flush")
        .expect("withheld mutation submitted");
    let refused = pump_until(&mut client, |e| {
        matches!(e, ClientEvent::MutationRejected { .. })
    })
    .await;
    assert!(
        matches!(&refused, ClientEvent::MutationRejected { reason, rows, .. }
            if *reason == MutationRejectReason::SchemaMismatch
                && rows.iter().any(|r| r.key.contains(&KeyValue::Int(WITHHELD_ID)))),
        "the withheld row mutation was refused for the same catalog reason"
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

/// A write the authorization policy withholds is refused as `Unauthorized`,
/// and the event carries that reason, so the application can act on a denial
/// rather than guess one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withheld_write_is_refused_as_unauthorized() {
    let fixture = Fixture::acquire().await;
    // The table is writable, so the refusal the withheld row draws is the
    // authorization one rather than the catalog's.
    let writable = RuntimeWritableCatalog::builder().writable("orders").build();
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(writable)
        .build()
        .expect("build materializer");
    let target = server_write_target(&fixture);
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let credential = super::support::held("token");
    let store = super::support::key_store(&credential).await;
    let mut client = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(db.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("client open");
    let stream = TcpStream::connect(addr).await.expect("connect");
    let transport = WebSocketTransport::connect("ws://127.0.0.1/", stream)
        .await
        .expect("ws connect");
    client.attach(transport).await.expect("client connect");

    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(WITHHELD_ID),
            orders::price.eq(0.0_f64),
            orders::quantity.eq(1_i64),
            orders::status.eq("withheld"),
        ))
        .execute(&mut client)
        .expect("optimistic withheld insert");
    client
        .flush()
        .await
        .expect("flush")
        .expect("withheld mutation submitted");
    let refused = pump_until(&mut client, |e| {
        matches!(e, ClientEvent::MutationRejected { .. })
    })
    .await;
    assert!(
        matches!(&refused, ClientEvent::MutationRejected { reason, rows, .. }
            if *reason == MutationRejectReason::Unauthorized
                && rows.iter().any(|r| r.key.contains(&KeyValue::Int(WITHHELD_ID)))),
        "the withheld row mutation was refused as unauthorized"
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conflicting_write_rolls_back_and_reports_keys() {
    let fixture = Fixture::acquire().await;
    // orders.status is the declared version column. The snapshot seeds the
    // client at status "seed", but the server row already moved to "server", so
    // the client's update carries a stale basis and the server reports a
    // conflict rather than applying it.
    let writable = RuntimeWritableCatalog::builder()
        .versioned("orders", "status")
        .build();
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(writable)
        .build()
        .expect("build materializer");
    let target = seeded_orders_target(&fixture, "server").await;
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let credential = super::support::held("token");
    let store = super::support::key_store(&credential).await;
    let mut client = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(db.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("client open");
    let stream = TcpStream::connect(addr).await.expect("connect");
    let transport = WebSocketTransport::connect("ws://127.0.0.1/", stream)
        .await
        .expect("ws connect");
    client.attach(transport).await.expect("client connect");

    // Sync the seed row so the client has a local (stale) basis to update from.
    client.subscribe("orders", QUERY).await.expect("subscribe");
    pump_until(&mut client, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed")],
        "the snapshot seeded the client at the stale version",
    );

    // Optimistic update bumps the version column; its old image "seed" is stale.
    diesel::update(orders::table.find(1_i64))
        .set(orders::status.eq("mine"))
        .execute(&mut client)
        .expect("optimistic update");
    client
        .flush()
        .await
        .expect("flush")
        .expect("a mutation was submitted");

    let event = pump_until(&mut client, |e| {
        matches!(e, ClientEvent::MutationConflict { .. })
    })
    .await;
    let ClientEvent::MutationConflict {
        client_seq,
        rows,
        server_row,
        ..
    } = event
    else {
        panic!("expected a mutation conflict");
    };
    assert_eq!(client_seq, 1);
    assert_eq!(
        rows,
        vec![AffectedRow {
            table: "orders".to_owned(),
            key: vec![KeyValue::Int(1)],
        }],
        "the conflict event names the rolled-back row by table and primary key",
    );
    // The server's own copy reaches the application, so it can show what the
    // other writer left rather than only that the write lost.
    let server_row = server_row.expect("the conflicting row still exists on the server");
    assert_eq!(server_row.updated_at, "server");
    let current: serde_json::Value =
        serde_json::from_str(&server_row.row_json).expect("the server row is a JSON object");
    assert_eq!(current["status"], "server");

    // The conflicting write was undone locally; the stale basis is restored and
    // the server row is left for the sync stream to converge.
    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed")],
        "the conflicting write was rolled back locally",
    );

    // A mutation targeting the withheld key is refused by the auth policy.
    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(WITHHELD_ID),
            orders::price.eq(0.0_f64),
            orders::quantity.eq(1_i64),
            orders::status.eq("withheld"),
        ))
        .execute(&mut client)
        .expect("optimistic withheld insert");
    client
        .flush()
        .await
        .expect("flush")
        .expect("withheld mutation submitted");
    let refused = pump_until(&mut client, |e| {
        matches!(e, ClientEvent::MutationRejected { .. })
    })
    .await;
    assert!(
        matches!(&refused, ClientEvent::MutationRejected { rows, .. }
            if rows.iter().any(|r| r.key.contains(&KeyValue::Int(WITHHELD_ID)))),
        "the withheld row mutation was refused",
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

/// Connect one client over the socket with a fresh file-backed replica in `dir`,
/// which the caller owns for the connection's life.
async fn connect_client(
    addr: std::net::SocketAddr,
    client_id: &str,
    dir: &Path,
) -> ConnettoConnection<WebSocketTransport<TcpStream>> {
    // One user, one session per client. TestGrantChecker reads the part
    // between "user:" and "#" as the identity, so these stay the same caller
    // while holding distinct durable handles, which is what two devices of
    // one person look like. Sharing a handle would supersede the older.
    let credential =
        super::support::held_grant(Grant::new(format!("user:token#{client_id}")), "token");
    let store = super::support::key_store(&credential).await;
    let mut client = ClientBuilder::new(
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
    .expect("client open");
    let stream = TcpStream::connect(addr).await.expect("connect");
    let transport = WebSocketTransport::connect("ws://127.0.0.1/", stream)
        .await
        .expect("ws connect");
    client.attach(transport).await.expect("client connect");
    client
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conflicting_write_converges_to_server_after_rollback() {
    let fixture = Fixture::acquire().await;
    // Two clients share one server. Client B lands an update that moves the
    // server row past client A's basis, so A's stale update conflicts and rolls
    // back. The concurrent change then arrives on the sync stream as a live
    // patch, converging A's local row to the server's authoritative value.
    let writable = RuntimeWritableCatalog::builder()
        .versioned("orders", "status")
        .build();
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(writable)
        .build()
        .expect("build materializer");
    let target = seeded_orders_target(&fixture, "seed").await;
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let accept_manager = manager.clone();
    let server = tokio::spawn(async move {
        let mut sessions = Vec::new();
        for _ in 0..2 {
            let (stream, _) = listener.accept().await.expect("accept");
            let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
            let session_manager = accept_manager.clone();
            sessions.push(tokio::spawn(async move {
                session_manager.serve(transport).await.expect("session ok");
            }));
        }
        for session in sessions {
            session.await.expect("join session");
        }
    });

    let db_a = tempfile::tempdir().expect("temp dir a");
    let db_b = tempfile::tempdir().expect("temp dir b");
    let mut client_a = connect_client(addr, "client-a", db_a.path()).await;
    let mut client_b = connect_client(addr, "client-b", db_b.path()).await;

    // Both clients sync the seed row (status "seed").
    client_a
        .subscribe("orders", QUERY)
        .await
        .expect("subscribe a");
    pump_until(&mut client_a, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    client_b
        .subscribe("orders", QUERY)
        .await
        .expect("subscribe b");
    pump_until(&mut client_b, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    assert_eq!(
        orders(client_a.conn()),
        vec![order(1, 1.0, 3, "seed")],
        "client A synced the seed row",
    );

    // Client B lands an update, moving the server row to "server". The barrier
    // pong proves the server applied it before client A writes.
    diesel::update(orders::table.find(1_i64))
        .set(orders::status.eq("server"))
        .execute(&mut client_b)
        .expect("B update");
    client_b
        .flush()
        .await
        .expect("flush B")
        .expect("B mutation submitted");
    client_b.ping(1).await.expect("ping B");
    pump_until(
        &mut client_b,
        |e| matches!(e, ClientEvent::Pong { nonce } if *nonce == 1),
    )
    .await;

    // Client A updates from its now-stale basis "seed"; the server conflicts and
    // A rolls the optimistic write back locally.
    diesel::update(orders::table.find(1_i64))
        .set(orders::status.eq("mine"))
        .execute(&mut client_a)
        .expect("A update");
    client_a
        .flush()
        .await
        .expect("flush A")
        .expect("A mutation submitted");
    pump_until(&mut client_a, |e| {
        matches!(e, ClientEvent::MutationConflict { .. })
    })
    .await;
    assert_eq!(
        orders(client_a.conn()),
        vec![order(1, 1.0, 3, "seed")],
        "A's conflicting write rolled back to the basis",
    );

    // The server re-delivers the authoritative row for the conflicted key over
    // the sync stream. The client applies it on the un-captured connection with
    // the server-wins resolver, upserting its stale local copy: the convergence
    // path a real CDC echo of the concurrent write takes.
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql(
            "INSERT INTO orders (id, price, quantity, status) VALUES (1, 1.0, 3, 'server')",
        )
        .expect("emu authoritative row");
    source
        .execute_sql(&format!(
            "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 1, 'withheld')"
        ))
        .expect("emu insert withheld");
    while let Some(item) = source.next_item().await.expect("poll event") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager
            .dispatch_event(&event)
            .await
            .expect("dispatch event");
    }

    // A converges to the server's authoritative value.
    pump_until(&mut client_a, |e| {
        matches!(e, ClientEvent::LivePatch { .. })
    })
    .await;
    assert_eq!(
        orders(client_a.conn()),
        vec![order(1, 1.0, 3, "server")],
        "A converged to the server's authoritative row",
    );

    // A mutation targeting the withheld key is refused by the auth policy.
    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(WITHHELD_ID),
            orders::price.eq(0.0_f64),
            orders::quantity.eq(1_i64),
            orders::status.eq("withheld"),
        ))
        .execute(&mut client_a)
        .expect("optimistic withheld insert");
    client_a
        .flush()
        .await
        .expect("flush")
        .expect("withheld mutation submitted");
    let refused = pump_until(&mut client_a, |e| {
        matches!(e, ClientEvent::MutationRejected { .. })
    })
    .await;
    assert!(
        matches!(&refused, ClientEvent::MutationRejected { rows, .. }
            if rows.iter().any(|r| r.key.contains(&KeyValue::Int(WITHHELD_ID)))),
        "the withheld row mutation was refused",
    );

    client_a.close().await.expect("close A");
    client_b.close().await.expect("close B");
    server.await.expect("join server");
}

/// An [`AsyncConnector`] that answers `execute_scalar` from a queue of canned
/// scalars (the MIN/MAX re-execution path) and `execute_scalar_row` from a
/// queue of canned component rows (the delta aggregate seed path), standing in
/// for the Postgres backend in the Docker-free aggregate loop.
#[derive(Clone)]
struct QueuedConnector {
    responses: Arc<Mutex<VecDeque<Canned<PgValue<Postgres>>>>>,
    rows: Arc<Mutex<VecDeque<Vec<PgValue<Postgres>>>>>,
}

/// A canned answer and the fence of the moment it stands for.
type Canned<V> = (V, Option<PgSnapshotFence>);

/// A read taken before every emulated change, whose commits all start past WAL position 1.
fn before_every_change() -> Option<PgSnapshotFence> {
    PgSnapshotFence::parse("1:1:", PgLsn(1))
}

/// A read taken after every emulated change: it sees the emulator's small transaction ids and ends past its positions.
fn after_every_change() -> Option<PgSnapshotFence> {
    PgSnapshotFence::parse("1000000:1000000:", PgLsn(1 << 40))
}

impl QueuedConnector {
    /// Canned scalar answers, each with the fence of the moment it stands for.
    fn new(responses: impl IntoIterator<Item = (i64, Option<PgSnapshotFence>)>) -> Self {
        Self {
            responses: Arc::new(Mutex::new(
                responses
                    .into_iter()
                    .map(|(value, fence)| (PgValue::Int(value), fence))
                    .collect(),
            )),
            rows: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Canned scalar answers read before every change.
    fn with_scalars(responses: impl IntoIterator<Item = PgValue<Postgres>>) -> Self {
        Self {
            responses: Arc::new(Mutex::new(
                responses
                    .into_iter()
                    .map(|value| (value, before_every_change()))
                    .collect(),
            )),
            rows: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    fn with_rows(rows: impl IntoIterator<Item = Vec<PgValue<Postgres>>>) -> Self {
        Self {
            responses: Arc::new(Mutex::new(VecDeque::new())),
            rows: Arc::new(Mutex::new(rows.into_iter().collect())),
        }
    }
}

#[expect(
    clippy::manual_async_fn,
    reason = "the trait names the future type so the Send bound is stated on the signature"
)]
impl AsyncConnector for QueuedConnector {
    type AuthContext = ConnettoReadSetup;
    type Error = std::io::Error;
    type Checkpoint = PgCommitPosition;
    type Backend = Postgres;

    fn failure_class(&self, _error: &std::io::Error) -> FailureClass {
        FailureClass::Transient
    }

    fn execute_scalar(
        &self,
        _query: &ReadQuery<'_, Postgres>,
        _kind: ScalarFamily,
        _setup: &ConnettoReadSetup,
    ) -> impl core::future::Future<
        Output = Result<(PgValue<Postgres>, Option<PgSnapshotFence>), std::io::Error>,
    > + Send {
        let next = self.responses.lock().expect("queue poisoned").pop_front();
        async move { next.ok_or_else(|| std::io::Error::other("no more canned responses")) }
    }

    fn read_page(
        &self,
        _query: &ReadQuery<'_, Postgres>,
        _max_bytes: usize,
        _setup: &ConnettoReadSetup,
    ) -> impl core::future::Future<
        Output = Result<ConnectorRead<RowPage<Postgres>, PgCommitPosition>, std::io::Error>,
    > + Send {
        async {
            Err(std::io::Error::other(
                "read_page not used in aggregate loop test",
            ))
        }
    }

    fn execute_scalar_row(
        &self,
        _query: &ReadQuery<'_, Postgres>,
        _kinds: &[ScalarFamily],
        _setup: &ConnettoReadSetup,
    ) -> impl core::future::Future<
        Output = Result<
            (Vec<PgValue<Postgres>>, Option<PgSnapshotFence>),
            ScalarRowError<std::io::Error>,
        >,
    > + Send {
        let next = self.rows.lock().expect("queue poisoned").pop_front();
        async move {
            next.map(|row| (row, PgSnapshotFence::parse("1:1:", PgLsn(1))))
                .ok_or_else(|| {
                    ScalarRowError::Connector(std::io::Error::other("no more canned rows"))
                })
        }
    }
}

/// The one cell of a scalar answer, which the server sends as a `Replace`
/// of one row of one cell.
fn scalar_cell(change: AggregateChange) -> SqliteValue {
    let AggregateChange::Replace { rows } = change else {
        panic!("a scalar answer moves as a whole, got {change:?}");
    };
    let [row] = <[Vec<SqliteValue>; 1]>::try_from(rows).expect("a scalar answer is one row");
    let [cell] = <[SqliteValue; 1]>::try_from(row).expect("a scalar row is one cell");
    cell
}

/// Extract the value from a `cheapest` aggregate event.
fn aggregate_result(event: ClientEvent) -> SqliteValue {
    match event {
        ClientEvent::Aggregate { sub_id, change } => {
            assert_eq!(sub_id, "cheapest");
            scalar_cell(change)
        }
        other => panic!("expected an aggregate event, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aggregate_subscription_bootstraps_and_updates_through_the_client() {
    let fixture = Fixture::acquire().await;
    // The client subscribes to MIN(quantity). The server bootstraps the value
    // through the connector, folds a lower insert in-process, and re-executes
    // through the connector when the current extreme is deleted. Each value
    // reaches the client as a ClientEvent::Aggregate.
    // Bootstrap answers 3 before any change, the re-execution after the delete answers 9 and holds both changes.
    let connector = QueuedConnector::new([(3, before_every_change()), (9, after_every_change())]);
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(connector.clone())
        .build()
        .expect("build materializer");
    let target = pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        connector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    // Subscribe to the scalar aggregate; the server bootstraps its value.
    client
        .subscribe("cheapest", "SELECT MIN(quantity) FROM orders")
        .await
        .expect("subscribe aggregate");
    let event = pump_until(&mut client, |e| matches!(e, ClientEvent::Aggregate { .. })).await;
    assert_eq!(
        aggregate_result(event),
        SqliteValue::Integer(3),
        "the bootstrap value reached the client",
    );

    // A lower value folds in-process, without consulting the connector.
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (5, 1.0, 1, 'x')")
        .expect("emu insert");
    while let Some(item) = source.next_item().await.expect("poll event") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager
            .dispatch_event(&event)
            .await
            .expect("dispatch event");
    }
    let event = pump_until(&mut client, |e| matches!(e, ClientEvent::Aggregate { .. })).await;
    assert_eq!(
        aggregate_result(event),
        SqliteValue::Integer(1),
        "the in-process fold reached the client",
    );

    // Deleting the current extreme forces a re-execution through the connector.
    source
        .execute_sql("DELETE FROM orders WHERE id = 5")
        .expect("emu delete");
    while let Some(item) = source.next_item().await.expect("poll event") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager
            .dispatch_event(&event)
            .await
            .expect("dispatch event");
    }
    let event = pump_until(&mut client, |e| matches!(e, ClientEvent::Aggregate { .. })).await;
    assert_eq!(
        aggregate_result(event),
        SqliteValue::Integer(9),
        "the re-executed value reached the client",
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_subscription_is_rejected_without_closing() {
    let fixture = Fixture::acquire().await;
    // A query subql cannot register (a grouped aggregate) is refused at
    // registration and surfaces as a NonFatal event, not a dropped connection.
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let target = server_write_target(&fixture);
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    client
        .subscribe(
            "grouped",
            "SELECT status, COUNT(*) FROM orders GROUP BY status",
        )
        .await
        .expect("subscribe");
    let event = pump_until(&mut client, |e| matches!(e, ClientEvent::NonFatal { .. })).await;
    let ClientEvent::NonFatal { related_to, detail } = event else {
        unreachable!()
    };
    assert_eq!(related_to.as_deref(), Some("grouped"));
    assert_eq!(
        detail, SUBSCRIPTION_REFUSED,
        "the refusal carries the fixed text and not the cause",
    );

    // The session survives the rejection: a ping still round-trips.
    client.ping(7).await.expect("ping");
    pump_until(
        &mut client,
        |e| matches!(e, ClientEvent::Pong { nonce } if *nonce == 7),
    )
    .await;

    client.close().await.expect("close");
    server.await.expect("join server");
}

/// Drive the emulator to completion, dispatching every produced CDC event
/// through the manager so delta aggregates fold in-process.
async fn drain_events<S, C, O>(
    manager: &SessionManager<S, RosterAuth, ConnettoDefaults, C, O>,
    source: &mut PgSqliteEmuSource,
) where
    S: SnapshotSource + 'static,
    C: AsyncConnector<
            Backend = Postgres,
            Checkpoint = PgCommitPosition,
            AuthContext = ConnettoReadSetup,
        > + Send
        + Sync
        + 'static,
    C::Error: core::fmt::Display + connetto_server::FailedRead,
    O: Oplog + 'static,
{
    while let Some(item) = source.next_item().await.expect("poll event") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager
            .dispatch_event(&event)
            .await
            .expect("dispatch event");
    }
}

/// Pump the client until it has observed one aggregate value for each label in
/// `subs`, returning the latest value per label. Each dispatched CDC event
/// delivers exactly one update per subscribed aggregate, so one event (or the
/// bootstrap burst) yields exactly one value per label.
async fn collect_aggregates(
    client: &mut ConnettoConnection<WebSocketTransport<TcpStream>>,
    subs: &[&str],
) -> HashMap<String, SqliteValue> {
    let mut seen: HashMap<String, SqliteValue> = HashMap::new();
    while seen.len() < subs.len() {
        let event = pump_until(client, |e| matches!(e, ClientEvent::Aggregate { .. })).await;
        if let ClientEvent::Aggregate { sub_id, change } = event {
            seen.insert(sub_id, scalar_cell(change));
        }
    }
    seen
}

/// Pump the client to the first aggregate frame carrying `sub_id`, and report
/// whether it replaced the whole answer. Frames for other labels are skipped,
/// so a second aggregate in the same session cannot decide the answer.
async fn first_aggregate_frame(
    client: &mut ConnettoConnection<WebSocketTransport<TcpStream>>,
    sub_id: &str,
) -> bool {
    loop {
        let event = pump_until(client, |e| matches!(e, ClientEvent::Aggregate { .. })).await;
        if let ClientEvent::Aggregate {
            sub_id: label,
            change,
        } = event
            && label == sub_id
        {
            return matches!(change, AggregateChange::Replace { .. });
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delta_aggregates_bootstrap_and_fold_through_the_client() {
    let fixture = Fixture::acquire().await;
    // The client subscribes to COUNT(*), SUM(quantity), and AVG(quantity) at
    // once. The server seeds each through the connector's multi-column row path,
    // then folds every CDC insert and delete in-process (no connector
    // round-trip per event) and delivers the running value to the client.
    // Seed rows in subscribe order over the empty table: COUNT(*)=0, SUM=NULL,
    // AVG=(NULL sum, 0 count).
    let connector = QueuedConnector::with_rows([
        vec![PgValue::Int(0)],
        vec![PgValue::Null],
        vec![PgValue::Null, PgValue::Int(0)],
    ]);
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(connector.clone())
        .build()
        .expect("build materializer");
    let target = pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        connector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    client
        .subscribe("count", "SELECT COUNT(*) FROM orders")
        .await
        .expect("subscribe count");
    client
        .subscribe("sum", "SELECT SUM(quantity) FROM orders")
        .await
        .expect("subscribe sum");
    client
        .subscribe("avg", "SELECT AVG(quantity) FROM orders")
        .await
        .expect("subscribe avg");

    let subs = ["count", "sum", "avg"];
    let seeded = collect_aggregates(&mut client, &subs).await;
    assert_eq!(
        seeded["count"],
        SqliteValue::Integer(0),
        "COUNT(*) seed over empty table"
    );
    assert_eq!(
        seeded["sum"],
        SqliteValue::Null,
        "SUM seed over empty table"
    );
    assert_eq!(
        seeded["avg"],
        SqliteValue::Null,
        "AVG seed over empty table is undefined"
    );

    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");

    // Insert quantity 10: COUNT 1, SUM 10, AVG 10.
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (1, 1.0, 10, 'x')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    let after_first = collect_aggregates(&mut client, &subs).await;
    assert_eq!(after_first["count"], SqliteValue::Integer(1));
    assert_eq!(after_first["sum"], SqliteValue::Integer(10));
    assert_eq!(
        after_first["avg"],
        SqliteValue::Text("10.0000000000000000".to_owned())
    );

    // Insert quantity 20: COUNT 2, SUM 30, AVG 15.
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (2, 1.0, 20, 'y')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    let after_second = collect_aggregates(&mut client, &subs).await;
    assert_eq!(after_second["count"], SqliteValue::Integer(2));
    assert_eq!(after_second["sum"], SqliteValue::Integer(30));
    assert_eq!(
        after_second["avg"],
        SqliteValue::Text("15.0000000000000000".to_owned())
    );

    // Delete quantity 10: COUNT 1, SUM 20, AVG 20.
    source
        .execute_sql("DELETE FROM orders WHERE id = 1")
        .expect("emu delete");
    drain_events(&manager, &mut source).await;
    let after_delete = collect_aggregates(&mut client, &subs).await;
    assert_eq!(after_delete["count"], SqliteValue::Integer(1));
    assert_eq!(after_delete["sum"], SqliteValue::Integer(20));
    assert_eq!(
        after_delete["avg"],
        SqliteValue::Text("20.0000000000000000".to_owned())
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

/// An [`AsyncConnector`] whose delta aggregate seed reports when it starts and
/// is held open until the test releases it, so a change can be dispatched
/// inside the bootstrap window rather than raced into it. The
/// [`GatedSnapshot`] of part A, for the aggregate path of part B.
#[derive(Clone)]
struct GatedSeed {
    entered: Arc<Notify>,
    release: Arc<Notify>,
    rows: Arc<Mutex<VecDeque<Vec<PgValue<Postgres>>>>>,
}

#[expect(
    clippy::manual_async_fn,
    reason = "the trait names the future type so the Send bound is stated on the signature"
)]
impl AsyncConnector for GatedSeed {
    type AuthContext = ConnettoReadSetup;
    type Error = std::io::Error;
    type Checkpoint = PgCommitPosition;
    type Backend = Postgres;

    fn failure_class(&self, _error: &std::io::Error) -> FailureClass {
        FailureClass::Transient
    }

    fn execute_scalar(
        &self,
        _query: &ReadQuery<'_, Postgres>,
        _kind: ScalarFamily,
        _setup: &ConnettoReadSetup,
    ) -> impl core::future::Future<
        Output = Result<(PgValue<Postgres>, Option<PgSnapshotFence>), std::io::Error>,
    > + Send {
        async { Err(std::io::Error::other("the gated seed serves no scalars")) }
    }

    fn read_page(
        &self,
        _query: &ReadQuery<'_, Postgres>,
        _max_bytes: usize,
        _setup: &ConnettoReadSetup,
    ) -> impl core::future::Future<
        Output = Result<ConnectorRead<RowPage<Postgres>, PgCommitPosition>, std::io::Error>,
    > + Send {
        async { Err(std::io::Error::other("the gated seed serves no pages")) }
    }

    fn execute_scalar_row(
        &self,
        _query: &ReadQuery<'_, Postgres>,
        _kinds: &[ScalarFamily],
        _setup: &ConnettoReadSetup,
    ) -> impl core::future::Future<
        Output = Result<
            (Vec<PgValue<Postgres>>, Option<PgSnapshotFence>),
            ScalarRowError<std::io::Error>,
        >,
    > + Send {
        let next = self.rows.lock().expect("queue poisoned").pop_front();
        let entered = Arc::clone(&self.entered);
        let release = Arc::clone(&self.release);
        async move {
            entered.notify_one();
            release.notified().await;
            // A fence at WAL position 0: the canned seed is a read taken
            // before any event this test dispatches, so every buffered change
            // is past it and replays on top.
            next.map(|row| (row, PgSnapshotFence::parse("1:1:", PgLsn(0))))
                .ok_or_else(|| {
                    ScalarRowError::Connector(std::io::Error::other("no more canned rows"))
                })
        }
    }
}

/// R28 part B. A change dispatched while a delta aggregate is reading its own
/// bootstrap must still be counted.
///
/// The guarantee lives upstream since the `1e5382f` adoption: a registered but
/// unseeded fold buffers the changes dispatched during its seed read, and
/// `install_fold_seed` reconciles them against the read's stream position, so
/// the very first delivered frame already counts the contested insert. The
/// second insert then proves the accumulator stayed consistent afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_during_an_aggregate_bootstrap_is_counted() {
    let fixture = Fixture::acquire().await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    // The seed the connector will return once released: COUNT(*) over the
    // table as it stood before the contested insert.
    let connector = GatedSeed {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        rows: Arc::new(Mutex::new(VecDeque::from([vec![PgValue::Int(0)]]))),
    };
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(connector.clone())
        .build()
        .expect("build materializer");
    let target = pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        connector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    client
        .subscribe("count", "SELECT COUNT(*) FROM orders")
        .await
        .expect("subscribe count");

    // The seed is now held open inside the connector, which is the window.
    entered.notified().await;
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (1, 1.0, 10, 'x')")
        .expect("emu insert inside the window");
    drain_events(&manager, &mut source).await;
    release.notify_one();

    let seeded = collect_aggregates(&mut client, &["count"]).await;
    assert_eq!(
        seeded["count"],
        SqliteValue::Integer(1),
        "the seed reconciles the change dispatched during the read window",
    );

    // A second insert forces a delivery. The true count is two.
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (2, 1.0, 20, 'y')")
        .expect("emu insert after the window");
    drain_events(&manager, &mut source).await;
    let after = collect_aggregates(&mut client, &["count"]).await;
    assert_eq!(
        after["count"],
        SqliteValue::Integer(2),
        "the change dispatched during the bootstrap must be counted, not dropped",
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

/// R28 part B. The first aggregate frame a subscriber sees is its full result,
/// never a fold that arrived first.
///
/// This one passes before the fix as well, and deliberately: its job is to
/// defend the ordering rather than to demonstrate a defect. The property comes
/// from `run_session` being one task with two `select!` arms, so a fold queued
/// on `outbound` cannot reach the wire while the transport arm is still inside
/// the subscribe. Moving the initial send onto its own task would break that
/// with nothing else failing, which is what this asserts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aggregates_first_frame_is_its_full_result() {
    let fixture = Fixture::acquire().await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let connector = GatedSeed {
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        rows: Arc::new(Mutex::new(VecDeque::from([vec![PgValue::Int(0)]]))),
    };
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(connector.clone())
        .build()
        .expect("build materializer");
    let target = pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        connector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    client
        .subscribe("count", "SELECT COUNT(*) FROM orders")
        .await
        .expect("subscribe count");

    // Queue a fold while the subscribe is still inside its bootstrap, so the
    // route exists before the initial value has been sent.
    entered.notified().await;
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (1, 1.0, 10, 'x')")
        .expect("emu insert inside the window");
    drain_events(&manager, &mut source).await;
    release.notify_one();

    let first = first_aggregate_frame(&mut client, "count").await;
    assert!(
        first,
        "the first frame for an aggregate must replace its whole answer",
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn aggregate_on_rls_table_is_rejected_without_closing() {
    // subql rejects an aggregator on an RLS-protected table at registration.
    // connetto surfaces that as a NonFatal event, leaving the session intact.
    const RLS_DDL: &str = "CREATE TABLE orders (id INT PRIMARY KEY, price FLOAT, quantity INT, \
         status TEXT); ALTER TABLE orders ENABLE ROW LEVEL SECURITY;";
    let fixture = Fixture::acquire().await;
    let materializer = Materializer::builder(RLS_DDL)
        .build()
        .expect("build materializer");
    let target = server_write_target(&fixture);
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    client
        .subscribe("total", "SELECT COUNT(*) FROM orders")
        .await
        .expect("subscribe");
    let event = pump_until(&mut client, |e| matches!(e, ClientEvent::NonFatal { .. })).await;
    let ClientEvent::NonFatal { related_to, detail } = event else {
        unreachable!()
    };
    assert_eq!(related_to.as_deref(), Some("total"));
    assert_eq!(
        detail, SUBSCRIPTION_REFUSED,
        "the refusal must not disclose that the table carries RLS",
    );

    // The session survives the rejection: a ping still round-trips.
    client.ping(9).await.expect("ping");
    pump_until(
        &mut client,
        |e| matches!(e, ClientEvent::Pong { nonce } if *nonce == 9),
    )
    .await;

    client.close().await.expect("close");
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delta_aggregate_bootstrap_failure_is_nonfatal() {
    let fixture = Fixture::acquire().await;
    // A valid COUNT(*) registers as a delta aggregate, but this manager has no
    // connector able to run the multi-column seed (NoConnector's
    // execute_scalar_row is the trait default that rejects every seed). The
    // failed bootstrap unregisters the subscription and surfaces as a NonFatal
    // event, leaving the session intact.
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let target = server_write_target(&fixture);
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    client
        .subscribe("count", "SELECT COUNT(*) FROM orders")
        .await
        .expect("subscribe");
    let event = pump_until(&mut client, |e| matches!(e, ClientEvent::NonFatal { .. })).await;
    let ClientEvent::NonFatal { related_to, detail } = event else {
        unreachable!()
    };
    assert_eq!(related_to.as_deref(), Some("count"));
    assert_eq!(
        detail, SUBSCRIPTION_REFUSED,
        "the refusal carries the fixed text and not the cause",
    );

    // The session survives the failed bootstrap: a ping still round-trips.
    client.ping(11).await.expect("ping");
    pump_until(
        &mut client,
        |e| matches!(e, ClientEvent::Pong { nonce } if *nonce == 11),
    )
    .await;

    client.close().await.expect("close");
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn row_subscription_and_delta_aggregate_coexist() {
    let fixture = Fixture::acquire().await;
    // One client holds a row subscription and a COUNT(*) delta aggregate on the
    // same table. A single insert must fan out on both paths at once: a row
    // LivePatch to the row route and a folded AggregateUpdate to the delta
    // route. The two delivery paths are independent in one dispatch.
    let connector = QueuedConnector::with_rows([vec![PgValue::Int(0)]]);
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(connector.clone())
        .build()
        .expect("build materializer");
    let target = pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        connector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    client
        .subscribe("orders-live", QUERY)
        .await
        .expect("subscribe row");
    client
        .subscribe("count", "SELECT COUNT(*) FROM orders")
        .await
        .expect("subscribe aggregate");

    // Drain the subscribe phase: the row snapshot completes and the aggregate
    // bootstrap arrives (in either order).
    let mut row_ready = false;
    let mut boot = false;
    while !(row_ready && boot) {
        let event = pump_until(&mut client, |e| {
            matches!(
                e,
                ClientEvent::SnapshotEnd { .. } | ClientEvent::Aggregate { .. }
            )
        })
        .await;
        match event {
            ClientEvent::SnapshotEnd { sub_id } if sub_id == "orders-live" => row_ready = true,
            ClientEvent::Aggregate { sub_id, .. } if sub_id == "count" => boot = true,
            _ => {}
        }
    }

    // One insert (id 2 avoids the snapshot's seed row id 1) fans out on both
    // paths: a row LivePatch and the folded COUNT = 1.
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (2, 1.0, 10, 'x')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;

    let mut saw_live = false;
    let mut count_val = None;
    while !(saw_live && count_val == Some(SqliteValue::Integer(1))) {
        let event = pump_until(&mut client, |e| {
            matches!(
                e,
                ClientEvent::LivePatch { .. } | ClientEvent::Aggregate { .. }
            )
        })
        .await;
        match event {
            ClientEvent::LivePatch { sub_id, .. } if sub_id == "orders-live" => saw_live = true,
            ClientEvent::Aggregate { sub_id, change } if sub_id == "count" => {
                count_val = Some(scalar_cell(change));
            }
            _ => {}
        }
    }

    // Drive the withheld row through the change path. It must not reach the row
    // replica. The aggregate folds it (an aggregate never consults the policy),
    // and the row subscription denies it.
    source
        .execute_sql(&format!(
            "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 1, 'withheld')"
        ))
        .expect("emu insert withheld");
    drain_events(&manager, &mut source).await;
    client.ping(99).await.expect("ping");
    pump_until(
        &mut client,
        |e| matches!(e, ClientEvent::Pong { nonce } if *nonce == 99),
    )
    .await;
    assert!(
        !orders(client.conn()).iter().any(|o| o.id == WITHHELD_ID),
        "withheld row must not reach the row replica",
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsubscribing_a_delta_aggregate_stops_updates() {
    let fixture = Fixture::acquire().await;
    // After an Unsubscribe, the server drops the accumulator and the route, so a
    // further CDC event produces no aggregate update for that consumer.
    let connector = QueuedConnector::with_rows([vec![PgValue::Int(0)]]);
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(connector.clone())
        .build()
        .expect("build materializer");
    let target = pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        connector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    client
        .subscribe("count", "SELECT COUNT(*) FROM orders")
        .await
        .expect("subscribe aggregate");
    let seeded = collect_aggregates(&mut client, &["count"]).await;
    assert_eq!(seeded["count"], SqliteValue::Integer(0));

    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (1, 1.0, 10, 'x')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    let after = collect_aggregates(&mut client, &["count"]).await;
    assert_eq!(after["count"], SqliteValue::Integer(1));

    // Unsubscribe, then fence with a ping. Control frames are processed in
    // order, so receiving this Pong proves the server handled the Unsubscribe.
    client.unsubscribe("count").await.expect("unsubscribe");
    client.ping(1).await.expect("ping");
    pump_until(
        &mut client,
        |e| matches!(e, ClientEvent::Pong { nonce } if *nonce == 1),
    )
    .await;

    // A further insert must produce no aggregate update. Fence again and assert
    // that only the Pong arrives before it.
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (2, 1.0, 20, 'y')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    client.ping(2).await.expect("ping");
    let mut saw_aggregate = false;
    loop {
        let event = pump_until(&mut client, |e| {
            matches!(e, ClientEvent::Aggregate { .. } | ClientEvent::Pong { .. })
        })
        .await;
        match event {
            ClientEvent::Pong { nonce: 2 } => break,
            ClientEvent::Aggregate { .. } => saw_aggregate = true,
            _ => {}
        }
    }
    assert!(
        !saw_aggregate,
        "no aggregate update should arrive after unsubscribe",
    );

    client.close().await.expect("close");
    server.await.expect("join server");
}

/// Pump the broadcast stream until an event matches `pred`, with a deadline.
async fn wait_broadcast(
    events: &mut tokio::sync::broadcast::Receiver<ClientEvent>,
    pred: impl Fn(&ClientEvent) -> bool,
) -> ClientEvent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let event = tokio::time::timeout_at(deadline, events.recv())
            .await
            .expect("event stream timed out")
            .expect("event stream closed");
        if pred(&event) {
            return event;
        }
    }
}

/// Wait, bounded, until `live` holds exactly `expected`.
async fn until_rows<R>(live: &mut LiveQuery<R>, expected: &[R])
where
    R: Clone + PartialEq + core::fmt::Debug,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while live.rows() != expected {
        tokio::time::timeout_at(deadline, live.changed())
            .await
            .unwrap_or_else(|_| {
                panic!("the rows never became {expected:?}, last {:?}", live.rows())
            })
            .expect("driver alive");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_query_stays_fresh_and_unsubscribes_on_drop() {
    let fixture = Fixture::acquire().await;
    // The full live-query loop: a typed diesel query becomes a LiveQuery whose
    // rows refresh as the snapshot and CDC patches land, and dropping the
    // handle tears the server subscription down.
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let target = server_write_target(&fixture);
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let conn = connect_client(addr, "client-a", db.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let mut events = client.events();

    // An ordinary typed diesel query, no SQL strings in sight: the postfix
    // live() dispatches to a row LiveQuery at compile time.
    // No grace, so the last drop ends the subscription at once. That is what
    // this test is about, and the default grace would otherwise keep it alive
    // for five minutes and deliver the patch below on purpose.
    let mut live: LiveQuery<Order> = client
        .watch_with_grace(
            orders::table
                .filter(orders::quantity.gt(0))
                .order(orders::id),
            Duration::ZERO,
        )
        .await
        .expect("watch");
    // The snapshot may land before `watch` returns, so the wait is for the rows
    // and never for one refresh. A refused subscription names its reason.
    let seed = [order(1, 1.0, 3, "seed")];
    tokio::select! {
        () = until_rows(&mut live, &seed) => {}
        rejected = wait_broadcast(&mut events, |e| matches!(e, ClientEvent::NonFatal { .. })) => {
            panic!("subscription rejected: {rejected:?}");
        }
    }

    // A CDC insert fans out as a live patch, and the handle refreshes again.
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (2, 2.0, 7, 'live')")
        .expect("emu insert");
    source
        .execute_sql(&format!(
            "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 1, 'withheld')"
        ))
        .expect("emu insert withheld");
    drain_events(&manager, &mut source).await;
    until_rows(
        &mut live,
        &[order(1, 1.0, 3, "seed"), order(2, 2.0, 7, "live")],
    )
    .await;

    // Dropping the handle queues the unsubscribe. Fence with a ping: control
    // frames are ordered, so the pong proves the server handled it.
    drop(live);
    client.ping(1).await.expect("ping");
    wait_broadcast(&mut events, |e| matches!(e, ClientEvent::Pong { nonce: 1 })).await;

    // A further insert must reach neither the dropped handle nor the replica.
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (3, 3.0, 9, 'x')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    client.ping(2).await.expect("ping");
    let mut saw_patch = false;
    loop {
        let event = wait_broadcast(&mut events, |e| {
            matches!(
                e,
                ClientEvent::Pong { .. }
                    | ClientEvent::LivePatch { .. }
                    | ClientEvent::SnapshotApplied { .. }
            )
        })
        .await;
        match event {
            ClientEvent::Pong { nonce: 2 } => break,
            ClientEvent::LivePatch { .. } | ClientEvent::SnapshotApplied { .. } => {
                saw_patch = true;
            }
            _ => {}
        }
    }
    assert!(!saw_patch, "no patch may arrive after the unsubscribe");
    // R15: dropping the zero-grace watch ended the subscription, so the pass
    // evicted the two rows no other subscription covered. That the third insert
    // never arrived is asserted above by the absence of any patch.
    let replica_rows = client
        .with_conn(|conn| orders(conn.conn()).len())
        .await
        .expect("gate not locked");
    assert_eq!(
        replica_rows, 0,
        "ending the watch evicted its uncovered rows"
    );

    // Dropping the last client handle ends the pump and closes the transport.
    drop(client);
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_sql_row_value_in_follows_only_listed_pairs() {
    let fixture = Fixture::acquire().await;
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let target = server_write_target(&fixture);
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let conn = connect_client(addr, "client-a", db.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let mut events = client.events();

    // Diesel cannot write a row-value IN over a list of tuples on SQLite yet.
    let query = sql_query(
        "SELECT id, price, quantity, status FROM orders \
         WHERE (quantity, status) IN ((?, ?), (?, ?)) ORDER BY id",
    )
    .into_boxed_clone::<diesel::sqlite::Sqlite>()
    .bind::<diesel::sql_types::BigInt, _>(3_i64)
    .bind::<diesel::sql_types::Text, _>("seed")
    .bind::<diesel::sql_types::BigInt, _>(7_i64)
    .bind::<diesel::sql_types::Text, _>("live");
    let mut live: LiveQuery<Order> = RawSql::new(query).live(&client).await.expect("live");
    let seed = [order(1, 1.0, 3, "seed")];
    tokio::select! {
        () = until_rows(&mut live, &seed) => {}
        rejected = wait_broadcast(&mut events, |e| matches!(e, ClientEvent::NonFatal { .. })) => {
            panic!("subscription rejected: {rejected:?}");
        }
    }

    // Order 3 lists its quantity and its status, each in a different pair.
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (2, 2.0, 7, 'live')")
        .expect("emu insert listed");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (3, 3.0, 7, 'seed')")
        .expect("emu insert unlisted");
    drain_events(&manager, &mut source).await;
    let listed = [order(1, 1.0, 3, "seed"), order(2, 2.0, 7, "live")];
    until_rows(&mut live, &listed).await;

    // The pong orders after every patch the drain produced.
    client.ping(1).await.expect("ping");
    wait_broadcast(&mut events, |e| matches!(e, ClientEvent::Pong { nonce: 1 })).await;
    let replica = client
        .with_conn(|conn| orders(conn.conn()))
        .await
        .expect("gate not locked");
    assert_eq!(
        replica, listed,
        "the unlisted pair never reached the replica"
    );

    drop(live);
    drop(client);
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_value_tracks_a_server_aggregate() {
    let fixture = Fixture::acquire().await;
    // A typed aggregate query becomes a LiveValue fed exclusively by server
    // pushes: the replica's subset must never answer it. The bootstrap comes
    // through the connector seed, CDC folds arrive as AggregateUpdate, and
    // dropping the handle unsubscribes. The shape guards route misuse to the
    // right method with a clear error.
    // COUNT(*) seed over the backend at subscribe time: 1 (the snapshot row).
    let connector = QueuedConnector::with_rows([vec![PgValue::Int(1)]]);
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(connector.clone())
        .build()
        .expect("build materializer");
    let target = pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        connector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let conn = connect_client(addr, "client-a", db.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let mut events = client.events();

    // The shape guards: an aggregate query is refused by watch, a row query by
    // watch_value, each pointing at the right method.
    let misrouted_row = client.watch::<_, i64>(orders::table.count()).await;
    assert!(
        matches!(&misrouted_row, Err(e) if e.to_string().contains("watch_value")),
        "watch must refuse an aggregate query",
    );
    let misrouted_value = client
        .watch_value::<_, i64>(orders::table.select(orders::id))
        .await;
    assert!(
        matches!(&misrouted_value, Err(e) if e.to_string().contains("use watch")),
        "watch_value must refuse a row query",
    );

    // The real thing: COUNT(*) as a typed diesel query. The postfix live()
    // dispatches to a LiveValue and infers the value type (i64) from the
    // query itself, no annotation anywhere.
    let mut count = orders::table.count().live(&client).await.expect("live");

    // The bootstrap arrives as a server push (the connector seed), never from
    // the subset replica.
    tokio::select! {
        changed = tokio::time::timeout(Duration::from_secs(5), count.changed()) => {
            changed.expect("bootstrap timed out").expect("driver alive");
        }
        rejected = wait_broadcast(&mut events, |e| matches!(e, ClientEvent::NonFatal { .. })) => {
            panic!("aggregate subscription rejected: {rejected:?}");
        }
    }
    assert_eq!(
        count.value(),
        Some(1),
        "the bootstrap value is the server's"
    );

    // A CDC insert folds server-side and the new value is pushed.
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (2, 2.0, 7, 'live')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    tokio::time::timeout(Duration::from_secs(5), count.changed())
        .await
        .expect("fold timed out")
        .expect("driver alive");
    assert_eq!(count.value(), Some(2), "the folded value is the server's");

    // Dropping the handle unsubscribes. Fence, insert, fence: no aggregate
    // push may arrive in between.
    drop(count);
    client.ping(1).await.expect("ping");
    wait_broadcast(&mut events, |e| matches!(e, ClientEvent::Pong { nonce: 1 })).await;
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (3, 3.0, 9, 'x')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    client.ping(2).await.expect("ping");
    let mut saw_aggregate = false;
    loop {
        let event = wait_broadcast(&mut events, |e| {
            matches!(e, ClientEvent::Pong { .. } | ClientEvent::Aggregate { .. })
        })
        .await;
        match event {
            ClientEvent::Pong { nonce: 2 } => break,
            ClientEvent::Aggregate { .. } => saw_aggregate = true,
            _ => {}
        }
    }
    assert!(
        !saw_aggregate,
        "no aggregate push may arrive after the unsubscribe",
    );

    drop(client);
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_value_decodes_a_temporal_aggregate() {
    // A typed live() over MAX of a TIMESTAMP column. subql re-executes MIN/MAX
    // on any orderable type, so a scalar outside the numeric and text family
    // rides the re-execution wire in the replica's timestamp storage form,
    // six-digit text, and loads through diesel's own `Timestamp` impl on both
    // the bootstrap and a later CDC-driven push.
    const METRICS_PG_DDL: &str = "CREATE TABLE metrics (id INT PRIMARY KEY, seen TIMESTAMP);";
    let fixture = Fixture::acquire().await;
    let seen = chrono::NaiveDate::from_ymd_opt(2020, 1, 2)
        .expect("valid date")
        .and_hms_opt(3, 4, 5)
        .expect("valid time");
    let connector = QueuedConnector::with_scalars([PgValue::Timestamp(seen)]);
    let materializer = Materializer::builder(METRICS_PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(connector.clone())
        .build()
        .expect("build materializer");
    let target = pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        connector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let conn = connect_client(addr, "client-ts", db.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let mut events = client.events();

    // MAX(seen) is Nullable<Timestamp>, which diesel loads as Option<String>
    // on SQLite.
    let mut latest: connetto_client::LiveValue<Option<String>> = metrics::table
        .select(diesel::dsl::max(metrics::seen))
        .live(&client)
        .await
        .expect("live temporal aggregate");

    tokio::select! {
        changed = tokio::time::timeout(Duration::from_secs(5), latest.changed()) => {
            changed.expect("bootstrap timed out").expect("driver alive");
        }
        rejected = wait_broadcast(&mut events, |e| matches!(e, ClientEvent::NonFatal { .. })) => {
            panic!("temporal aggregate subscription rejected: {rejected:?}");
        }
    }
    assert_eq!(
        latest.value(),
        Some(Some("2020-01-02 03:04:05.000000".to_owned())),
        "the timestamp bootstrap loads as its storage text",
    );

    // A CDC insert raises the maximum. The re-execution family folds the new
    // extreme in process and pushes it in its storage form, and the typed
    // LiveValue loads the updated timestamp text.
    let mut source = PgSqliteEmuSource::open_in_memory(METRICS_PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO metrics (id, seen) VALUES (1, '2021-06-07 08:09:10')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    tokio::time::timeout(Duration::from_secs(5), latest.changed())
        .await
        .expect("update timed out")
        .expect("driver alive");
    assert_eq!(
        latest.value(),
        Some(Some("2021-06-07 08:09:10.000000".to_owned())),
        "a CDC change pushes the new maximum, loaded as its storage text",
    );

    drop(client);
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identical_row_watches_share_one_subscription() {
    let fixture = Fixture::acquire().await;
    // Two components rendering the same query must collapse to ONE wire
    // subscription. The recording snapshot source counts how many subscribes
    // reached the server, and both handles must follow a CDC patch, survive
    // one drop, and unsubscribe only when the last sharer is gone.
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let target = server_write_target(&fixture);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        RecordingSeed {
            seen: Arc::clone(&seen),
        },
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let conn = connect_client(addr, "client-a", db.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let mut events = client.events();

    let build = || {
        orders::table
            .filter(orders::quantity.gt(0))
            .order(orders::id)
    };
    // No grace: this test ends by proving the last drop unsubscribes, which the
    // default five minutes would otherwise defer.
    let mut live_a: LiveQuery<Order> = client
        .watch_with_grace(build(), Duration::ZERO)
        .await
        .expect("watch a");
    tokio::select! {
        changed = tokio::time::timeout(Duration::from_secs(5), live_a.changed()) => {
            changed.expect("snapshot refresh timed out").expect("driver alive");
        }
        rejected = wait_broadcast(&mut events, |e| matches!(e, ClientEvent::NonFatal { .. })) => {
            panic!("subscription rejected: {rejected:?}");
        }
    }
    assert_eq!(live_a.rows(), vec![order(1, 1.0, 3, "seed")]);

    // The second identical watch shares the wire sub: no new subscribe, and it
    // reads its initial rows from the replica the first subscription filled.
    let mut live_b: LiveQuery<Order> = client
        .watch_with_grace(build(), Duration::ZERO)
        .await
        .expect("watch b");
    assert_eq!(
        live_b.rows(),
        vec![order(1, 1.0, 3, "seed")],
        "the late handle reads the shared replica",
    );

    // Fence: any subscribe sent before the ping is processed before the pong.
    client.ping(1).await.expect("ping");
    wait_broadcast(&mut events, |e| matches!(e, ClientEvent::Pong { nonce: 1 })).await;
    assert_eq!(
        seen.lock().expect("seen poisoned").len(),
        1,
        "two identical watches collapse to one wire subscription",
    );

    // A CDC insert fans one shared patch out to both handles.
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (2, 2.0, 7, 'live')")
        .expect("emu insert");
    source
        .execute_sql(&format!(
            "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 1, 'withheld')"
        ))
        .expect("emu insert withheld");
    drain_events(&manager, &mut source).await;
    tokio::time::timeout(Duration::from_secs(5), live_a.changed())
        .await
        .expect("live a refresh timed out")
        .expect("driver alive");
    tokio::time::timeout(Duration::from_secs(5), live_b.changed())
        .await
        .expect("live b refresh timed out")
        .expect("driver alive");
    let both = vec![order(1, 1.0, 3, "seed"), order(2, 2.0, 7, "live")];
    assert_eq!(live_a.rows(), both);
    assert_eq!(live_b.rows(), both);

    // Dropping one sharer keeps the shared sub live for the other.
    drop(live_a);
    client.ping(2).await.expect("ping");
    wait_broadcast(&mut events, |e| matches!(e, ClientEvent::Pong { nonce: 2 })).await;
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (3, 3.0, 9, 'more')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    tokio::time::timeout(Duration::from_secs(5), live_b.changed())
        .await
        .expect("survivor refresh timed out")
        .expect("driver alive");
    assert_eq!(
        live_b.rows().len(),
        3,
        "the survivor keeps following the sub"
    );

    // Dropping the last sharer sends the one Unsubscribe: no further patch may
    // reach the replica.
    drop(live_b);
    client.ping(3).await.expect("ping");
    wait_broadcast(&mut events, |e| matches!(e, ClientEvent::Pong { nonce: 3 })).await;
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (4, 4.0, 1, 'gone')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    client.ping(4).await.expect("ping");
    let mut saw_patch = false;
    loop {
        let event = wait_broadcast(&mut events, |e| {
            matches!(
                e,
                ClientEvent::Pong { .. }
                    | ClientEvent::LivePatch { .. }
                    | ClientEvent::SnapshotApplied { .. }
            )
        })
        .await;
        match event {
            ClientEvent::Pong { nonce: 4 } => break,
            ClientEvent::LivePatch { .. } | ClientEvent::SnapshotApplied { .. } => saw_patch = true,
            _ => {}
        }
    }
    assert!(
        !saw_patch,
        "no patch may arrive after the last sharer drops"
    );
    // R15: the last sharer dropped, ending the zero-grace subscription, so the
    // pass evicted the three rows no other subscription still covered.
    let replica_rows = client
        .with_conn(|conn| orders(conn.conn()).len())
        .await
        .expect("gate not locked");
    assert_eq!(replica_rows, 0, "ending the shared watch evicted its rows");

    drop(client);
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn distinct_row_queries_do_not_collapse() {
    let fixture = Fixture::acquire().await;
    // Dedup must key on the query: two different predicates each open their own
    // wire subscription, so the recorder sees two distinct select_sql.
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let target = server_write_target(&fixture);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        RecordingSeed {
            seen: Arc::clone(&seen),
        },
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let conn = connect_client(addr, "client-a", db.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let mut events = client.events();

    let mut live_a: LiveQuery<Order> = orders::table
        .filter(orders::quantity.gt(0))
        .order(orders::id)
        .live(&client)
        .await
        .expect("watch a");
    tokio::select! {
        changed = tokio::time::timeout(Duration::from_secs(5), live_a.changed()) => {
            changed.expect("snapshot refresh timed out").expect("driver alive");
        }
        rejected = wait_broadcast(&mut events, |e| matches!(e, ClientEvent::NonFatal { .. })) => {
            panic!("subscription rejected: {rejected:?}");
        }
    }

    // A distinct bind value: same SQL skeleton, different spec. Its own
    // subscribe reaches the server, proving the dedup key includes the binds.
    let _live_b: LiveQuery<Order> = orders::table
        .filter(orders::quantity.gt(5))
        .order(orders::id)
        .live(&client)
        .await
        .expect("watch b");
    client.ping(1).await.expect("ping");
    wait_broadcast(&mut events, |e| matches!(e, ClientEvent::Pong { nonce: 1 })).await;

    let recorded = seen.lock().expect("seen poisoned").clone();
    // The two specs share a SQL skeleton and differ only in the placeholder
    // bind, so two subscribes prove dedup keys on the full spec, not the SQL
    // text alone.
    assert_eq!(
        recorded.len(),
        2,
        "distinct queries each open their own subscription",
    );

    drop(client);
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identical_value_watches_share_one_sub_and_late_joiner_resolves_from_cache() {
    let fixture = Fixture::acquire().await;
    // Two identical aggregate watches share one wire sub. The connector holds
    // exactly one bootstrap seed, so a second independent subscribe would
    // starve it: the late joiner instead resolves immediately from the cached
    // last value, and both handles fold a CDC update.
    let connector = QueuedConnector::with_rows([vec![PgValue::Int(1)]]);
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(connector.clone())
        .build()
        .expect("build materializer");
    let target = pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        connector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let conn = connect_client(addr, "client-a", db.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let mut events = client.events();

    let mut count_a = orders::table.count().live(&client).await.expect("live a");
    tokio::select! {
        changed = tokio::time::timeout(Duration::from_secs(5), count_a.changed()) => {
            changed.expect("bootstrap timed out").expect("driver alive");
        }
        rejected = wait_broadcast(&mut events, |e| matches!(e, ClientEvent::NonFatal { .. })) => {
            panic!("aggregate subscription rejected: {rejected:?}");
        }
    }
    assert_eq!(
        count_a.value(),
        Some(1),
        "the bootstrap value is the server's"
    );

    // The second identical watch_value shares the wire sub and resolves at once
    // from the cached bootstrap, without a second server subscribe (which would
    // starve the connector's single seed).
    let mut count_b = orders::table.count().live(&client).await.expect("live b");
    assert_eq!(
        count_b.value(),
        Some(1),
        "the late joiner resolves from the cached bootstrap",
    );
    client.ping(1).await.expect("ping");
    loop {
        let event = wait_broadcast(&mut events, |e| {
            matches!(e, ClientEvent::Pong { .. } | ClientEvent::NonFatal { .. })
        })
        .await;
        if let ClientEvent::NonFatal { .. } = event {
            panic!("a shared value watch must not trigger a second subscribe: {event:?}");
        }
        if matches!(event, ClientEvent::Pong { nonce: 1 }) {
            break;
        }
    }

    // A CDC insert folds once server-side and fans to both handles.
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (2, 2.0, 7, 'live')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    tokio::time::timeout(Duration::from_secs(5), count_a.changed())
        .await
        .expect("count a fold timed out")
        .expect("driver alive");
    tokio::time::timeout(Duration::from_secs(5), count_b.changed())
        .await
        .expect("count b fold timed out")
        .expect("driver alive");
    assert_eq!(count_a.value(), Some(2));
    assert_eq!(count_b.value(), Some(2));

    // Dropping one sharer keeps the shared sub live for the other.
    drop(count_a);
    client.ping(2).await.expect("ping");
    wait_broadcast(&mut events, |e| matches!(e, ClientEvent::Pong { nonce: 2 })).await;
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (3, 3.0, 9, 'more')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    tokio::time::timeout(Duration::from_secs(5), count_b.changed())
        .await
        .expect("survivor fold timed out")
        .expect("driver alive");
    assert_eq!(count_b.value(), Some(3), "the survivor keeps folding");

    // Dropping the last sharer unsubscribes: no aggregate push may follow.
    drop(count_b);
    client.ping(3).await.expect("ping");
    wait_broadcast(&mut events, |e| matches!(e, ClientEvent::Pong { nonce: 3 })).await;
    source
        .execute_sql("INSERT INTO orders (id, price, quantity, status) VALUES (4, 4.0, 1, 'gone')")
        .expect("emu insert");
    drain_events(&manager, &mut source).await;
    client.ping(4).await.expect("ping");
    let mut saw_aggregate = false;
    loop {
        let event = wait_broadcast(&mut events, |e| {
            matches!(e, ClientEvent::Pong { .. } | ClientEvent::Aggregate { .. })
        })
        .await;
        match event {
            ClientEvent::Pong { nonce: 4 } => break,
            ClientEvent::Aggregate { .. } => saw_aggregate = true,
            _ => {}
        }
    }
    assert!(
        !saw_aggregate,
        "no aggregate push may arrive after the last sharer drops",
    );

    drop(client);
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_fn_drives_a_boxed_row_query() {
    let fixture = Fixture::acquire().await;
    // The load-bearing case for watch_fn: a boxed (.into_boxed()) row query is
    // not Clone, so plain watch cannot re-run it. Its row type carries a
    // strongly typed `rosetta_uuid::Uuid` key and a `bool` flag, not raw bytes,
    // so this proves watch_fn renders the boxed query (a bool bind included),
    // decodes non-trivial column types from the replica, and refreshes on a CDC
    // patch.
    let alpha_id = rosetta_uuid::Uuid::utc_v7();
    let inactive_id = rosetta_uuid::Uuid::utc_v7();
    let beta_id = rosetta_uuid::Uuid::utc_v7();

    let materializer = Materializer::builder(GADGETS_PG_DDL)
        .build()
        .expect("build materializer");
    let seed = GadgetSeed {
        rows: vec![
            gadget(alpha_id, true, "alpha"),
            gadget(inactive_id, false, "zulu"),
        ],
    };
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        seed,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        gadgets_write_target(&fixture),
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    // The replica needs the gadgets schema, so connect with that DDL rather than
    // the orders-shaped connect_client helper.
    let credential = super::support::held("token");
    let store = super::support::key_store(&credential).await;
    let mut conn = ClientBuilder::new(
        super::support::bundle(GADGETS_SQLITE_DDL),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(db.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("client open");
    let stream = TcpStream::connect(addr).await.expect("connect");
    let transport = WebSocketTransport::connect("ws://127.0.0.1/", stream)
        .await
        .expect("ws connect");
    conn.attach(transport).await.expect("client connect");
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let mut events = client.events();

    // A boxed whole-table query ordered by label. The same value handed to
    // watch would not compile: BoxedSelectStatement is not Clone. No bool
    // predicate rides the wire (subql types the column as Bool and refuses an
    // integer bind against it), so the flag is exercised on decode, not filter.
    let mut live: LiveQuery<Gadget> = client
        .watch_fn(|| gadgets::table.order(gadgets::label).into_boxed())
        .await
        .expect("watch_fn");
    // Both seed rows surface, decoded from the replica: the uuid keys and the
    // bool flag in both its true and false forms.
    let seed = [
        gadget(alpha_id, true, "alpha"),
        gadget(inactive_id, false, "zulu"),
    ];
    tokio::select! {
        () = until_rows(&mut live, &seed) => {}
        rejected = wait_broadcast(&mut events, |e| matches!(e, ClientEvent::NonFatal { .. })) => {
            panic!("subscription rejected: {rejected:?}");
        }
    }

    // A CDC insert of a third gadget refreshes the boxed query. The typed
    // insert binds the uuid key as a blob and the flag as an integer, the exact
    // shapes the wire carries.
    let mut source = PgSqliteEmuSource::open_in_memory(GADGETS_PG_DDL).expect("open emu source");
    diesel::insert_into(gadgets::table)
        .values((
            gadgets::id.eq(beta_id),
            gadgets::active.eq(true),
            gadgets::label.eq("beta"),
        ))
        .execute(source.connection())
        .expect("emu insert gadget");
    drain_events(&manager, &mut source).await;
    // The seed wait may return without consuming the snapshot's refresh, so one
    // `changed()` here could still report the seed. The wait is for the rows.
    until_rows(
        &mut live,
        &[
            gadget(alpha_id, true, "alpha"),
            gadget(beta_id, true, "beta"),
            gadget(inactive_id, false, "zulu"),
        ],
    )
    .await;

    drop(client);
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_fn_shares_a_subscription_with_watch() {
    let fixture = Fixture::acquire().await;
    // A boxed watch_fn and a typed live() watch that render the same spec
    // collapse onto one wire subscription through the shared attach_wire layer,
    // so the recorder sees exactly one subscribe.
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let target = server_write_target(&fixture);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        RecordingSeed {
            seen: Arc::clone(&seen),
        },
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let conn = connect_client(addr, "client-a", db.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let mut events = client.events();

    let mut live_a: LiveQuery<Order> = orders::table
        .filter(orders::quantity.gt(0))
        .order(orders::id)
        .live(&client)
        .await
        .expect("watch a");
    tokio::select! {
        changed = tokio::time::timeout(Duration::from_secs(5), live_a.changed()) => {
            changed.expect("snapshot refresh timed out").expect("driver alive");
        }
        rejected = wait_broadcast(&mut events, |e| matches!(e, ClientEvent::NonFatal { .. })) => {
            panic!("subscription rejected: {rejected:?}");
        }
    }
    assert_eq!(live_a.rows(), vec![order(1, 1.0, 3, "seed")]);

    // The boxed watch_fn renders the identical spec and reads its initial rows
    // from the replica the first subscription filled, opening no new subscribe.
    let live_b: LiveQuery<Order> = client
        .watch_fn(|| {
            orders::table
                .filter(orders::quantity.gt(0))
                .order(orders::id)
                .into_boxed()
        })
        .await
        .expect("watch_fn b");
    assert_eq!(
        live_b.rows(),
        vec![order(1, 1.0, 3, "seed")],
        "the late handle reads the shared replica",
    );

    client.ping(1).await.expect("ping");
    wait_broadcast(&mut events, |e| matches!(e, ClientEvent::Pong { nonce: 1 })).await;
    assert_eq!(
        seen.lock().expect("seen poisoned").len(),
        1,
        "watch_fn and watch sharing a spec collapse to one wire subscription",
    );

    drop(client);
    server.await.expect("join server");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_fn_rejects_an_aggregate_query() {
    let fixture = Fixture::acquire().await;
    // watch_fn drives rows. A boxed aggregate shape is refused with the
    // row-vs-value error, before any subscription is registered.
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let target = server_write_target(&fixture);
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let conn = connect_client(addr, "client-a", db.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);

    let result = client
        .watch_fn::<_, _, i64>(|| orders::table.count().into_boxed())
        .await;
    let Err(err) = result else {
        panic!("aggregate must be rejected on the row path");
    };
    assert!(
        format!("{err}").contains("aggregate"),
        "the error names the aggregate mismatch: {err}",
    );

    drop(client);
    server.await.expect("join server");
}

/// Build a manager whose snapshot read is held open by `release` and whose
/// snapshot carries `rows`, plus the socket serving one connection from it.
async fn gated_server(
    fixture: &Fixture,
    entered: &Arc<Notify>,
    release: &Arc<Notify>,
    rows: Vec<Order>,
) -> (
    Arc<SessionManager<GatedSnapshot, RosterAuth, ConnettoDefaults>>,
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
) {
    reset_orders(fixture).await;
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        GatedSnapshot {
            entered: Arc::clone(entered),
            release: Arc::clone(release),
            rows,
        },
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        server_write_target(fixture),
    )
    .build();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });
    (manager, addr, server)
}

/// Drive `sql` through the emulator and fan every resulting event out, exactly
/// as the standing CDC ingestor does.
async fn drive_cdc<S: SnapshotSource + 'static>(
    source: &mut PgSqliteEmuSource,
    manager: &SessionManager<S, RosterAuth, ConnettoDefaults>,
    sql: &str,
) {
    source.execute_sql(sql).expect("execute dml");
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager
            .dispatch_event(&event)
            .await
            .expect("dispatch event");
    }
}

/// R28 part A. A change committed while the snapshot is in flight must reach
/// the subscribing client. It did not: the consumer was registered with the
/// materializer up front but its route was installed only after `SnapshotEnd`,
/// so `dispatch_event` built the patch and dropped it, and nothing replayed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_committed_during_the_snapshot_reaches_the_replica() {
    let fixture = Fixture::acquire().await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    // The contested row commits inside the window, so the snapshot is taken
    // before it exists and deliberately does not carry it.
    let (manager, addr, server) =
        gated_server(&fixture, &entered, &release, vec![order(1, 1.0, 3, "seed")]).await;

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    client.subscribe("orders", QUERY).await.expect("subscribe");
    entered.notified().await;

    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    drive_cdc(
        &mut source,
        &manager,
        "INSERT INTO orders (id, price, quantity, status) VALUES (7, 9.5, 5, 'paid')",
    )
    .await;
    let withheld_sql = format!(
        "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 1, 'withheld')"
    );
    drive_cdc(&mut source, &manager, &withheld_sql).await;

    release.notify_one();
    pump_until(&mut client, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    pump_for(&mut client, Duration::from_secs(2)).await;

    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed"), order(7, 9.5, 5, "paid")],
        "the change committed during the snapshot reached the replica",
    );

    drop(client);
    server.abort();
}

/// The overlap the route-first order deliberately creates is safe to re-apply.
/// Two changes to one row commit inside the window and the snapshot, read after
/// both, already carries the later value. The client applies the snapshot and
/// then both patches. Patches arrive in commit order, so the row settles on the
/// later value and appears exactly once, which is why no discard rule is
/// needed. See `04-subscriptions.md`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_snapshot_overlap_converges_on_the_later_value() {
    let fixture = Fixture::acquire().await;
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (manager, addr, server) = gated_server(
        &fixture,
        &entered,
        &release,
        vec![order(1, 1.0, 3, "seed"), order(7, 9.5, 6, "v2")],
    )
    .await;

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    client.subscribe("orders", QUERY).await.expect("subscribe");
    entered.notified().await;

    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    drive_cdc(
        &mut source,
        &manager,
        "INSERT INTO orders (id, price, quantity, status) VALUES (7, 9.5, 5, 'v1')",
    )
    .await;
    drive_cdc(
        &mut source,
        &manager,
        "UPDATE orders SET quantity = 6, status = 'v2' WHERE id = 7",
    )
    .await;
    let withheld_sql = format!(
        "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 1, 'withheld')"
    );
    drive_cdc(&mut source, &manager, &withheld_sql).await;

    release.notify_one();
    pump_until(&mut client, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    pump_for(&mut client, Duration::from_secs(2)).await;

    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed"), order(7, 9.5, 6, "v2")],
        "the row the snapshot and the overlap both carry appears once, at the later value",
    );

    drop(client);
    server.abort();
}

/// R44. A row that stops matching one subscription is removed from that
/// subscriber's replica, unless another of its subscriptions still covers it,
/// and a genuine deletion removes it regardless.
///
/// Both halves are one test because each alone is passed by a wrong build.
/// Withholding every departure passes the middle assertion and fails the last.
/// Applying every departure passes the last and fails the middle. Before this
/// phase the server sent no departure at all, so the row simply stayed for
/// ever and the middle assertion passed for the wrong reason, which is why the
/// last assertion is what proves a departure is delivered at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_departed_row_survives_only_while_another_subscription_covers_it() {
    let fixture = Fixture::acquire().await;
    reset_orders(&fixture).await;
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        server_write_target(&fixture),
    )
    .build();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "r44", db.path()).await;

    // Two subscriptions over one table. Row 7 will leave the first and stay in
    // the second, which is the whole point.
    client
        .subscribe("busy", "SELECT * FROM orders WHERE quantity > 4")
        .await
        .expect("subscribe busy");
    pump_until(&mut client, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    client
        .subscribe("seven", "SELECT * FROM orders WHERE id = 7")
        .await
        .expect("subscribe seven");
    pump_until(&mut client, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;

    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    drive_cdc(
        &mut source,
        &manager,
        "INSERT INTO orders (id, price, quantity, status) VALUES (7, 9.5, 9, 'busy')",
    )
    .await;
    let withheld_sql = format!(
        "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 5, 'withheld')"
    );
    drive_cdc(&mut source, &manager, &withheld_sql).await;
    pump_for(&mut client, Duration::from_secs(2)).await;
    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed"), order(7, 9.5, 9, "busy")],
        "control: the row arrives, matching both subscriptions (row 1 is the \
         snapshot seed and matches neither)",
    );

    // It drops out of `busy` and stays in `seven`. The server now says so, and
    // the client must weigh that against what `seven` still wants.
    drive_cdc(
        &mut source,
        &manager,
        "UPDATE orders SET quantity = 1, status = 'quiet' WHERE id = 7",
    )
    .await;
    pump_for(&mut client, Duration::from_secs(2)).await;
    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed"), order(7, 9.5, 1, "quiet")],
        "the row left one subscription's window and the other still covers it, \
         so it stays and carries the update",
    );

    // Genuinely removed upstream, so it goes whoever was covering it.
    drive_cdc(&mut source, &manager, "DELETE FROM orders WHERE id = 7").await;
    pump_for(&mut client, Duration::from_secs(2)).await;
    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed")],
        "a real deletion is not held back by a surviving subscription",
    );

    drop(client);
    server.abort();
}

/// R44, the half the sibling test cannot see. With nothing else covering it, a
/// row that stops matching its only subscription is removed from the replica.
///
/// Before this phase the server told the subscriber nothing: every matched
/// consumer received the same update, so the row simply stayed for ever. That
/// is invisible to a test with a second subscription, because there the row is
/// meant to stay, which is why this one exists separately.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_row_that_leaves_its_only_subscription_is_removed() {
    let fixture = Fixture::acquire().await;
    reset_orders(&fixture).await;
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        server_write_target(&fixture),
    )
    .build();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "r44-solo", db.path()).await;

    client
        .subscribe("busy", "SELECT * FROM orders WHERE quantity > 4")
        .await
        .expect("subscribe");
    pump_until(&mut client, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;

    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    drive_cdc(
        &mut source,
        &manager,
        "INSERT INTO orders (id, price, quantity, status) VALUES (7, 9.5, 9, 'busy')",
    )
    .await;
    let withheld_sql = format!(
        "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 5, 'withheld')"
    );
    drive_cdc(&mut source, &manager, &withheld_sql).await;
    pump_for(&mut client, Duration::from_secs(2)).await;
    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed"), order(7, 9.5, 9, "busy")],
        "control: the row arrives while it matches",
    );

    drive_cdc(
        &mut source,
        &manager,
        "UPDATE orders SET quantity = 1, status = 'quiet' WHERE id = 7",
    )
    .await;
    pump_for(&mut client, Duration::from_secs(2)).await;
    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "seed")],
        "nothing else covers it, so leaving the window removes it",
    );

    drop(client);
    server.abort();
}

/// The resume position this replica would restart from, read from the replica
/// rather than from memory, because surviving a process death is the whole
/// property.
fn persisted_cursor(conn: &mut SqliteConnection) -> Option<Vec<u8>> {
    #[derive(diesel::QueryableByName)]
    struct MetaRow {
        #[diesel(sql_type = diesel::sql_types::Binary)]
        cursor: Vec<u8>,
    }
    let rows: Vec<MetaRow> = sql_query("SELECT cursor FROM _connetto_meta WHERE id = 1")
        .load(conn)
        .expect("read the resume position");
    rows.into_iter().next().map(|row| row.cursor)
}

/// R33. A client must never hold a resume position for rows it has not applied.
///
/// `SnapshotEnd` is a control frame and is not flow controlled, while the rows
/// it completes ride the credit-gated bulk plane. With the window shut the
/// completion frame arrives alone, and acting on it writes the snapshot's
/// cursor into `_connetto_meta` over an empty replica. A process dying there
/// restarts from a position naming rows it never saw, and nothing detects it.
///
/// Demonstrating: this fails before the fix, with the cursor present and the
/// rows absent.
///
/// The window is shut by configuration, so there is no race and no gate. It
/// cannot reopen: a client acknowledges a credit only after applying a bulk
/// frame, so a zero window admits nothing it could acknowledge. The test
/// therefore pumps for a bounded period and asserts what did and did not land,
/// rather than waiting for a frame that must stop arriving once the fix is in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_resume_position_is_persisted_for_rows_that_never_arrived() {
    let fixture = Fixture::acquire().await;
    reset_orders(&fixture).await;
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        CursoredSeed,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        server_write_target(&fixture),
    )
    .with_session(SessionConfig::new().with_initial_credits(0))
    .build();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve_manager = manager.clone();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        serve_manager.serve(transport).await.expect("session ok");
    });

    let db = tempfile::tempdir().expect("temp dir");
    let mut client = connect_client(addr, "client-a", db.path()).await;

    client.subscribe("orders", QUERY).await.expect("subscribe");
    let seen = pump_for(&mut client, Duration::from_secs(2)).await;

    // Guards the assertions below against passing vacuously: the subscription
    // did reach the server and the server did start serving it.
    assert!(
        seen.iter()
            .any(|event| matches!(event, ClientEvent::SnapshotBegin { .. })),
        "the subscription was served, so the assertions below are about \
         delivery rather than about a subscription that never happened: {seen:?}",
    );
    assert_eq!(
        orders(client.conn()),
        vec![],
        "the window is shut, so no snapshot row can have arrived",
    );
    assert_eq!(
        persisted_cursor(client.conn()),
        None,
        "no resume position may be persisted for rows that never arrived",
    );
    assert_eq!(
        client.cursor(),
        None,
        "and none may be held in memory either, since that is what the next \
         handshake resumes from",
    );

    drop(client);
    server.abort();
}

/// A snapshot source serving one `orders` row at `status`, standing in for a
/// server whose data has moved on since the client last synced.
struct StatusSnapshot {
    status: &'static str,
}

impl SnapshotSource for StatusSnapshot {
    type Error = std::convert::Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
    ) -> Result<SnapshotEstimate, Self::Error> {
        Ok(SnapshotEstimate {
            rows: 0.0,
            width: 0,
        })
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn snapshot_page(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &connetto_core::Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        let table = orders_table();
        let insert = Insert::<_, String, Vec<u8>>::from(table)
            .set(0, Value::Integer(1))
            .expect("set id")
            .set(1, Value::Real(1.0))
            .expect("set price")
            .set(2, Value::Integer(3))
            .expect("set quantity")
            .set(3, Value::Text(self.status.to_owned()))
            .expect("set status");
        Ok(SnapshotPage {
            patchset: PatchSet::<SimpleTable, String, Vec<u8>>::new()
                .insert(insert)
                .build(),
            cursor: Cursor::new(Vec::new()),
            next: None,
            filled: false,
            widest_row: 0,
            rows: 0,
            bytes: 0,
        })
    }
}

/// A manager over `oplog` whose snapshot serves `status`.
///
/// A second one with a fresh [`InMemoryOplog`] is what a restart looks like,
/// and a second one over the same `PgOplog` table is what a restart looks like
/// once the log is durable.
///
/// The socket is left to the caller: `Oplog`'s methods are plain `async fn`, so
/// the spawn has to happen where the type is concrete. The `Send + Sync + 'static`
/// bounds are what the builder's sunset watch (R107) needs of the manager it spawns.
fn status_manager<O: Oplog + core::marker::Send + core::marker::Sync + 'static>(
    fixture: &Fixture,
    status: &'static str,
    oplog: O,
) -> Arc<SessionManager<StatusSnapshot, RosterAuth, ConnettoDefaults, NoConnector, O>> {
    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    ManagerBuilder::new(
        materializer,
        StatusSnapshot { status },
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        NoConnector,
        server_write_target(fixture),
    )
    .with_oplog(oplog)
    .build()
}

/// Drive one insert through `manager`, whatever oplog it holds.
async fn drive_insert<O: Oplog + 'static>(
    source: &mut PgSqliteEmuSource,
    manager: &SessionManager<StatusSnapshot, RosterAuth, ConnettoDefaults, NoConnector, O>,
    sql: &str,
) {
    source.execute_sql(sql).expect("execute dml");
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager
            .dispatch_event(&event)
            .await
            .expect("dispatch event");
    }
}

/// R32. A server that cannot prove a resuming client is current must resync it.
///
/// The reconnect log answers "what has this client missed", and an empty log
/// used to answer "nothing". That is sound for a server which has been up all
/// along and false for one that has just started, and with the log in memory
/// every start looks the same. So a client came back after a restart, was told
/// it was current, and kept whatever it had while the server served something
/// newer, with nothing on either side able to tell.
///
/// Demonstrating: this failed before the fix, the second run producing
/// `[SyncStatus(Connected)]` and no frame of any kind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_resyncs_a_client_it_cannot_prove_current() {
    let fixture = Fixture::acquire().await;
    reset_orders(&fixture).await;

    let db = tempfile::tempdir().expect("temp dir");

    // The first run. The client snapshots at "before" and takes a live patch,
    // so it leaves holding a real resume position rather than an empty one.
    let first = status_manager(&fixture, "before", InMemoryOplog::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve = first.clone();
    // Each run ends by dropping the client rather than closing it, so an
    // abrupt reset in the served session is the test's own doing.
    let server_one = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        let _ = serve.serve(transport).await;
    });
    let mut client = connect_client(addr, "client-a", db.path()).await;
    client.subscribe("orders", QUERY).await.expect("subscribe");
    pump_until(&mut client, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    drive_insert(
        &mut source,
        &first,
        "INSERT INTO orders (id, price, quantity, status) VALUES (7, 9.5, 5, 'paid')",
    )
    .await;
    pump_until(&mut client, |e| matches!(e, ClientEvent::LivePatch { .. })).await;
    let withheld_sql = format!(
        "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 1, 'withheld')"
    );
    drive_insert(&mut source, &first, &withheld_sql).await;
    pump_for(&mut client, Duration::from_millis(500)).await;
    assert!(
        !orders(client.conn()).iter().any(|o| o.id == WITHHELD_ID),
        "withheld row must not reach the replica on the live change path",
    );
    assert!(
        persisted_cursor(client.conn()).is_some(),
        "the client leaves the first run holding a real resume position",
    );
    drop(client);
    server_one.abort();

    // The second run, with a fresh log exactly as a restarted process has. Row
    // 1 moved to "after" while both sides were away, so a client that really
    // was current would already hold it and one that is not can only learn it
    // from a fresh snapshot.
    let second = status_manager(&fixture, "after", InMemoryOplog::default());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve = second.clone();
    let server_two = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        let _ = serve.serve(transport).await;
    });
    let mut client = connect_client(addr, "client-a", db.path()).await;
    client.subscribe("orders", QUERY).await.expect("subscribe");
    let seen = pump_for(&mut client, Duration::from_secs(2)).await;

    assert!(
        seen.iter()
            .any(|event| matches!(event, ClientEvent::SnapshotEnd { .. })),
        "a server that cannot prove the client is current must resync it, and \
         this one recorded nothing to prove it with: {seen:?}",
    );
    assert_eq!(
        orders(client.conn()),
        vec![order(1, 1.0, 3, "after")],
        "the client must not be left holding a value the server has moved past",
    );

    drop(client);
    server_two.abort();
}

/// R32. A durable reconnect log spares the resync the rule above would force.
///
/// Resyncing whenever the server cannot prove otherwise is correct but costs a
/// full snapshot per client per restart, which is what the durable log is for:
/// the evidence outlives the process, so the same restart resumes incrementally
/// instead. The two runs here share one `PgOplog` table, which is what the
/// shipped binary now does.
///
/// Defending rather than demonstrating: this fails if the log stops surviving a
/// restart, and it says so because a passing catchup is otherwise hard to tell
/// apart from a resync that happened to deliver the same rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_durable_log_lets_a_restart_resume_incrementally() {
    let fixture = Fixture::acquire().await;
    reset_orders(&fixture).await;
    let table = "connetto_oplog_restart";
    fixture
        .setup(&[&format!("DROP TABLE IF EXISTS {table}")])
        .await;
    PgOplog::new(fixture.admin().clone(), table, OplogConfig::default())
        .ensure_schema()
        .await
        .expect("provision the oplog table");
    let oplog = || PgOplog::new(fixture.admin().clone(), table, OplogConfig::default());

    let db = tempfile::tempdir().expect("temp dir");

    let first = status_manager(&fixture, "before", oplog());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve = first.clone();
    let server_one = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        let _ = serve.serve(transport).await;
    });
    let mut client = connect_client(addr, "client-a", db.path()).await;
    client.subscribe("orders", QUERY).await.expect("subscribe");
    pump_until(&mut client, |e| {
        matches!(e, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    let mut source = PgSqliteEmuSource::open_in_memory(PG_DDL).expect("open emu source");
    drive_insert(
        &mut source,
        &first,
        "INSERT INTO orders (id, price, quantity, status) VALUES (7, 9.5, 5, 'paid')",
    )
    .await;
    pump_until(&mut client, |e| matches!(e, ClientEvent::LivePatch { .. })).await;
    let withheld_sql = format!(
        "INSERT INTO orders (id, price, quantity, status) VALUES ({WITHHELD_ID}, 0.0, 1, 'withheld')"
    );
    drive_insert(&mut source, &first, &withheld_sql).await;
    pump_for(&mut client, Duration::from_millis(500)).await;
    assert!(
        !orders(client.conn()).iter().any(|o| o.id == WITHHELD_ID),
        "withheld row must not reach the replica on the live change path",
    );
    drop(client);
    server_one.abort();

    // The second run reads the same table, so it can prove what the client has
    // and hands it the one entry it missed rather than the whole set. The new
    // snapshot value is the tell: a resync would deliver "after", a catchup
    // cannot, because the oplog holds changes and not the current truth.
    let second = status_manager(&fixture, "after", oplog());
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let serve = second.clone();
    let server_two = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        let _ = serve.serve(transport).await;
    });
    drive_insert(
        &mut source,
        &second,
        "INSERT INTO orders (id, price, quantity, status) VALUES (8, 4.0, 2, 'late')",
    )
    .await;
    // The row already exists from the first run, so this leg updates it. An
    // update whose both versions are invisible delivers nothing at all, which is
    // the case the catchup path has to get right.
    let withheld_sql2 = format!("UPDATE orders SET status = 'withheld2' WHERE id = {WITHHELD_ID}");
    drive_insert(&mut source, &second, &withheld_sql2).await;
    let mut client = connect_client(addr, "client-a", db.path()).await;
    client.subscribe("orders", QUERY).await.expect("subscribe");
    let seen = pump_for(&mut client, Duration::from_secs(2)).await;

    assert!(
        !seen
            .iter()
            .any(|event| matches!(event, ClientEvent::SnapshotBegin { .. })),
        "incremental resume opened a snapshot, events {seen:?}",
    );
    assert_eq!(
        orders(client.conn()),
        vec![
            order(1, 1.0, 3, "before"),
            order(7, 9.5, 5, "paid"),
            order(8, 4.0, 2, "late"),
        ],
        "the missed change arrived on its own, and the snapshot's newer value \
         did not, which is what makes this a catchup rather than a resync",
    );
    assert!(
        !orders(client.conn()).iter().any(|o| o.id == WITHHELD_ID),
        "withheld row must not arrive via the reconnect catchup path",
    );

    drop(client);
    server_two.abort();
}

/// R83 done-when: a client restarted offline shows the last synced scalar
/// value from the resting table, not `None`, before any reconnect.
///
/// The first run subscribes a `COUNT(*)` value, sees the server's bootstrap,
/// and its pump rests it in the statistic's `_connetto_stat_<query_id>` table
/// on the file replica. The process then ends (the client and its pump are
/// dropped and the connection closed), the same file is reopened with no
/// server reachable, and the same value watch resolves from the rested row
/// synchronously, so `value()` is the last synced value with nothing on the
/// wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_reads_the_last_synced_value_from_the_resting_table() {
    let fixture = Fixture::acquire().await;
    let connector = QueuedConnector::with_rows([vec![PgValue::Int(1)]]);
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(connector.clone())
        .build()
        .expect("build materializer");
    let target = pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), PG_DDL)
        .expect("build write target");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    let manager = ManagerBuilder::new(
        materializer,
        SeedSnapshot,
        RosterAuth::granting("token", tables).withholding(WITHHELD_ID),
        test_verifier(),
        connector,
        target,
    )
    .build();

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
        manager.serve(transport).await.expect("session ok");
    });

    // A file replica, since surviving a restart against the same file is the
    // whole property.
    let db = tempfile::tempdir().expect("temp dir");

    // First run: connect, watch the count, see the bootstrap, and let the
    // pump rest it. Driven through `with_pump` so the reopen waits for a fully
    // closed connection rather than racing a detached pump.
    let conn = connect_client(addr, "resting", db.path()).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    let pump = tokio::spawn(pump);
    let mut count = orders::table.count().live(&client).await.expect("live");
    tokio::time::timeout(Duration::from_secs(5), count.changed())
        .await
        .expect("bootstrap timed out")
        .expect("driver alive");
    assert_eq!(
        count.value(),
        Some(1),
        "the bootstrap value is the server's"
    );
    drop(count);
    drop(client);
    pump.await.expect("first pump ends");
    server.abort();

    // Restart offline against the same file, before any server is reachable.
    let credential = super::support::held_grant(Grant::new("user:token#resting"), "token");
    let store = super::support::key_store(&credential).await;
    let conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::NeverDial::<WebSocketTransport<TcpStream>>::default(),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(db.path().to_path_buf()),
        store,
        MemoryRefreshStore::default(),
    )
    .open_driven()
    .await
    .expect("reopen offline");
    assert!(!conn.is_connected(), "the restart reaches no server");
    let (client, pump) = ConnettoClient::with_pump(conn);
    let pump = tokio::spawn(pump);
    let count = orders::table
        .count()
        .live(&client)
        .await
        .expect("live offline");
    assert_eq!(
        count.value(),
        Some(1),
        "the last synced value rests through the restart, read before any reconnect",
    );
    assert!(
        count.as_of_secs().is_some(),
        "the rested value carries its as-of time",
    );
    drop(count);
    drop(client);
    pump.await.expect("second pump ends");
}
