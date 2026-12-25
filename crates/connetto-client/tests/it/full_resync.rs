//! Full-resync convergence on the client: when the server cannot resume a
//! subscription incrementally it sends `FullResyncRequired` followed by a fresh
//! snapshot. The snapshot carries only the currently authorized rows, so the
//! client must drop rows that were deleted while it was away. Without a clear
//! step the insert-only snapshot apply (`server_wins` Replace) leaves stale
//! rows in the replica.
//!
//! A deterministic fake server hand-feeds the exact frame sequence a resuming
//! session receives (`FullResyncRequired` then a fresh snapshot), so the test
//! pins the client contract without an oplog or a retention window.

use std::time::Duration;

use connetto_client::{ClientBuilder, ClientEvent, ConnettoConnection};
use connetto_core::Cursor;
use connetto_core::messages::{
    AggregateChange, AggregateColumns, AggregateUpdate, BulkMessage, ColumnType, ControlMessage,
    FullResyncReason, FullResyncRequired, HandshakeAck, SnapshotBegin, SnapshotEnd, SnapshotPatch,
    SqliteValue, SubscriptionShape, SubscriptionSpec,
};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_server::{LoopbackTransport, loopback};
use connetto_test_harness::wire_tables::orders_table;
use diesel::prelude::*;

super::support::live_spec!(StatusCounts, (String, i64), connetto_client::LiveGroups<String, i64>, connetto_client::Groups::new(orders::table.group_by(orders::status).select((orders::status, diesel::dsl::count_star()))));
use sqlite_diff_rs::{DiffOps, Insert, PatchSet, SimpleTable, Value};

const SQLITE_DDL: &str =
    "CREATE TABLE orders (id INTEGER PRIMARY KEY, price REAL, quantity INTEGER, status TEXT);";
const QUERY: &str = "SELECT * FROM orders WHERE quantity > 0";
const SUB: &str = "orders";
const AGG_QUERY: &str = "SELECT status, COUNT(*) AS count FROM orders GROUP BY status";
const AGG_SUB: &str = "by-status";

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

#[derive(Queryable, Selectable, Debug, PartialEq, Clone)]
#[diesel(table_name = orders)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Order {
    id: i64,
    price: f64,
    quantity: i64,
    status: String,
}

/// Build the raw insert-patchset bytes for one snapshot's rows and compress
/// them the way the wire carries a `SnapshotPatch`.
fn snapshot_payload(rows: &[(i64, i64)]) -> Vec<u8> {
    let mut patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new();
    for &(id, quantity) in rows {
        let table = orders_table();
        let insert = Insert::<_, String, Vec<u8>>::from(table)
            .set(0, Value::Integer(id))
            .expect("set id")
            .set(1, Value::Real(1.0))
            .expect("set price")
            .set(2, Value::Integer(quantity))
            .expect("set quantity")
            .set(3, Value::Text("row".to_owned()))
            .expect("set status");
        patchset = patchset.insert(insert);
    }
    let bytes = patchset.build();
    zstd::encode_all(bytes.as_slice(), 3).expect("compress snapshot")
}

/// Send one begin, patch, end triple carrying `rows`.
async fn send_snapshot(server: &mut LoopbackTransport, rows: &[(i64, i64)], cursor: Vec<u8>) {
    server
        .send_control(ControlMessage::SnapshotBegin(SnapshotBegin {
            sub_id: SUB.to_owned(),
        }))
        .await
        .expect("begin");
    server
        .send_bulk(BulkMessage::SnapshotPatch(SnapshotPatch::new(
            SUB.to_owned(),
            snapshot_payload(rows),
        )))
        .await
        .expect("patch");
    server
        .send_control(ControlMessage::SnapshotEnd(SnapshotEnd {
            sub_id: SUB.to_owned(),
            cursor: Cursor::new(cursor),
        }))
        .await
        .expect("end");
}

/// A fake server that snapshots two rows, then orders a full resync whose
/// fresh snapshot drops the first row.
fn resync_server() -> LoopbackTransport {
    let (mut server, client_end) = loopback();
    tokio::spawn(async move {
        let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_)))) = server.recv().await
        else {
            return;
        };
        server
            .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                connection_id: "resync".to_owned(),
                session_token: "resync".to_owned(),
                current_cursor: Cursor::new(Vec::new()),
                resume_token: "resync".to_owned(),
                schema_version: None,
                sunset_at_secs: None,
                courier: false,
                push: false,
                durable: false,
                initial_credits: 64,
                writer: Some(connetto_core::messages::WriterGrant {
                    number: 1,
                    frontier: 0,
                }),
            }))
            .await
            .expect("ack");
        loop {
            match server.recv().await {
                Ok(Some(IncomingFrame::Control(ControlMessage::Subscribe(_)))) => break,
                Ok(Some(_)) => {}
                _ => return,
            }
        }
        send_snapshot(&mut server, &[(1, 3), (2, 5)], vec![0, 0, 0, 0, 0, 0, 0, 1]).await;
        server
            .send_control(ControlMessage::FullResyncRequired(FullResyncRequired {
                sub_id: SUB.to_owned(),
                reason: FullResyncReason::CursorOutsideRetention,
            }))
            .await
            .expect("resync");
        send_snapshot(&mut server, &[(2, 5)], vec![0, 0, 0, 0, 0, 0, 0, 2]).await;
        while let Ok(Some(_)) = server.recv().await {}
    });
    client_end
}

/// Pump until the next snapshot completes.
async fn pump_to_snapshot_end<T>(conn: &mut ConnettoConnection<T>)
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    loop {
        match conn.pump_one().await.expect("pump") {
            ClientEvent::SnapshotEnd { .. } => return,
            ClientEvent::Closed => panic!("closed before snapshot end"),
            _ => {}
        }
    }
}

/// Every replica row, ordered by id.
fn replica_orders<T>(conn: &mut ConnettoConnection<T>) -> Vec<Order>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    orders::table
        .order(orders::id.asc())
        .load(conn.conn())
        .expect("read replica")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_resync_drops_rows_deleted_during_the_outage() {
    let mut conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(resync_server()),
    )
    .signed_in(super::support::held("token"))
    .connect_driven()
    .await
    .expect("connect");
    conn.subscribe(SUB, QUERY).await.expect("subscribe");

    pump_to_snapshot_end(&mut conn).await;
    assert_eq!(
        replica_orders(&mut conn)
            .iter()
            .map(|order| order.id)
            .collect::<Vec<_>>(),
        vec![1, 2],
        "the initial snapshot seeds both rows",
    );

    pump_to_snapshot_end(&mut conn).await;
    assert_eq!(
        replica_orders(&mut conn)
            .iter()
            .map(|order| order.id)
            .collect::<Vec<_>>(),
        vec![2],
        "the full-resync snapshot drops the row deleted during the outage",
    );
}

/// Declare the answer columns of the grouped statistic `sub_id`, a text
/// group and an integer count.
async fn send_columns(server: &mut LoopbackTransport, sub_id: &str) {
    let _ = server
        .send_control(ControlMessage::AggregateColumns(AggregateColumns {
            sub_id: sub_id.to_owned(),
            columns: vec![ColumnType::Text, ColumnType::Integer],
        }))
        .await;
}

/// Send one grouped aggregate frame upserting `group` with `count` under
/// the stored key `key`.
async fn send_aggregate(
    server: &mut LoopbackTransport,
    sub_id: &str,
    key: &[u8],
    group: &str,
    count: i64,
) {
    let _ = server
        .send_control(ControlMessage::AggregateUpdate(AggregateUpdate {
            sub_id: sub_id.to_owned(),
            change: AggregateChange::Upsert {
                key: key.to_vec(),
                row: vec![
                    SqliteValue::Text(group.to_owned()),
                    SqliteValue::Integer(count),
                ],
            },
        }))
        .await;
}

/// A fake server that bootstraps a grouped aggregate with two groups, orders a
/// full resync for it, then re-bootstraps a single group.
fn aggregate_resync_server() -> LoopbackTransport {
    let (mut server, client_end) = loopback();
    tokio::spawn(async move {
        let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_)))) = server.recv().await
        else {
            return;
        };
        let _ = server
            .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                connection_id: "agg-resync".to_owned(),
                session_token: "agg-resync".to_owned(),
                current_cursor: Cursor::new(Vec::new()),
                resume_token: "agg-resync".to_owned(),
                schema_version: None,
                sunset_at_secs: None,
                courier: false,
                push: false,
                durable: false,
                initial_credits: 64,
                writer: Some(connetto_core::messages::WriterGrant {
                    number: 1,
                    frontier: 0,
                }),
            }))
            .await;
        loop {
            match server.recv().await {
                Ok(Some(IncomingFrame::Control(ControlMessage::Subscribe(_)))) => break,
                Ok(Some(_)) => {}
                _ => return,
            }
        }
        send_columns(&mut server, AGG_SUB).await;
        send_aggregate(&mut server, AGG_SUB, b"a", "a", 10).await;
        send_aggregate(&mut server, AGG_SUB, b"b", "b", 20).await;
        let _ = server
            .send_control(ControlMessage::FullResyncRequired(FullResyncRequired {
                sub_id: AGG_SUB.to_owned(),
                reason: FullResyncReason::AuthorizationChange,
            }))
            .await;
        send_aggregate(&mut server, AGG_SUB, b"a", "a", 10).await;
        while let Ok(Some(_)) = server.recv().await {}
    });
    client_end
}

/// Every rested group key of the one statistic the replica rests, ordered by
/// stored key.
fn rested_groups<T>(conn: &mut ConnettoConnection<T>) -> Vec<Vec<u8>>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    let table: String = diesel::dsl::sql::<diesel::sql_types::Text>(
        "SELECT name FROM sqlite_master WHERE name LIKE '\\_connetto\\_stat\\_%' ESCAPE '\\'",
    )
    .get_result(conn.conn())
    .expect("the statistic rests in one table");
    diesel::dsl::sql::<diesel::sql_types::Binary>(&format!(
        "SELECT key FROM \"{table}\" ORDER BY key"
    ))
    .load(conn.conn())
    .expect("read the resting table")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_resync_drops_the_aggregate_resting_answer() {
    let mut conn = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(aggregate_resync_server()),
    )
    .signed_in(super::support::held("token"))
    .connect_driven()
    .await
    .expect("connect");
    conn.subscribe_spec(
        AGG_SUB,
        SubscriptionSpec::new(AGG_QUERY).with_shape(SubscriptionShape::Groups),
    )
    .await
    .expect("subscribe");

    // The two bootstrap groups rest, then the resync notice lands.
    loop {
        match conn.pump_one().await.expect("pump") {
            ClientEvent::FullResync { .. } => break,
            ClientEvent::Closed => panic!("closed before the resync notice"),
            _ => {}
        }
    }
    // The re-bootstrap's single group rests on top of the cleared table.
    loop {
        match conn.pump_one().await.expect("pump") {
            ClientEvent::Aggregate { .. } => break,
            ClientEvent::Closed => panic!("closed before the re-bootstrap"),
            _ => {}
        }
    }

    let rows = rested_groups(&mut conn);
    assert_eq!(
        rows.len(),
        1,
        "the resync clear dropped the group the removed key revealed"
    );
    assert_eq!(
        rows[0],
        b"a".to_vec(),
        "only the re-bootstrapped group rests"
    );
}

/// A fake server that bootstraps a watched grouped aggregate with two groups,
/// orders a full resync for it, then re-bootstraps a single group, pacing each
/// step behind an oneshot the test fires so nothing waits on a wall clock.
fn aggregate_resync_live_server(
    bootstrap_seen: tokio::sync::oneshot::Receiver<()>,
    cleared_seen: tokio::sync::oneshot::Receiver<()>,
) -> LoopbackTransport {
    let (mut server, client_end) = loopback();
    tokio::spawn(async move {
        let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_)))) = server.recv().await
        else {
            return;
        };
        let _ = server
            .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                connection_id: "agg-live".to_owned(),
                session_token: "agg-live".to_owned(),
                current_cursor: Cursor::new(Vec::new()),
                resume_token: "agg-live".to_owned(),
                schema_version: None,
                sunset_at_secs: None,
                courier: false,
                push: false,
                durable: false,
                initial_credits: 64,
                writer: Some(connetto_core::messages::WriterGrant {
                    number: 1,
                    frontier: 0,
                }),
            }))
            .await;
        // The watch's wire subscription, by the id the client chose.
        let sub_id = loop {
            match server.recv().await {
                Ok(Some(IncomingFrame::Control(ControlMessage::Subscribe(sub)))) => {
                    break sub.sub_id;
                }
                Ok(Some(_)) => {}
                _ => return,
            }
        };
        send_columns(&mut server, &sub_id).await;
        send_aggregate(&mut server, &sub_id, b"a", "a", 10).await;
        send_aggregate(&mut server, &sub_id, b"b", "b", 20).await;
        // Both groups are up, so the test orders the resync notice.
        let _ = bootstrap_seen.await;
        let _ = server
            .send_control(ControlMessage::FullResyncRequired(FullResyncRequired {
                sub_id: sub_id.clone(),
                reason: FullResyncReason::AuthorizationChange,
            }))
            .await;
        // The test observed the emptied map, so order the re-bootstrap.
        let _ = cleared_seen.await;
        send_aggregate(&mut server, &sub_id, b"a", "a", 10).await;
        while let Ok(Some(_)) = server.recv().await {}
    });
    client_end
}

/// A watched grouped statistic drops its whole map when a `FullResyncRequired`
/// lands, and the re-bootstrap that follows rebuilds it from the one group the
/// server still authorizes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_resync_clears_the_watched_aggregate_handle() {
    // The oneshots pace the scripted server against the assertions instead of a wall clock.
    let (bootstrap_seen_tx, bootstrap_seen_rx) = tokio::sync::oneshot::channel();
    let (cleared_seen_tx, cleared_seen_rx) = tokio::sync::oneshot::channel();

    // A running client, so the live pump's resync arm runs on the notice.
    let (client, pump) = ClientBuilder::new(
        super::support::bundle(SQLITE_DDL),
        super::support::Once::new(aggregate_resync_live_server(
            bootstrap_seen_rx,
            cleared_seen_rx,
        )),
    )
    .signed_in(super::support::held("token"))
    .connect_with_pump()
    .await
    .expect("connect with pump");
    tokio::spawn(pump);
    let mut events = client.client().events();
    let mut groups = client
        .client()
        .live(StatusCounts, connetto_client::Lifetime::Element)
        .await
        .expect("watch groups");

    // Both bootstrap groups arrive.
    while groups.map().len() < 2 {
        tokio::time::timeout(Duration::from_secs(5), groups.changed())
            .await
            .expect("the bootstrap timed out")
            .expect("the pump is driving the connection");
    }
    // Both groups are up, so order the resync notice.
    bootstrap_seen_tx.send(()).expect("order the resync notice");

    // The arm re-reads the emptied table before the notice is forwarded.
    loop {
        match events.recv().await {
            Ok(ClientEvent::FullResync { .. }) => break,
            Ok(ClientEvent::Closed) => panic!("closed before the resync notice"),
            Ok(_) => {}
            Err(err) => panic!("the event stream closed before the resync notice: {err}"),
        }
    }
    assert!(
        groups.map().is_empty(),
        "the resync arm cleared the watched handle to mirror the emptied resting table"
    );
    // The emptied map is observed, so order the re-bootstrap.
    cleared_seen_tx.send(()).expect("order the re-bootstrap");

    // The re-bootstrap's single group rebuilds the handle.
    while groups.map().is_empty() {
        tokio::time::timeout(Duration::from_secs(5), groups.changed())
            .await
            .expect("the re-bootstrap timed out")
            .expect("the pump is driving the connection");
    }
    let mut keys: Vec<String> = groups.map().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        vec!["a".to_owned()],
        "only the re-bootstrapped group rests"
    );
}
