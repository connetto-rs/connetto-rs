//! R15: local eviction, physical trimming, and their guards.
//!
//! Eviction is triggered here through the public `tidy` pass, which shares the
//! unheld-row delete and the trimming pass with the automatic
//! subscription-end pass, so these prove the eviction and trimming logic
//! deterministically without driving the background pump.

use std::collections::HashMap;

use connetto_client::{ClientBuilder, ClientEvent, ConnettoConnection, SyncSchema, SyncTuning};
use connetto_core::Cursor;
use connetto_core::messages::{
    BulkMessage, ControlMessage, HandshakeAck, LivePatch, MutationApplied, SnapshotBegin,
    SnapshotEnd, SnapshotPatch, SubscriptionSpec,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_server::{LoopbackTransport, loopback};
use connetto_test_harness::wire_tables::orders_table;
use diesel::prelude::*;
use diesel::sqlite::AutoVacuumMode;
use diesel::sqlite::pragma::{AutoVacuum, PageCount, SchemaPragma};
use sqlite_diff_rs::{DiffOps, Insert, PatchSet, SimpleTable, Value};

const DDL: &str =
    "CREATE TABLE orders (id INTEGER PRIMARY KEY, price REAL, quantity INTEGER, status TEXT);";
/// The major line the schema source declares.
const SOURCE: &str = "-- connetto:major 1";

diesel::table! {
    /// The one synced table these tests subscribe, evict, and trim.
    orders (id) {
        /// Primary key.
        id -> BigInt,
        /// Unit price.
        price -> Double,
        /// How many units.
        quantity -> BigInt,
        /// Free-text payload, widened in the trimming test so eviction frees
        /// real pages.
        status -> Text,
    }
}

const LOCAL_DDL: &str = "CREATE TABLE drafts (id INTEGER PRIMARY KEY, body TEXT);";

diesel::table! {
    /// A device-private table in the local tier, out of every subscription's
    /// reach and so out of the eviction scan.
    drafts (id) {
        /// Primary key.
        id -> BigInt,
        /// Free-text body.
        body -> Text,
    }
}

/// Compressed insert-patchset bytes for one snapshot's rows.
fn snapshot_payload(rows: &[(i64, &str)]) -> Vec<u8> {
    let mut patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new();
    for &(id, status) in rows {
        let insert = Insert::<_, String, Vec<u8>>::from(orders_table())
            .set(0, Value::Integer(id))
            .expect("set id")
            .set(1, Value::Real(1.0))
            .expect("set price")
            .set(2, Value::Integer(id))
            .expect("set quantity")
            .set(3, Value::Text(status.to_owned()))
            .expect("set status");
        patchset = patchset.insert(insert);
    }
    zstd::encode_all(patchset.build().as_slice(), 3).expect("compress snapshot")
}

async fn ack_handshake(server: &mut LoopbackTransport) {
    let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_)))) = server.recv().await else {
        return;
    };
    server
        .send_control(ControlMessage::HandshakeAck(HandshakeAck {
            connection_id: "r15".to_owned(),
            session_token: "r15".to_owned(),
            resume_token: "r15".to_owned(),
            current_cursor: Cursor::new(Vec::new()),
            schema_version: None,
            sunset_at_secs: None,
            courier: false,
            push: false,
            durable: false,
            initial_credits: 256,
            writer: Some(connetto_core::messages::WriterGrant {
                number: 1,
                frontier: 0,
            }),
        }))
        .await
        .expect("ack");
}

async fn send_snapshot(
    server: &mut LoopbackTransport,
    sub_id: &str,
    rows: &[(i64, &str)],
    cursor: u8,
) {
    server
        .send_control(ControlMessage::SnapshotBegin(SnapshotBegin {
            sub_id: sub_id.to_owned(),
        }))
        .await
        .expect("begin");
    server
        .send_bulk(BulkMessage::SnapshotPatch(SnapshotPatch::new(
            sub_id.to_owned(),
            snapshot_payload(rows),
        )))
        .await
        .expect("patch");
    server
        .send_control(ControlMessage::SnapshotEnd(SnapshotEnd {
            sub_id: sub_id.to_owned(),
            cursor: Cursor::new(vec![0, 0, 0, 0, 0, 0, 0, cursor]),
        }))
        .await
        .expect("end");
}

/// The snapshots a [`snapshot_server`] answers, one entry per subscription id:
/// its rows and the resume cursor byte its `SnapshotEnd` carries.
type Snapshots = Vec<(&'static str, Vec<(i64, String)>, u8)>;

/// A server that acks the handshake, then answers each `Subscribe` with the
/// snapshot recorded for its id and drains everything else.
fn snapshot_server(snaps: Snapshots) -> LoopbackTransport {
    let (mut server, client_end) = loopback();
    let map: HashMap<String, (Vec<(i64, String)>, u8)> = snaps
        .into_iter()
        .map(|(id, rows, cursor)| (id.to_owned(), (rows, cursor)))
        .collect();
    tokio::spawn(async move {
        ack_handshake(&mut server).await;
        while let Ok(Some(frame)) = server.recv().await {
            if let IncomingFrame::Control(ControlMessage::Subscribe(sub)) = frame
                && let Some((rows, cursor)) = map.get(&sub.sub_id)
            {
                let rows: Vec<(i64, &str)> = rows.iter().map(|(id, s)| (*id, s.as_str())).collect();
                send_snapshot(&mut server, &sub.sub_id, &rows, *cursor).await;
            }
        }
    });
    client_end
}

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

fn replica_ids<T>(conn: &mut ConnettoConnection<T>) -> Vec<i64>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    orders::table
        .select(orders::id)
        .order(orders::id.asc())
        .load(conn.conn())
        .expect("read replica")
}

/// Step 2: a replica created through the ordered pragma sequence carries the
/// shrink-capable auto-vacuum mode, so the trimming pass can reclaim pages.
#[tokio::test]
async fn auto_vacuum_is_incremental_on_a_created_replica() {
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .signed_in(super::support::held("r15"))
    .open_driven()
    .expect("open a fresh replica");
    assert_eq!(
        AutoVacuum::get::<AutoVacuumMode>(None, conn.conn()).expect("read auto_vacuum"),
        AutoVacuumMode::Incremental,
    );
}

/// Steps 3 and 4: a rotated subscription drops the rows outside its new bound
/// and keeps everything the new bound still covers, read off the replica.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rotation_drops_rows_outside_the_new_bound() {
    let server = snapshot_server(vec![
        (
            "a",
            vec![(1, "x".into()), (2, "x".into()), (3, "x".into())],
            1,
        ),
        ("a2", vec![(1, "x".into()), (2, "x".into())], 2),
    ]);
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(server),
    )
    .signed_in(super::support::held("r15"))
    .connect_driven()
    .await
    .expect("connect");

    conn.subscribe("a", "SELECT * FROM orders WHERE id <= 3")
        .await
        .expect("subscribe a");
    pump_to_snapshot_end(&mut conn).await;
    assert_eq!(replica_ids(&mut conn), vec![1, 2, 3]);

    // Rotation is tearing the old bound down and taking a fresh one.
    conn.unsubscribe("a").await.expect("unsubscribe a");
    conn.subscribe("a2", "SELECT * FROM orders WHERE id <= 2")
        .await
        .expect("subscribe a2");
    pump_to_snapshot_end(&mut conn).await;

    conn.tidy().expect("tidy");
    assert_eq!(
        replica_ids(&mut conn),
        vec![1, 2],
        "row 3 is outside the new bound and no live subscription covers it",
    );
}

/// A kept declaration protects rows until released.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_declaration_keeps_its_rows_until_release() {
    let server = snapshot_server(vec![
        (
            "wire-1",
            vec![(1, "x".into()), (2, "x".into()), (3, "x".into())],
            1,
        ),
        ("wire-2", vec![(3, "x".into())], 2),
    ]);
    let connection = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(server),
    )
    .with_tuning(
        connetto_client::SyncTuning::default().with_watch_grace(core::time::Duration::ZERO),
    )
    .signed_in(super::support::held("r15"))
    .connect_driven()
    .await
    .expect("connect");
    let (client, pump) = connetto_client::ConnettoClient::with_pump(connection);
    let pump = tokio::spawn(pump);
    let mut all = client
        .live(FirstThreeOrders, connetto_client::Lifetime::Element)
        .await
        .expect("follow orders");
    tokio::time::timeout(core::time::Duration::from_secs(5), async {
        while all.rows() != vec![1, 2, 3] {
            all.changed().await.expect("orders changed");
        }
    })
    .await
    .expect("orders snapshot");
    let mut events = client.events();
    let kept = client
        .live(KeptOrder, connetto_client::Lifetime::Kept)
        .await
        .expect("keep order");
    tokio::time::timeout(core::time::Duration::from_secs(5), async {
        loop {
            if matches!(events.recv().await.expect("snapshot event"),
                ClientEvent::SnapshotEnd { sub_id } if sub_id == "wire-2")
            {
                break;
            }
        }
    })
    .await
    .expect("kept snapshot");
    drop(all);
    drop(kept);
    client.ping(1).await.expect("drain dropped handles");
    client
        .with_conn(|connection| {
            connection.tidy().expect("tidy while kept");
            assert_eq!(
                replica_ids(connection),
                vec![3],
                "the declaration protects its row"
            );
        })
        .await
        .expect("connection");

    client.release(&KeptOrder).await.expect("release");
    client
        .with_conn(|connection| {
            connection.tidy().expect("tidy after release");
            assert!(
                replica_ids(connection).is_empty(),
                "the released row is evictable"
            );
        })
        .await
        .expect("connection");
    client.close().await;
    pump.await.expect("pump");
}

/// Step 4 guard: a row a local write touches survives a pass that would
/// otherwise evict it, both before the write is pushed and while it waits for
/// its acknowledgement, and becomes evictable once the server acknowledges it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_write_survives_until_it_is_acknowledged() {
    let (mut server, client_end) = loopback();
    tokio::spawn(async move {
        ack_handshake(&mut server).await;
        loop {
            match server.recv().await {
                Ok(Some(IncomingFrame::Control(ControlMessage::Subscribe(_)))) => break,
                Ok(Some(_)) => {}
                _ => return,
            }
        }
        send_snapshot(&mut server, "a", &[], 1).await;
        // Acknowledge the first mutation the client uploads.
        while let Ok(Some(frame)) = server.recv().await {
            if let IncomingFrame::Control(ControlMessage::MutationHeader(header)) = frame {
                server
                    .send_control(ControlMessage::MutationApplied(MutationApplied {
                        client_seq: header.client_seq,
                    }))
                    .await
                    .ok();
            }
        }
    });

    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(client_end),
    )
    .signed_in(super::support::held("r15"))
    .connect_driven()
    .await
    .expect("connect");
    // A subscription that keeps `orders` in scope but covers none of its rows.
    conn.subscribe("a", "SELECT * FROM orders WHERE id = 999")
        .await
        .expect("subscribe");
    pump_to_snapshot_end(&mut conn).await;

    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(1_i64),
            orders::price.eq(1.0),
            orders::quantity.eq(1_i64),
            orders::status.eq("x"),
        ))
        .execute(conn.conn())
        .expect("local insert");

    conn.tidy().expect("tidy before the push");
    assert_eq!(
        replica_ids(&mut conn),
        vec![1],
        "the unpushed write is spared",
    );
    conn.push()
        .await
        .expect("push")
        .expect("the write still uploads");

    conn.tidy().expect("tidy while the write is un-acked");
    assert_eq!(
        replica_ids(&mut conn),
        vec![1],
        "the un-acked write is spared by the pending guard",
    );

    loop {
        match conn.pump_one().await.expect("pump") {
            ClientEvent::MutationApplied { .. } => break,
            ClientEvent::Closed => panic!("closed before the ack"),
            _ => {}
        }
    }
    conn.tidy().expect("tidy after the ack");
    assert!(
        replica_ids(&mut conn).is_empty(),
        "the first pass after the ack evicts the now-uncovered row",
    );
}

/// Step 5: after a bulk eviction the trimming pass returns pages to the
/// filesystem, which is the only observable that tells trimming from deletion.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trimming_returns_pages_after_a_bulk_eviction() {
    let big = "x".repeat(400);
    let seed: Vec<(i64, String)> = (1..=800).map(|id| (id, big.clone())).collect();
    let server = snapshot_server(vec![("seed", seed, 1), ("keep", Vec::new(), 2)]);
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(server),
    )
    .with_tuning(SyncTuning::default().with_trim_threshold(0))
    .signed_in(super::support::held("r15"))
    .connect_driven()
    .await
    .expect("connect");

    conn.subscribe("seed", "SELECT * FROM orders")
        .await
        .expect("subscribe seed");
    pump_to_snapshot_end(&mut conn).await;
    conn.subscribe("keep", "SELECT * FROM orders WHERE id = 999999")
        .await
        .expect("subscribe keep");
    pump_to_snapshot_end(&mut conn).await;

    let before = PageCount::get::<i64>(None, conn.conn()).expect("page_count before");
    conn.unsubscribe("seed").await.expect("unsubscribe seed");
    conn.tidy().expect("tidy");
    assert!(
        replica_ids(&mut conn).is_empty(),
        "every seeded row is uncovered and evicted",
    );
    let after = PageCount::get::<i64>(None, conn.conn()).expect("page_count after");
    assert!(
        after < before,
        "the trimming pass reclaimed pages ({before} -> {after})",
    );
}

/// D4: the callable tidy pass reclaims the freelist an application delete left
/// behind even when it evicts nothing, so a free-up-space control shrinks the
/// file after the user deletes rows a live subscription still covers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tidy_trims_the_freelist_without_an_eviction() {
    let big = "x".repeat(400);
    let seed: Vec<(i64, String)> = (1..=800).map(|id| (id, big.clone())).collect();
    let server = snapshot_server(vec![("all", seed, 1)]);
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(server),
    )
    .with_tuning(SyncTuning::default().with_trim_threshold(0))
    .signed_in(super::support::held("r15"))
    .connect_driven()
    .await
    .expect("connect");

    // A whole-table watch covers every order, so no row is ever uncovered and
    // the reclaim below can only come from the delete, not from eviction.
    conn.subscribe("all", "SELECT * FROM orders")
        .await
        .expect("subscribe all");
    pump_to_snapshot_end(&mut conn).await;

    let before = PageCount::get::<i64>(None, conn.conn()).expect("page_count before");
    diesel::delete(orders::table.filter(orders::id.le(700)))
        .execute(conn.conn())
        .expect("delete most orders");

    conn.tidy().expect("tidy");

    assert_eq!(
        replica_ids(&mut conn),
        (701..=800).collect::<Vec<_>>(),
        "tidy evicted nothing: every surviving row is still covered",
    );
    let after = PageCount::get::<i64>(None, conn.conn()).expect("page_count after");
    assert!(
        after < before,
        "tidy reclaimed the delete's freelist with no eviction ({before} -> {after})",
    );
}

/// Step 4 guard: no eviction pass runs while the transport is down, so a row a
/// connected pass would remove is left in place until connectivity returns.
#[tokio::test]
async fn no_eviction_runs_while_the_transport_is_down() {
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .signed_in(super::support::held("r15"))
    .open_driven()
    .expect("open offline");
    assert!(!conn.is_connected(), "opened with no transport");

    // Recorded offline: it keeps `orders` in scope but covers none of the rows.
    conn.subscribe_spec(
        "a",
        SubscriptionSpec::new("SELECT * FROM orders WHERE id = 999"),
    )
    .await
    .expect("record subscription");
    for id in [1_i64, 2, 3] {
        diesel::insert_into(orders::table)
            .values((
                orders::id.eq(id),
                orders::price.eq(1.0),
                orders::quantity.eq(id),
                orders::status.eq("x"),
            ))
            .execute(conn.conn())
            .expect("seed row");
    }

    conn.tidy().expect("tidy offline");
    assert_eq!(
        replica_ids(&mut conn),
        vec![1, 2, 3],
        "the eviction does not run offline, so nothing is evicted",
    );
}

/// D4: the callable tidy pass trims the freelist even while the transport is
/// down, because reclaiming local pages discards nothing and needs no server.
/// Only the eviction half waits for connectivity.
#[tokio::test]
async fn tidy_trims_while_the_transport_is_down() {
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .with_tuning(SyncTuning::default().with_trim_threshold(0))
    .signed_in(super::support::held("r15"))
    .open_driven()
    .expect("open offline");
    assert!(!conn.is_connected(), "opened with no transport");

    let big = "x".repeat(400);
    for id in 1..=200_i64 {
        diesel::insert_into(orders::table)
            .values((
                orders::id.eq(id),
                orders::price.eq(1.0),
                orders::quantity.eq(id),
                orders::status.eq(big.as_str()),
            ))
            .execute(conn.conn())
            .expect("seed row");
    }
    diesel::delete(orders::table)
        .execute(conn.conn())
        .expect("delete every order");

    let before = PageCount::get::<i64>(None, conn.conn()).expect("page_count before");
    conn.tidy().expect("tidy offline");
    let after = PageCount::get::<i64>(None, conn.conn()).expect("page_count after");
    assert!(
        after < before,
        "tidy trimmed the freelist while offline ({before} -> {after})",
    );
}

/// Step 4: a device-private local-tier row survives an eviction pass that
/// removes synced rows, because a `SubscriptionSpec` can never name its table
/// so the scan has no path to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_tier_row_survives_eviction_of_synced_rows() {
    let server = snapshot_server(vec![
        ("seed", vec![(1, "x".into()), (2, "x".into())], 1),
        ("keep", Vec::new(), 2),
    ]);
    let schema = SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some(LOCAL_DDL),
        )
        .expect("the source declares major 1"),
    );
    let mut conn = ClientBuilder::new(schema, super::support::Once::new(server))
        .signed_in(super::support::held("r15"))
        .connect_driven()
        .await
        .expect("connect");

    conn.subscribe("seed", "SELECT * FROM orders")
        .await
        .expect("subscribe seed");
    pump_to_snapshot_end(&mut conn).await;
    conn.subscribe("keep", "SELECT * FROM orders WHERE id = 999999")
        .await
        .expect("subscribe keep");
    pump_to_snapshot_end(&mut conn).await;

    diesel::insert_into(drafts::table)
        .values((drafts::id.eq(1_i64), drafts::body.eq("local")))
        .execute(conn.conn())
        .expect("local-tier write");

    conn.unsubscribe("seed").await.expect("unsubscribe seed");
    conn.tidy().expect("tidy");

    assert!(
        replica_ids(&mut conn).is_empty(),
        "the uncovered synced rows are evicted",
    );
    let drafts: Vec<i64> = drafts::table
        .select(drafts::id)
        .load(conn.conn())
        .expect("read drafts");
    assert_eq!(drafts, vec![1], "the local-tier row survives the pass");
}

/// R60's defect (a "latest N" subscription syncing the whole table forever)
/// is structurally gone since subql `1e5382f`: `ORDER BY ... LIMIT` registers
/// as a whole-answer read tier and delivers computed frames, never row
/// patchsets, so the server-side classification is asserted in
/// `connetto-server/tests/subscription_translate.rs`. What this test keeps
/// pinning is the client contract that made the defect expensive and that
/// remains correct for a genuinely filterless row subscription: `SELECT *`
/// with no filter receives every insert, and `tidy` evicts none of them,
/// because the subscription holds every row it was delivered. The final raw
/// unsubscribe is the internal control proving it was precisely the
/// subscription holding the rows, and the R60 step 4 proof that the raw API
/// reclaims on its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_filterless_subscription_holds_the_whole_table_and_tidy_removes_nothing() {
    let (mut server, client_end) = loopback();
    tokio::spawn(async move {
        ack_handshake(&mut server).await;
        while let Ok(Some(frame)) = server.recv().await {
            if let IncomingFrame::Control(ControlMessage::Subscribe(sub)) = frame {
                if sub.sub_id != "w" {
                    // The control subscription's snapshot delivers the one
                    // row it reads.
                    send_snapshot(&mut server, &sub.sub_id, &[(8, "x")], 2).await;
                    continue;
                }
                // The snapshot: the three rows the table holds at subscribe.
                send_snapshot(
                    &mut server,
                    &sub.sub_id,
                    &[(8, "x"), (9, "x"), (10, "x")],
                    1,
                )
                .await;
                // Then every later insert is delivered: an absent filter
                // admits every changed row, correct for a whole-table
                // subscription.
                for id in 11u8..=30 {
                    server
                        .send_bulk(BulkMessage::LivePatch(LivePatch::new(
                            sub.sub_id.clone(),
                            Cursor::new(vec![0, 0, 0, 0, 0, 0, 0, id]),
                            snapshot_payload(&[(i64::from(id), "x")]),
                        )))
                        .await
                        .expect("live patch");
                }
            }
        }
    });

    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(client_end),
    )
    .signed_in(super::support::held("r15"))
    .connect_driven()
    .await
    .expect("connect");
    conn.subscribe("w", "SELECT * FROM orders")
        .await
        .expect("subscribe whole table");
    pump_to_snapshot_end(&mut conn).await;
    assert_eq!(
        replica_ids(&mut conn),
        vec![8, 9, 10],
        "the snapshot delivers the rows the table held",
    );

    let mut applied = 0;
    while applied < 20 {
        if let ClientEvent::LivePatch { .. } = conn.pump_one().await.expect("pump") {
            applied += 1;
        }
    }

    assert_eq!(
        replica_ids(&mut conn).len(),
        23,
        "a filterless subscription holds all twenty-three: every insert was delivered",
    );

    conn.tidy().expect("tidy");
    assert_eq!(
        replica_ids(&mut conn).len(),
        23,
        "tidy removed nothing: the subscription holds every row it was delivered",
    );

    // The control, rewritten on the raw API (R60 step 4): keep one narrow
    // survivor on the table and raw-unsubscribe the filterless subscription.
    // The unsubscribe itself evicts what its subscription synced, sparing what
    // the survivor holds, with no tidy in between.
    conn.subscribe("w2", "SELECT * FROM orders WHERE id = 8")
        .await
        .expect("subscribe control");
    pump_to_snapshot_end(&mut conn).await;
    conn.unsubscribe("w").await.expect("unsubscribe");
    assert_eq!(
        replica_ids(&mut conn),
        vec![8],
        "raw unsubscribe evicts 22 of 23 rows on its own, sparing the survivor's row, so it was the filterless subscription alone holding them",
    );
}

/// R60 step 4, the stranding fix at its sharpest: raw-unsubscribing the only
/// subscription naming a table reclaims everything it synced, even though the
/// table then leaves every later pass's scope. Before the fix this exact
/// sequence left the rows on the replica forever, invisible to `tidy`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_raw_unsubscribe_reclaims_what_its_subscription_synced() {
    let server = snapshot_server(vec![(
        "w",
        vec![(1, "x".into()), (2, "x".into()), (3, "x".into())],
        1,
    )]);
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(server),
    )
    .signed_in(super::support::held("r15"))
    .connect_driven()
    .await
    .expect("connect");
    conn.subscribe("w", "SELECT * FROM orders")
        .await
        .expect("subscribe");
    pump_to_snapshot_end(&mut conn).await;
    assert_eq!(replica_ids(&mut conn), vec![1, 2, 3]);

    conn.unsubscribe("w").await.expect("unsubscribe");
    assert!(
        replica_ids(&mut conn).is_empty(),
        "the rows go with the subscription, with no survivor and no tidy call",
    );
    assert!(
        conn.declared_subscriptions()
            .expect("read the declared set")
            .is_empty(),
        "and the record goes with them",
    );
}

/// R60 step 4's offline half: an offline cancellation cannot evict (a row
/// discarded offline could not be re-fetched, R15 D3), so `unsubscribe` ends
/// the record instead of forgetting it, and the next connected attach evicts
/// the rows, drops the record, and never resurrects the subscription.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offline_unsubscribe_defers_eviction_to_the_next_connected_attach() {
    // A server that answers the one subscription, then hangs up when the
    // client confirms delivery with a ping: dropping the peer earlier would
    // race the queued snapshot frames out of the client's reach.
    let (mut server, client_end) = loopback();
    tokio::spawn(async move {
        ack_handshake(&mut server).await;
        while let Ok(Some(frame)) = server.recv().await {
            match frame {
                IncomingFrame::Control(ControlMessage::Subscribe(sub)) => {
                    send_snapshot(&mut server, &sub.sub_id, &[(1, "x"), (2, "x"), (3, "x")], 1)
                        .await;
                }
                IncomingFrame::Control(ControlMessage::Ping(_)) => return,
                _ => {}
            }
        }
    });
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::Once::new(client_end),
    )
    .signed_in(super::support::held("r15"))
    .connect_driven()
    .await
    .expect("connect");
    conn.subscribe("w", "SELECT * FROM orders")
        .await
        .expect("subscribe");
    pump_to_snapshot_end(&mut conn).await;
    assert_eq!(replica_ids(&mut conn), vec![1, 2, 3]);
    conn.ping(1).await.expect("ping");

    // The server going away takes the connection offline.
    loop {
        match conn.pump_one().await {
            Ok(ClientEvent::Closed) | Err(_) => break,
            Ok(_) => {}
        }
    }
    assert!(!conn.is_connected(), "the peer is gone");

    conn.unsubscribe("w").await.expect("offline unsubscribe");
    assert_eq!(
        replica_ids(&mut conn),
        vec![1, 2, 3],
        "offline, nothing is evicted: a row discarded here could not be re-fetched",
    );
    assert_eq!(
        conn.declared_subscriptions()
            .expect("read the declared set")
            .len(),
        1,
        "the ended record stays for the next connected pass",
    );

    // A server turns up. The attach must retire the ended record, evict its
    // rows, and never re-subscribe it.
    let (mut server, client_end) = loopback();
    let resubscribed = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let seen = resubscribed.clone();
    tokio::spawn(async move {
        ack_handshake(&mut server).await;
        while let Ok(Some(frame)) = server.recv().await {
            if let IncomingFrame::Control(ControlMessage::Subscribe(sub)) = frame {
                seen.lock().expect("subscribes lock").push(sub.sub_id);
            }
        }
    });
    conn.attach(client_end).await.expect("attach");

    assert!(
        replica_ids(&mut conn).is_empty(),
        "the first connected moment evicts what the offline cancellation could not",
    );
    assert!(
        conn.declared_subscriptions()
            .expect("read the declared set")
            .is_empty(),
        "and then the record goes",
    );
    assert!(
        resubscribed.lock().expect("subscribes lock").is_empty(),
        "an ended record is never replayed as a subscription",
    );
}

diesel::table! {
    /// connetto's internal subscription record, named here only so a test can
    /// put a stop moment ahead of the replica clock.
    #[sql_name = "_connetto_subscription"]
    connetto_subscription (id) {
        /// The subscription id.
        id -> Text,
        /// When the last handle dropped, in replica seconds.
        stopped_at -> Nullable<BigInt>,
    }
}

/// A stop moment a stepped-back clock put ahead of the replica clock is
/// re-anchored outside capture, so the next upload names the app's table alone.
#[tokio::test]
async fn a_reanchored_grace_never_rides_the_next_upload() {
    let mut conn = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .signed_in(super::support::held("r72"))
    .open_driven()
    .expect("open offline");
    conn.subscribe_spec("a", SubscriptionSpec::new("SELECT * FROM orders"))
        .await
        .expect("record subscription");
    conn.release_subscription("a")
        .expect("drop the last handle");
    let week_ahead = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch")
        .as_secs()
        + 7 * 24 * 60 * 60;
    diesel::update(connetto_subscription::table.filter(connetto_subscription::id.eq("a")))
        .set(connetto_subscription::stopped_at.eq(i64::try_from(week_ahead).expect("fits")))
        .execute(conn.conn())
        .expect("step the stop moment ahead");
    // The step is this test's own captured write, recorded here and not below.
    conn.push().await.expect("record the setup");

    assert_eq!(
        conn.expired_subscriptions().expect("expired"),
        Vec::<String>::new(),
        "a week of grace has not run out"
    );
    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(1_i64),
            orders::price.eq(1.0),
            orders::quantity.eq(1_i64),
            orders::status.eq("x"),
        ))
        .execute(conn.conn())
        .expect("the app's write");
    let seq = conn
        .push()
        .await
        .expect("push")
        .expect("the app's write records");
    assert_eq!(
        super::support::captured_tables(conn.conn(), seq),
        vec!["orders".to_owned()],
        "the re-anchor rides no upload"
    );
}

#[derive(serde::Serialize, serde::Deserialize)]
struct FirstThreeOrders;

impl connetto_client::LiveSpec for FirstThreeOrders {
    const NAME: &'static str = "first_three_orders";
    type Row = i64;
    type Handle = connetto_client::LiveQuery<i64>;

    fn query<T>(
        &self,
    ) -> impl connetto_client::Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: connetto_core::traits::Transport + connetto_core::traits::MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        orders::table
            .filter(orders::id.le(3))
            .select(orders::id)
            .order(orders::id)
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct KeptOrder;

impl connetto_client::LiveSpec for KeptOrder {
    const NAME: &'static str = "kept_order";
    type Row = i64;
    type Handle = connetto_client::LiveQuery<i64>;

    fn query<T>(
        &self,
    ) -> impl connetto_client::Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: connetto_core::traits::Transport + connetto_core::traits::MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        orders::table.filter(orders::id.eq(3)).select(orders::id)
    }
}
