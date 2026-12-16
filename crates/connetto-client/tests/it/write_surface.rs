//! R15 step 6: the typed write-and-keep surface.
//!
//! `insert_watched`, `insert_live`, and `update_watched` retain the written row.
//! The table is inferred from the row type and the primary key
//! read back through the row's `Identifiable` impl. Driven offline while the
//! pump redials, so the write stays local and the assertions read the
//! client's own replica.

use core::time::Duration;

use connetto_client::{
    ClientBuilder, ConnettoClient, CoreClient, CorePump, LiveQuery, NativeClientBuilder,
    ReconnectPolicy, UnsyncedWrite,
};
use connetto_core::Major;
use connetto_core::messages::WriterRef;
use connetto_server::LoopbackTransport;
use diesel::prelude::*;

use super::support::{Once, Script, handshake_ack};

const DDL: &str =
    "CREATE TABLE orders (id INTEGER PRIMARY KEY, price REAL, quantity INTEGER, status TEXT);";

diesel::table! {
    /// The table the write surface infers from the row type.
    orders (id) {
        /// Primary key.
        id -> BigInt,
        /// Unit price.
        price -> Double,
        /// How many units.
        quantity -> BigInt,
        /// Free-text payload.
        status -> Text,
    }
}

#[derive(Insertable)]
#[diesel(table_name = orders)]
struct NewOrder {
    id: i64,
    price: f64,
    quantity: i64,
    status: String,
}

#[derive(
    Queryable,
    Selectable,
    Identifiable,
    Debug,
    Clone,
    PartialEq,
    serde::Serialize,
    serde::Deserialize,
)]
#[diesel(table_name = orders)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Order {
    id: i64,
    price: f64,
    quantity: i64,
    status: String,
}

/// A running client that never reaches its server, so a written row stays
/// local and the live query answers from the replica while the pump redials.
async fn offline_client() -> CoreClient<LoopbackTransport> {
    let (client, pump) = ClientBuilder::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .with_reconnect(
        ReconnectPolicy::new()
            .with_initial_backoff(Duration::from_secs(30))
            .with_max_backoff(Duration::from_secs(30)),
    )
    .signed_in(super::support::held("r15"))
    .connect_with_pump()
    .await
    .expect("the builder opens offline");
    tokio::spawn(pump);
    client
}

/// A write made while the client waits to redial is queued durably at once,
/// so a restart before the server returns still uploads it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offline_write_is_queued_while_the_client_waits_to_redial() {
    let client = offline_client().await;
    client
        .client()
        .with_conn(|conn| {
            diesel::insert_into(orders::table)
                .values((
                    orders::id.eq(9_i64),
                    orders::price.eq(1.0),
                    orders::quantity.eq(1_i64),
                    orders::status.eq("queued"),
                ))
                .execute(conn.conn())
                .expect("insert");
        })
        .await
        .expect("gate not locked");
    let queued = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let unsynced = client
                .client()
                .with_conn(|conn| conn.unsynced())
                .await
                .expect("gate not locked");
            if !unsynced.is_empty() {
                break unsynced;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the write is queued without waiting for the server");
    assert_eq!(queued.len(), 1, "one write, one queued mutation");
}

/// A write made just before a close is queued by the close, so neither a
/// guard reading the queue nor a restart can miss it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_made_just_before_a_close_is_queued_by_the_close() {
    let client = offline_client().await;
    client
        .client()
        .with_conn(|conn| {
            diesel::insert_into(orders::table)
                .values((
                    orders::id.eq(11_i64),
                    orders::price.eq(1.0),
                    orders::quantity.eq(1_i64),
                    orders::status.eq("last"),
                ))
                .execute(conn.conn())
                .expect("insert");
        })
        .await
        .expect("gate not locked");
    client.close().await;
    let unsynced = client
        .client()
        .with_conn(|conn| conn.unsynced())
        .await
        .expect("gate not locked");
    assert_eq!(unsynced.len(), 1, "the close queued the last write");
}

/// The unsynced writes a client reports include the ones not yet queued, so a
/// guard reading them right after a write cannot miss it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsynced_counts_a_write_the_pump_has_not_queued_yet() {
    let client = offline_client().await;
    client
        .client()
        .with_conn(|conn| {
            diesel::insert_into(orders::table)
                .values((
                    orders::id.eq(12_i64),
                    orders::price.eq(1.0),
                    orders::quantity.eq(1_i64),
                    orders::status.eq("fresh"),
                ))
                .execute(conn.conn())
                .expect("insert");
        })
        .await
        .expect("gate not locked");
    let unsynced = client.client().unsynced().await.expect("gate not locked");
    assert_eq!(unsynced.len(), 1, "the write counts at once");
}

/// A native build over the scripted wire, connected and its pump kept parked,
/// so the test owns the next send the connection makes.
async fn parked_build(script: &Script) -> (ConnettoClient<Script>, CorePump) {
    script.say(handshake_ack());
    let (native, pump) = NativeClientBuilder::new("ws://127.0.0.1:1", super::support::bundle(DDL))
        .with_dialer(Once::new(script.clone()))
        .connect_with_pump()
        .await
        .expect("the build connects");
    (native.client().clone(), pump)
}

/// The queue read a guard owes the app survives the wire dying in the read's
/// own flush, since the entry the send was carrying is already durable and
/// the pump's reconnect replays it.
#[tokio::test]
async fn unsynced_reports_the_write_when_the_wire_dies_in_its_flush() {
    let script = Script::default();
    let (client, pump) = parked_build(&script).await;
    client
        .with_conn(|conn| {
            diesel::insert_into(orders::table)
                .values((
                    orders::id.eq(13_i64),
                    orders::price.eq(1.0),
                    orders::quantity.eq(1_i64),
                    orders::status.eq("dying"),
                ))
                .execute(conn.conn())
                .expect("insert");
        })
        .await
        .expect("gate not locked");
    // The pump stays parked, so the read's own flush is the next send and
    // meets the loss the test just cut.
    script.hang_up();
    let unsynced = client
        .unsynced()
        .await
        .expect("the queue read survives the loss");
    assert_eq!(
        unsynced,
        vec![UnsyncedWrite {
            writer: WriterRef::Number(1),
            seq: 1,
            major: Major::new(1),
        }],
        "the write is reported, not lost"
    );
    drop(pump);
}

/// The pending-work read a deletion guard owes the app survives the wire
/// dying in the read's own flush, the entry staying durable through it.
#[tokio::test]
async fn pending_work_reports_the_write_when_the_wire_dies_in_its_flush() {
    let script = Script::default();
    let (client, pump) = parked_build(&script).await;
    client
        .with_conn(|conn| {
            diesel::insert_into(orders::table)
                .values((
                    orders::id.eq(14_i64),
                    orders::price.eq(1.0),
                    orders::quantity.eq(1_i64),
                    orders::status.eq("dying"),
                ))
                .execute(conn.conn())
                .expect("insert");
        })
        .await
        .expect("gate not locked");
    // The pump stays parked, so the read's own flush is the next send and
    // meets the loss the test just cut.
    script.hang_up();
    let work = client
        .pending_work()
        .await
        .expect("the read survives the loss");
    assert_eq!(
        work.unsynced,
        vec![UnsyncedWrite {
            writer: WriterRef::Number(1),
            seq: 1,
            major: Major::new(1),
        }],
        "the write is reported, not lost"
    );
    drop(pump);
}

/// Closing a client that is waiting out a reconnect backoff ends its pump at
/// once rather than after the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offline_client_closes_while_it_waits_to_redial() {
    let client = offline_client().await;
    let mut events = client.client().events();
    tokio::time::timeout(Duration::from_secs(5), client.close())
        .await
        .expect("close returns without waiting out the backoff");
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match events.recv().await {
                Ok(connetto_client::ClientEvent::Closed) => break true,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break false,
            }
        }
    })
    .await
    .expect("the pump announces its end");
    assert!(closed, "a closed client tells its subscribers it closed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn insert_watched_tracks_the_written_row() {
    let client = offline_client().await;
    let (row, mut live): (Order, LiveQuery<Order>) = client
        .client()
        .insert_watched::<NewOrder, Order, i64>(NewOrder {
            id: 1,
            price: 2.0,
            quantity: 3,
            status: "new".to_owned(),
        })
        .await
        .expect("insert_watched");
    assert_eq!(row.id, 1);
    assert_eq!(row.status, "new");
    assert_eq!(
        live.rows(),
        vec![row.clone()],
        "the live query holds the written row"
    );

    // Delete the row and the live query reports it gone.
    client
        .client()
        .with_conn(|conn| {
            diesel::delete(orders::table.find(1_i64))
                .execute(conn.conn())
                .expect("delete");
        })
        .await
        .expect("gate not locked");
    tokio::time::timeout(Duration::from_secs(5), live.changed())
        .await
        .expect("the delete refreshes the live query")
        .expect("live query still driven");
    assert!(
        live.rows().is_empty(),
        "the live query reports the row vanishing",
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn insert_live_keeps_the_written_row() {
    let client = offline_client().await;
    let (row, handle) = client
        .client()
        .insert_live(
            NewOrder {
                id: 7,
                price: 1.0,
                quantity: 1,
                status: "kept".to_owned(),
            },
            |row: &Order| OrderById { id: row.id },
            connetto_client::Lifetime::Kept,
        )
        .await
        .expect("insert live row");
    assert_eq!(row.id, 7);
    assert_eq!(handle.rows(), vec![row]);
    drop(handle);

    let declarations = client.client().declarations().await.expect("declarations");
    assert_eq!(
        declarations.len(),
        1,
        "exactly one declaration was recorded"
    );
    assert_eq!(
        declarations[0],
        ("order_by_id".to_owned(), r#"{"id":7}"#.to_owned())
    );
    client
        .client()
        .release(&OrderById { id: 7 })
        .await
        .expect("release");
    assert_eq!(
        client.client().declarations().await.expect("declarations"),
        []
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn update_watched_returns_the_updated_row() {
    let client = offline_client().await;
    client
        .client()
        .with_conn(|conn| {
            diesel::insert_into(orders::table)
                .values((
                    orders::id.eq(2_i64),
                    orders::price.eq(1.0),
                    orders::quantity.eq(1_i64),
                    orders::status.eq("before"),
                ))
                .execute(conn.conn())
                .expect("seed");
        })
        .await
        .expect("gate not locked");

    let (row, live): (Order, LiveQuery<Order>) = client
        .client()
        .update_watched::<_, _, Order, i64>(orders::table.find(2_i64), orders::price.eq(9.0))
        .await
        .expect("update_watched");
    assert_eq!(row.id, 2);
    assert!(
        (row.price - 9.0).abs() < 1e-9,
        "the returned row carries the update"
    );
    assert_eq!(
        live.rows(),
        vec![row],
        "the live query holds the updated row"
    );
}

super::support::live_spec!(
    GroupedScalar,
    (String, i64),
    connetto_client::LiveValue<(String, i64)>,
    connetto_client::Scalar::new(
        orders::table
            .group_by(orders::status)
            .select((orders::status, diesel::dsl::count_star()))
    )
);

super::support::live_spec!(
    ScalarAsGroups,
    (i64, i64),
    connetto_client::LiveGroups<i64, i64>,
    connetto_client::Groups::new(
        orders::table.select(diesel::dsl::sql::<(
            diesel::sql_types::BigInt,
            diesel::sql_types::BigInt,
        )>("COUNT(*)"))
    )
);

super::support::live_spec!(
    UngroupedRows,
    (i64, String),
    connetto_client::LiveGroups<i64, String>,
    connetto_client::Groups::new(orders::table.select((orders::id, orders::status)))
);

super::support::live_spec!(
    BoxedGroupedRows,
    (String, i64),
    connetto_client::LiveQuery<(String, i64)>,
    connetto_client::Boxed::new(|| {
        orders::table
            .group_by(orders::status)
            .select((orders::status, diesel::dsl::count_star()))
            .into_boxed()
    })
);

super::support::live_spec!(
    ScalarComputedRows,
    i64,
    connetto_client::LiveRows<i64>,
    connetto_client::Rows::new(orders::table.count())
);

super::support::live_spec!(
    GroupedComputedRows,
    (String, i64),
    connetto_client::LiveRows<(String, i64)>,
    connetto_client::Rows::new(
        orders::table
            .group_by(orders::status)
            .select((orders::status, diesel::dsl::count_star()))
    )
);

#[tokio::test]
async fn mismatched_live_shapes_refuse_without_storing_declarations() {
    use connetto_client::{ClientError, Lifetime};

    let client = offline_client().await;
    let client = client.client();
    let refusals = [
        (
            client.live(ScalarAsGroups, Lifetime::Kept).await.err(),
            "scalar aggregate: use `Scalar`, there is no group to key on",
        ),
        (
            client.live(GroupedScalar, Lifetime::Kept).await.err(),
            "grouped aggregate: use `Groups`, one scalar cannot carry a keyed result",
        ),
        (
            client.live(UngroupedRows, Lifetime::Kept).await.err(),
            "not a grouped statistic: `Groups` needs a plain-column GROUP BY projected in full beside exactly one aggregate",
        ),
        (
            client.live(BoxedGroupedRows, Lifetime::Kept).await.err(),
            "grouped statistic: use `Groups`, the replica cannot answer a global statistic as rows",
        ),
        (
            client.live(ScalarComputedRows, Lifetime::Kept).await.err(),
            "scalar aggregate: use `Scalar`, an answer row cannot carry it",
        ),
        (
            client.live(GroupedComputedRows, Lifetime::Kept).await.err(),
            "grouped statistic: use `Groups`, the keyed map is its shape",
        ),
    ];
    for (error, expected) in refusals {
        assert!(
            matches!(&error, Some(ClientError::Session(detail)) if detail == expected),
            "{error:?}"
        );
    }
    assert_eq!(client.declarations().await.expect("declarations"), []);
}

#[tokio::test]
async fn insert_live_constraint_failure_preserves_the_row_and_declarations() {
    let client = offline_client().await;
    let client = client.client();
    let (original, handle) = client
        .insert_live(
            NewOrder {
                id: 8,
                price: 2.0,
                quantity: 3,
                status: "original".to_owned(),
            },
            |row: &Order| OrderById { id: row.id },
            connetto_client::Lifetime::Kept,
        )
        .await
        .expect("insert original");
    let declarations = client.declarations().await.expect("declarations");
    let error = client
        .insert_live(
            NewOrder {
                id: 8,
                price: 9.0,
                quantity: 9,
                status: "duplicate".to_owned(),
            },
            |row: &Order| OrderById { id: row.id },
            connetto_client::Lifetime::Kept,
        )
        .await
        .err()
        .expect("duplicate primary key");
    assert!(
        matches!(&error, connetto_client::ClientError::Session(detail) if detail.contains("UNIQUE constraint failed")),
        "{error:?}"
    );
    let rows = client
        .with_conn(|connection| orders::table.load::<Order>(connection.conn()))
        .await
        .expect("unlocked")
        .expect("read orders");
    assert_eq!(rows, [original]);
    assert_eq!(handle.rows(), rows);
    assert_eq!(
        client.declarations().await.expect("declarations"),
        declarations
    );
}

#[tokio::test]
async fn insert_live_keeps_the_insert_when_its_spec_is_refused() {
    let client = offline_client().await;
    let client = client.client();
    let error = client
        .insert_live(
            NewOrder {
                id: 10,
                price: 4.0,
                quantity: 2,
                status: "inserted".to_owned(),
            },
            |_: &Order| ScalarComputedRows,
            connetto_client::Lifetime::Kept,
        )
        .await
        .err()
        .expect("aggregate cannot be computed rows");
    assert!(matches!(error, connetto_client::ClientError::Session(_)));
    let rows = client
        .with_conn(|connection| orders::table.load::<Order>(connection.conn()))
        .await
        .expect("unlocked")
        .expect("read inserted row");
    assert_eq!(
        rows,
        vec![Order {
            id: 10,
            price: 4.0,
            quantity: 2,
            status: "inserted".to_owned(),
        }]
    );
    assert_eq!(client.declarations().await.expect("declarations"), []);
}

super::support::live_spec!(
    StatusCounts,
    (String, i64),
    connetto_client::LiveGroups<String, i64>,
    connetto_client::Groups::new(
        orders::table
            .group_by(orders::status)
            .select((orders::status, diesel::dsl::count_star()))
    )
);

super::support::live_spec!(
    OrderIds,
    i64,
    connetto_client::LiveRows<i64>,
    connetto_client::Rows::new(orders::table.select(orders::id))
);

#[tokio::test]
async fn releasing_computed_declarations_retires_handles_without_retiring_the_outbox() {
    use connetto_client::{Lifetime, LiveHandle};
    use connetto_core::messages::{DurableCause, Retirement};

    async fn released(handle: &mut impl LiveHandle) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while handle.retirement() != Some(Retirement::Retired(DurableCause::Released)) {
                let _ = handle.changed().await;
            }
        })
        .await
        .expect("declaration retirement");
    }

    let client = offline_client().await;
    let client = client.client();
    let mut groups = client
        .live(StatusCounts, Lifetime::Kept)
        .await
        .expect("status counts");
    let mut rows = client
        .live(OrderIds, Lifetime::Kept)
        .await
        .expect("order ids");
    let unsynced = client.unsynced_live().await.expect("outbox");
    assert_eq!(groups.retirement(), None);
    assert_eq!(rows.retirement(), None);
    assert_eq!(unsynced.retirement(), None);

    client.release(&StatusCounts).await.expect("release counts");
    released(&mut groups).await;
    assert_eq!(rows.retirement(), None);
    assert_eq!(unsynced.retirement(), None);

    client.release(&OrderIds).await.expect("release ids");
    released(&mut rows).await;
    assert_eq!(unsynced.retirement(), None);
    assert_eq!(client.declarations().await.expect("declarations"), []);
}

#[derive(serde::Serialize, serde::Deserialize)]
struct OrderById {
    id: i64,
}

impl connetto_client::LiveSpec for OrderById {
    const NAME: &'static str = "order_by_id";
    type Row = Order;
    type Handle = connetto_client::LiveQuery<Order>;

    fn query<T>(
        &self,
    ) -> impl connetto_client::Watchable<T, Self::Row, Handle = Self::Handle> + use<T>
    where
        T: connetto_core::traits::Transport + connetto_core::traits::MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        orders::table.filter(orders::id.eq(self.id))
    }
}
