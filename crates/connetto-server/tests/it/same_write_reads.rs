//! Docker-gated tests of an upload whose later op's policy reads a row an
//! earlier op of the same upload writes.
//!
//! The write question reads committed rows, so it is asked about the first op
//! alone, and Postgres row-level security judges every later op inside the
//! apply transaction, where the earlier ops are visible.

use std::collections::BTreeSet;

use connetto_core::messages::{
    BulkMessage, ControlMessage, MutationHeader, MutationPatch, MutationRejectReason,
};
use connetto_core::traits::Transport as _;
use connetto_test_harness::server_fixture::PG_SERIAL;
use connetto_test_harness::{Fixture, RowValue, insert_changeset};
use diesel_async::RunQueryDsl as _;

use super::lifecycle::{admin_pool, next_control};
use super::live_rules::{Client, Running, setup};

/// A `keep` row stands only beside the order it names, restricting the open
/// policy the fixture gives `keep`.
const KEEP_NEEDS_ITS_ORDER: [&str; 2] = [
    "ALTER TABLE keep ENABLE ROW LEVEL SECURITY",
    "CREATE POLICY keep_with_order ON keep AS RESTRICTIVE \
     USING (EXISTS (SELECT 1 FROM orders WHERE orders.id = keep.order_id))",
];

/// Upload order `order` and then a `keep` row `order` naming order `named`,
/// as the connection's first write, and answer the frame it settled with.
async fn order_then_keep(client: &mut Client, order: i64, named: i64) -> ControlMessage {
    let mut changeset = insert_changeset(
        "orders",
        &["id", "price", "quantity", "status"],
        &[0],
        vec![
            RowValue::Integer(order),
            RowValue::Real(1.0),
            RowValue::Integer(1),
            RowValue::Null,
        ],
    );
    changeset.extend(insert_changeset(
        "keep",
        &["id", "body", "order_id"],
        &[0],
        vec![
            RowValue::Integer(order),
            RowValue::Text("kept".to_owned()),
            RowValue::Integer(named),
        ],
    ));
    client
        .send_control(ControlMessage::MutationHeader(MutationHeader::new(1, 1)))
        .await
        .expect("send the mutation header");
    client
        .send_bulk(BulkMessage::MutationPatch(MutationPatch::new(
            1,
            zstd::encode_all(changeset.as_slice(), 3).expect("compress"),
        )))
        .await
        .expect("send the mutation patch");
    next_control(client).await
}

/// One row id, as the administrator reads it.
#[derive(diesel::QueryableByName)]
struct RowId {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    id: i64,
}

/// The ids of every row of `table`, read as the fixture's administrator.
async fn ids(fixture: &Fixture, table: &str) -> BTreeSet<i64> {
    let pool = admin_pool(fixture).await;
    let mut connection = pool.get().await.expect("admin connection");
    diesel::sql_query(format!("SELECT id::BIGINT AS id FROM {table}"))
        .load::<RowId>(&mut *connection)
        .await
        .expect("read the ids")
        .into_iter()
        .map(|row| row.id)
        .collect()
}

/// A row whose policy reads the row an earlier op of its upload inserts
/// lands, and one whose policy finds no such row refuses the whole upload.
#[tokio::test]
async fn a_row_whose_policy_reads_an_earlier_op_of_its_upload_lands() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    for statement in KEEP_NEEDS_ITS_ORDER {
        fixture.exec(statement).await;
    }
    let server = Running::start(&fixture, None, false).await;

    let mut paired = server.connect_signed_in("order-then-keep").await;
    let settled = order_then_keep(&mut paired, 7, 7).await;
    assert!(
        matches!(settled, ControlMessage::MutationApplied(_)),
        "the keep row sees the order its upload inserted first: {settled:?}",
    );
    assert!(ids(&fixture, "orders").await.contains(&7));
    assert!(ids(&fixture, "keep").await.contains(&7));

    let mut unpaired = server.connect_signed_in("keep-without-its-order").await;
    let ControlMessage::MutationReject(reject) = order_then_keep(&mut unpaired, 8, 9).await else {
        panic!("the keep row naming no order was not refused");
    };
    assert_eq!(reject.reason, MutationRejectReason::Unauthorized);
    assert!(!ids(&fixture, "orders").await.contains(&8));
    assert!(!ids(&fixture, "keep").await.contains(&8));
    drop((paired, unpaired));
    server.stop().await;
}
