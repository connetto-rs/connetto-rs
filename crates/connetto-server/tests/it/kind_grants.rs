//! Docker-gated tests of the commands a caller's kind lacks (R108 slice 5).
//!
//! Every caller acts as its kind's role, and the deployment grants each kind
//! its own table and column privileges. A subscription or a write the kind's
//! privileges do not cover is refused up front with a reason naming the table
//! and the kind, while a table no kind may read keeps the fixed refusal that
//! discloses nothing. A `REVOKE` the marker row carries ends that kind's live
//! subscriptions on the table and leaves every other kind serving.

use std::collections::{BTreeMap, BTreeSet};

use connetto_core::CallerKind;
use connetto_core::messages::{
    BulkMessage, ControlMessage, MutationHeader, MutationPatch, MutationRejectReason,
    SUBSCRIPTION_REFUSED, Subscribe, SubscriptionNotGranted, SubscriptionShape, SubscriptionSpec,
};
use connetto_core::traits::{IncomingFrame, Transport as _};
use connetto_test_harness::server_fixture::{PG_DDL, PG_SERIAL, exec, reset_fixture};
use connetto_test_harness::{
    FIXTURE_READER, FIXTURE_ROLES, Fixture, RowValue, insert_changeset, provision_cap_policies,
};
use diesel_async::RunQueryDsl as _;
use sqlite_diff_rs::{ParsedDiffSet, PatchsetOp, SimpleTable, Value};

use super::catalog_reads::patchset_insert;
use super::failure_arms::patch_ops;
use super::lifecycle::{admin_pool, next_control};
use super::live_rules::{
    Client, KEEP_DDL, Running, next_live_bytes, next_live_patch, next_live_payload, policies,
    replacement, setup, snapshot, snapshot_patches, subscribe,
};

/// Leave `anon` reading `orders` and nothing on `keep`, while `authenticated`
/// keeps every privilege the fixture grants.
const ANON_READS_ORDERS_ONLY: [&str; 2] = [
    "REVOKE INSERT, UPDATE, DELETE ON orders FROM anon",
    "REVOKE ALL ON keep FROM anon",
];

/// Subscribe with `query` as written, declared as `shape`.
async fn subscribe_to(
    client: &mut Client,
    subscription: &str,
    query: &str,
    shape: SubscriptionShape,
) {
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: subscription.to_owned(),
            spec: SubscriptionSpec::new(query).with_shape(shape),
        }))
        .await
        .expect("subscribe");
}

/// The refusal naming `table` and `kind` for `subscription`.
fn not_granted(subscription: &str, table: &str, kind: CallerKind) -> ControlMessage {
    ControlMessage::SubscriptionNotGranted(SubscriptionNotGranted {
        sub_id: subscription.to_owned(),
        table: table.to_owned(),
        kind,
    })
}

/// Insert order `id` with `status` as the connection's first write and answer
/// the frame the server settled it with.
async fn insert_order(client: &mut Client, id: i64, status: Option<&str>) -> ControlMessage {
    let changeset = insert_changeset(
        "orders",
        &["id", "price", "quantity", "status"],
        &[0],
        vec![
            RowValue::Integer(id),
            RowValue::Real(1.0),
            RowValue::Integer(1),
            status.map_or(RowValue::Null, |status| RowValue::Text(status.to_owned())),
        ],
    );
    write_first(client, &changeset).await
}

/// Send `diffset` as the connection's first write and answer the frame the
/// server settled it with.
async fn write_first(client: &mut Client, diffset: &[u8]) -> ControlMessage {
    client
        .send_control(ControlMessage::MutationHeader(MutationHeader::new(1, 1)))
        .await
        .expect("send the mutation header");
    client
        .send_bulk(BulkMessage::MutationPatch(MutationPatch::new(
            1,
            zstd::encode_all(diffset, 3).expect("compress"),
        )))
        .await
        .expect("send the mutation patch");
    next_control(client).await
}

/// One order id, as the administrator reads it.
#[derive(diesel::QueryableByName)]
struct OrderId {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    id: i64,
}

/// The ids of every order, read as the fixture's administrator.
async fn order_ids(fixture: &Fixture) -> BTreeSet<i64> {
    let pool = admin_pool(fixture).await;
    let mut connection = pool.get().await.expect("admin connection");
    diesel::sql_query("SELECT id::BIGINT AS id FROM orders")
        .load::<OrderId>(&mut *connection)
        .await
        .expect("read orders")
        .into_iter()
        .map(|row| row.id)
        .collect()
}

/// One order's status, as the administrator reads it.
#[derive(diesel::QueryableByName)]
struct OrderStatus {
    #[diesel(sql_type = diesel::sql_types::Nullable<diesel::sql_types::Text>)]
    status: Option<String>,
}

/// The status of order `id`, read as the fixture's administrator, or `None`
/// when no such order exists.
async fn order_status(fixture: &Fixture, id: i64) -> Option<Option<String>> {
    let pool = admin_pool(fixture).await;
    let mut connection = pool.get().await.expect("admin connection");
    diesel::sql_query("SELECT status FROM orders WHERE id = $1")
        .bind::<diesel::sql_types::BigInt, _>(id)
        .load::<OrderStatus>(&mut *connection)
        .await
        .expect("read the order")
        .pop()
        .map(|row| row.status)
}

#[tokio::test]
async fn a_kind_is_refused_a_subscription_to_a_table_it_cannot_read() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    for statement in ANON_READS_ORDERS_ONLY {
        fixture.exec(statement).await;
    }
    let server = Running::start(&fixture, None, false).await;

    let mut anonymous = server.connect_anonymous("anonymous-reader").await;
    subscribe(&mut anonymous, "keep", "keep").await;
    assert_eq!(
        next_control(&mut anonymous).await,
        not_granted("keep", "keep", CallerKind::Anon),
    );
    subscribe(&mut anonymous, "orders", "orders").await;
    assert_eq!(
        snapshot(&mut anonymous, "orders").await.0,
        BTreeSet::from([1, 2]),
        "the kind still reads the table it is granted",
    );

    let mut signed_in = server.connect_signed_in("signed-in-reader").await;
    subscribe(&mut signed_in, "keep", "keep").await;
    assert_eq!(
        snapshot(&mut signed_in, "keep").await.0,
        BTreeSet::from([1]),
        "another kind holding the grant reads the same table",
    );
    drop((anonymous, signed_in));
    server.stop().await;
}

/// A caller with no login follows every live change to a row a policy shows
/// everybody, as its snapshot does.
#[tokio::test]
async fn a_caller_with_no_login_follows_a_policy_showing_everybody() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = Running::start(&fixture, None, false).await;

    let mut anonymous = server.connect_anonymous("public-reader").await;
    subscribe(&mut anonymous, "orders", "orders").await;
    assert_eq!(
        snapshot(&mut anonymous, "orders").await.0,
        BTreeSet::from([1, 2]),
    );
    for (statement, expected) in [
        (
            "INSERT INTO orders VALUES (3, 4.5, 3, 'new')",
            "insert orders 3",
        ),
        (
            "UPDATE orders SET status = 'changed' WHERE id = 3",
            "update orders 3",
        ),
        (
            "UPDATE orders SET quantity = 0 WHERE id = 3",
            "delete orders 3",
        ),
        ("DELETE FROM orders WHERE id = 2", "delete orders 2"),
    ] {
        fixture.exec(statement).await;
        assert_eq!(
            patch_ops(&next_live_payload(&mut anonymous, "orders").await),
            vec![expected.to_owned()],
            "{statement}",
        );
    }
    drop(anonymous);
    server.stop().await;
}

#[tokio::test]
async fn a_kind_is_refused_a_write_it_cannot_make_before_the_database() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    for statement in ANON_READS_ORDERS_ONLY {
        fixture.exec(statement).await;
    }
    let server = Running::start(&fixture, None, false).await;

    let mut anonymous = server.connect_anonymous("anonymous-writer").await;
    let ControlMessage::MutationReject(reject) =
        insert_order(&mut anonymous, 100, Some("written")).await
    else {
        panic!("the anonymous write was not refused");
    };
    assert_eq!(
        reject.reason,
        MutationRejectReason::NotGranted {
            table: "orders".to_owned(),
            kind: CallerKind::Anon,
        },
    );
    assert!(!order_ids(&fixture).await.contains(&100));

    let mut signed_in = server.connect_signed_in("signed-in-writer").await;
    assert!(matches!(
        insert_order(&mut signed_in, 101, Some("written")).await,
        ControlMessage::MutationApplied(_)
    ));
    assert!(order_ids(&fixture).await.contains(&101));
    drop((anonymous, signed_in));
    server.stop().await;
}

/// A write to a table no kind may read is refused as plain `Unauthorized`,
/// which names neither the table nor the kind.
#[tokio::test]
async fn a_write_to_a_table_no_kind_may_read_keeps_the_plain_refusal() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    fixture
        .exec("REVOKE ALL ON orders FROM anon, authenticated, bot_installation, bot, delegated")
        .await;
    let server = Running::start(&fixture, None, false).await;

    let mut anonymous = server.connect_anonymous("hidden-writer").await;
    let ControlMessage::MutationReject(reject) =
        insert_order(&mut anonymous, 100, Some("written")).await
    else {
        panic!("the write to a hidden table was not refused");
    };
    assert_eq!(reject.reason, MutationRejectReason::Unauthorized);
    assert!(!order_ids(&fixture).await.contains(&100));
    drop(anonymous);
    server.stop().await;
}

/// An insert's `NULL` in a column the kind holds no `INSERT` on is left out,
/// so the row lands with the column's default, while another value there is
/// refused, since the row would not store it.
#[tokio::test]
async fn a_null_in_a_column_the_kind_may_not_insert_is_left_to_its_default() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    for statement in [
        "REVOKE INSERT ON orders FROM authenticated",
        "GRANT INSERT (id, price, quantity) ON orders TO authenticated",
    ] {
        fixture.exec(statement).await;
    }
    let server = Running::start(&fixture, None, false).await;

    let mut leaving = server.connect_signed_in("leaves-status-out").await;
    let settled = insert_order(&mut leaving, 102, None).await;
    assert!(
        matches!(settled, ControlMessage::MutationApplied(_)),
        "the insert assigns only granted columns: {settled:?}",
    );
    assert_eq!(order_status(&fixture, 102).await, Some(None));

    let mut assigning = server.connect_signed_in("assigns-status").await;
    let ControlMessage::MutationReject(reject) =
        insert_order(&mut assigning, 103, Some("written")).await
    else {
        panic!("the insert assigning status was not refused");
    };
    assert_eq!(
        reject.reason,
        MutationRejectReason::NotGranted {
            table: "orders".to_owned(),
            kind: CallerKind::Authenticated,
        },
    );
    assert_eq!(order_status(&fixture, 103).await, None);
    drop((leaving, assigning));
    server.stop().await;
}

/// An insert carrying a `NOT NULL` column's default in a column the kind may
/// not `INSERT` lands, and one carrying another value is refused whole.
#[tokio::test]
async fn an_ungranted_not_null_insert_column_must_match_its_default() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    for statement in [
        "UPDATE orders SET status = 'default' WHERE status IS NULL",
        "ALTER TABLE orders ALTER COLUMN status SET DEFAULT 'default'",
        "ALTER TABLE orders ALTER COLUMN status SET NOT NULL",
        "REVOKE INSERT ON orders FROM authenticated",
        "GRANT INSERT (id, price, quantity) ON orders TO authenticated",
    ] {
        fixture.exec(statement).await;
    }
    let schema = format!("{PG_DDL}\n{KEEP_DDL}")
        .replace("status TEXT", "status TEXT NOT NULL DEFAULT 'default'");
    let policies = policies(false);
    let documents =
        connetto_translate::Documents::new(&schema, &policies, FIXTURE_ROLES, FIXTURE_READER);
    let server = Running::start_serving(&fixture, None, documents, &["orders", "keep"]).await;

    let mut watching = server.connect_anonymous("watching-default").await;
    subscribe(&mut watching, "orders", "orders").await;
    snapshot(&mut watching, "orders").await;
    let mut matching = server.connect_signed_in("matching-default").await;
    let settled = insert_order(&mut matching, 104, Some("default")).await;
    assert!(
        matches!(settled, ControlMessage::MutationApplied(_)),
        "the omitted value matches its default {settled:?}",
    );
    assert_eq!(
        order_status(&fixture, 104).await,
        Some(Some("default".to_owned())),
    );

    // The stream delivers the row once the drift guard judged its table.
    assert_eq!(
        next_live_patch(&mut watching, "orders").await,
        BTreeSet::from([104]),
    );

    let mut differing = server.connect_signed_in("differing-default").await;
    let changeset = insert_order(&mut differing, 105, Some("written")).await;
    let mut patching = server.connect_signed_in("patching-default").await;
    let columns = ["id", "price", "quantity", "status"].map(|name| (name, ""));
    let patchset = patchset_insert(
        SimpleTable::new("orders", &columns, &[0]),
        vec![
            Value::Integer(108),
            Value::Real(1.0),
            Value::Integer(1),
            Value::Text("written".to_owned()),
        ],
    );
    let patchset = write_first(&mut patching, &patchset).await;
    for (id, settled) in [(105, changeset), (108, patchset)] {
        let ControlMessage::MutationReject(reject) = settled else {
            panic!("the differing value of {id} was not refused");
        };
        assert_eq!(
            reject.reason,
            MutationRejectReason::NotGranted {
                table: "orders".to_owned(),
                kind: CallerKind::Authenticated,
            },
        );
        assert_eq!(order_status(&fixture, id).await, None);
    }
    drop((watching, matching, differing, patching));
    server.stop().await;
}

/// An insert carrying no value of its declared type in a column the kind may
/// not `INSERT` is refused naming that column, and stores no row.
#[tokio::test]
async fn a_malformed_value_in_an_ungranted_insert_column_is_refused() {
    const TAGGED_DDL: &str = "CREATE TABLE tagged (id INT PRIMARY KEY, tag UUID);";
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let schema = format!("{PG_DDL}\n{TAGGED_DDL}");
    let roles = format!(
        "{FIXTURE_ROLES}\nREVOKE INSERT ON tagged FROM authenticated;\n\
         GRANT INSERT (id) ON tagged TO authenticated;"
    );
    let pool = admin_pool(&fixture).await;
    reset_fixture(&pool, &fixture).await;
    for statement in [
        "DROP TABLE IF EXISTS tagged CASCADE",
        TAGGED_DDL,
        "GRANT SELECT, INSERT, UPDATE, DELETE ON tagged TO app_reader",
    ] {
        exec(&pool, statement).await;
    }
    fixture.setup_roles(&roles).await;
    provision_cap_policies(&pool, &schema, "").await;
    fixture.start_replication(&["orders", "tagged"]).await;
    fixture.provision_auth_tables().await;
    let documents = connetto_translate::Documents::new(&schema, "", &roles, FIXTURE_READER);
    let server = Running::start_serving(&fixture, None, documents, &["tagged"]).await;

    let mut client = server.connect_signed_in("malformed-tag").await;
    let changeset = insert_changeset(
        "tagged",
        &["id", "tag"],
        &[0],
        vec![RowValue::Integer(1), RowValue::Blob(vec![1, 2])],
    );
    let ControlMessage::MutationReject(reject) = write_first(&mut client, &changeset).await else {
        panic!("the malformed value was not refused");
    };
    let (MutationRejectReason::Constraint { detail } | MutationRejectReason::Other { detail }) =
        reject.reason
    else {
        panic!("the refusal carries no detail");
    };
    assert!(
        detail.contains("column `tag` expects 16-byte BLOB"),
        "{detail}"
    );
    let stored = diesel::sql_query("SELECT id::BIGINT AS id FROM tagged")
        .load::<OrderId>(&mut *pool.get().await.expect("admin connection"))
        .await
        .expect("read the rows");
    assert!(stored.is_empty(), "no row is stored");
    drop(client);
    server.stop().await;
}

/// A column the kind may neither `INSERT` nor `SELECT` is left out and not
/// compared, so the row lands with the column's default.
#[tokio::test]
async fn an_ungranted_insert_column_the_kind_cannot_read_is_not_compared() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    for statement in [
        "REVOKE INSERT, SELECT ON orders FROM authenticated",
        "GRANT INSERT (id, price, quantity), SELECT (id, price, quantity) ON orders TO authenticated",
    ] {
        fixture.exec(statement).await;
    }
    let server = Running::start(&fixture, None, false).await;

    let mut client = server.connect_signed_in("unreadable-default").await;
    let settled = insert_order(&mut client, 106, Some("written")).await;
    assert!(
        matches!(settled, ControlMessage::MutationApplied(_)),
        "an unreadable omitted column does not prevent insertion {settled:?}",
    );
    assert_eq!(order_status(&fixture, 106).await, Some(None));
    drop(client);
    server.stop().await;
}

/// A row the caller cannot see after writing it is not compared, so it
/// lands with the column's default.
#[tokio::test]
async fn an_ungranted_insert_column_in_an_invisible_row_is_not_compared() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    for statement in [
        "REVOKE INSERT ON orders FROM authenticated",
        "GRANT INSERT (id, price, quantity) ON orders TO authenticated",
        "ALTER POLICY orders_live ON orders USING (false) WITH CHECK (true)",
    ] {
        fixture.exec(statement).await;
    }
    let server = Running::start(&fixture, None, false).await;

    let mut client = server.connect_signed_in("invisible-default").await;
    let settled = insert_order(&mut client, 107, Some("written")).await;
    assert!(
        matches!(settled, ControlMessage::MutationApplied(_)),
        "an invisible inserted row needs no comparison {settled:?}",
    );
    assert_eq!(order_status(&fixture, 107).await, Some(None));
    drop(client);
    server.stop().await;
}

#[tokio::test]
async fn a_column_the_kind_cannot_read_refuses_a_query_naming_it() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    for statement in [
        "REVOKE ALL ON orders FROM anon",
        "GRANT SELECT (id, quantity) ON orders TO anon",
    ] {
        fixture.exec(statement).await;
    }
    let server = Running::start(&fixture, None, false).await;

    let mut anonymous = server.connect_anonymous("column-reader").await;
    subscribe_to(
        &mut anonymous,
        "every-column",
        "SELECT * FROM orders",
        SubscriptionShape::Rows,
    )
    .await;
    assert_eq!(
        next_control(&mut anonymous).await,
        not_granted("every-column", "orders", CallerKind::Anon),
    );
    drop(anonymous);
    server.stop().await;
}

#[tokio::test]
async fn a_table_no_kind_may_read_keeps_the_fixed_refusal() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    fixture
        .exec("REVOKE ALL ON keep FROM anon, authenticated, bot_installation, bot, delegated")
        .await;
    let server = Running::start(&fixture, None, false).await;

    let mut anonymous = server.connect_anonymous("hidden-table").await;
    subscribe(&mut anonymous, "keep", "keep").await;
    let ControlMessage::NonFatalError(refusal) = next_control(&mut anonymous).await else {
        panic!("a table no kind reads answers the fixed refusal");
    };
    assert_eq!(refusal.related_to.as_deref(), Some("keep"));
    assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);
    drop(anonymous);
    server.stop().await;
}

#[tokio::test]
async fn a_revoke_at_the_marker_ends_only_that_kinds_subscriptions() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = Running::start(&fixture, None, false).await;

    let mut anonymous = server.connect_anonymous("revoked-reader").await;
    subscribe(&mut anonymous, "keep", "keep").await;
    assert_eq!(
        snapshot(&mut anonymous, "keep").await.0,
        BTreeSet::from([1])
    );
    let mut signed_in = server.connect_signed_in("kept-reader").await;
    subscribe(&mut signed_in, "keep", "keep").await;
    assert_eq!(
        snapshot(&mut signed_in, "keep").await.0,
        BTreeSet::from([1])
    );

    fixture
        .exec(
            "BEGIN; REVOKE SELECT ON keep FROM anon; \
             SELECT public.connetto_mark_policy_changes(); COMMIT;",
        )
        .await;
    assert_eq!(
        next_control(&mut anonymous).await,
        not_granted("keep", "keep", CallerKind::Anon),
    );
    assert_eq!(
        replacement(&mut signed_in, "keep").await,
        BTreeSet::from([1]),
        "the kind keeping its grant reads the table again under the new rules",
    );
    fixture
        .exec("INSERT INTO keep VALUES (2, 'after the revoke')")
        .await;
    assert_eq!(
        next_live_patch(&mut signed_in, "keep").await,
        BTreeSet::from([2]),
    );
    drop((anonymous, signed_in));
    server.stop().await;
}

/// A `REVOKE` the marker row carries ends that kind's live aggregate on the
/// table with the refusal naming the table and the kind. The caller is signed
/// in, since an aggregate over a row-secured table reads as its viewer and an
/// anonymous caller has none.
#[tokio::test]
async fn a_revoke_at_the_marker_ends_that_kinds_aggregate() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = Running::start(&fixture, None, false).await;

    let mut signed_in = server.connect_signed_in("revoked-counter").await;
    subscribe_to(
        &mut signed_in,
        "count",
        "SELECT COUNT(*) FROM keep",
        SubscriptionShape::Scalar,
    )
    .await;
    let columns = next_control(&mut signed_in).await;
    assert!(
        matches!(columns, ControlMessage::AggregateColumns(_)),
        "the aggregate opens with its columns: {columns:?}",
    );
    let answer = next_control(&mut signed_in).await;
    assert!(
        matches!(&answer, ControlMessage::AggregateUpdate(update) if update.sub_id == "count"),
        "the aggregate answers: {answer:?}",
    );

    fixture
        .exec(
            "BEGIN; REVOKE SELECT ON keep FROM authenticated; \
             SELECT public.connetto_mark_policy_changes(); COMMIT;",
        )
        .await;
    let refusal = loop {
        match next_control(&mut signed_in).await {
            ControlMessage::FullResyncRequired(resync) if resync.sub_id == "count" => {}
            ControlMessage::AggregateUpdate(update) if update.sub_id == "count" => {}
            other => break other,
        }
    };
    assert_eq!(
        refusal,
        not_granted("count", "keep", CallerKind::Authenticated)
    );
    drop(signed_in);
    server.stop().await;
}

const SIGNED_IN_READS_KEY_AND_QUANTITY: [&str; 2] = [
    "REVOKE ALL ON orders FROM authenticated",
    "GRANT SELECT (id, quantity) ON orders TO authenticated",
];

/// Run `statements` on the live database and start a server whose roles
/// document, which every kind's client copy is translated from, ends with
/// them too.
async fn start_granting(fixture: &Fixture, statements: &[&str]) -> Running {
    for statement in statements {
        fixture.exec(statement).await;
    }
    let roles = format!("{FIXTURE_ROLES}\n{};", statements.join(";\n"));
    Running::start_with_roles(fixture, &roles).await
}

/// One cell of a patch, [`None`] for a column an update leaves undefined.
type Cell = Option<Value<String, Vec<u8>>>;

/// The rows `patches` insert or update, by order id, each as the cells it
/// carries in catalog order.
fn rows(patches: &[Vec<u8>]) -> BTreeMap<i64, Vec<Cell>> {
    let mut rows = BTreeMap::new();
    for patch in patches {
        let decoded = zstd::decode_all(patch.as_slice()).expect("decompress patch");
        let ParsedDiffSet::Patchset(patchset) =
            ParsedDiffSet::parse(&decoded).expect("parse patch")
        else {
            panic!("expected patchset");
        };
        for operation in patchset.iter() {
            let (key, cells): (_, Vec<Cell>) = match operation {
                PatchsetOp::Insert { values, .. } => {
                    (values.first(), values.iter().cloned().map(Some).collect())
                }
                PatchsetOp::Update { pk, entries, .. } => (
                    pk.first(),
                    entries.iter().map(|((), new)| new.clone()).collect(),
                ),
                PatchsetOp::Delete { .. } => continue,
            };
            let Some(Value::Integer(id)) = key else {
                panic!("unexpected key {key:?}");
            };
            rows.insert(*id, cells);
        }
    }
    rows
}

/// Order `id` as a kind reading only its key and quantity receives it.
fn key_and_quantity(id: i64, quantity: i64) -> Vec<Cell> {
    vec![
        Some(Value::Integer(id)),
        Some(Value::Null),
        Some(Value::Integer(quantity)),
        Some(Value::Null),
    ]
}

/// The next live patch of each of `subscriptions`, in any order.
async fn live_patches(client: &mut Client, subscriptions: &[&str]) -> BTreeMap<String, Vec<u8>> {
    let mut patches = BTreeMap::new();
    while patches.len() < subscriptions.len() {
        let (subscription, patch) = next_live_bytes(client).await;
        assert!(
            subscriptions.contains(&subscription.as_str()),
            "a live patch for {subscription}",
        );
        patches.insert(subscription, patch);
    }
    patches
}

/// A kind whose client copy shows only some columns of a table receives
/// those columns and `NULL` for the rest, whether it asked for every column
/// or for some of the ones it reads, is refused a query naming a column its
/// copy hides, and is told nothing of a change to hidden columns alone.
#[tokio::test]
async fn a_kind_reading_part_of_a_table_receives_its_columns_and_null_for_the_rest() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = start_granting(&fixture, &SIGNED_IN_READS_KEY_AND_QUANTITY).await;

    let mut signed_in = server.connect_signed_in("partial-reader").await;
    subscribe(&mut signed_in, "every-column", "orders").await;
    assert_eq!(
        rows(&snapshot_patches(&mut signed_in, "every-column").await.0),
        BTreeMap::from([(1, key_and_quantity(1, 1)), (2, key_and_quantity(2, 2))]),
    );
    subscribe_to(
        &mut signed_in,
        "some-columns",
        "SELECT id FROM orders WHERE quantity > 1",
        SubscriptionShape::Rows,
    )
    .await;
    assert_eq!(
        rows(&snapshot_patches(&mut signed_in, "some-columns").await.0),
        BTreeMap::from([(2, key_and_quantity(2, 2))]),
    );
    subscribe_to(
        &mut signed_in,
        "hidden",
        "SELECT id, status FROM orders",
        SubscriptionShape::Rows,
    )
    .await;
    assert_eq!(
        next_control(&mut signed_in).await,
        not_granted("hidden", "orders", CallerKind::Authenticated),
    );

    let both = ["every-column", "some-columns"];
    fixture
        .exec("INSERT INTO orders VALUES (3, 4.5, 3, 'new')")
        .await;
    for (subscription, patch) in live_patches(&mut signed_in, &both).await {
        assert_eq!(
            rows(&[patch]),
            BTreeMap::from([(3, key_and_quantity(3, 3))]),
            "{subscription} receives the insert",
        );
    }
    fixture
        .exec("UPDATE orders SET price = 9.0, quantity = 4 WHERE id = 2")
        .await;
    for (subscription, patch) in live_patches(&mut signed_in, &both).await {
        assert_eq!(
            rows(&[patch]),
            BTreeMap::from([(2, key_and_quantity(2, 4))]),
            "{subscription} receives the update",
        );
    }
    // The next patch each subscription receives is the visible change, so the
    // hidden one before it sent nothing.
    fixture
        .exec("UPDATE orders SET price = 7.0, status = 'hidden' WHERE id = 2")
        .await;
    fixture
        .exec("UPDATE orders SET quantity = 5 WHERE id = 2")
        .await;
    for (subscription, patch) in live_patches(&mut signed_in, &both).await {
        assert_eq!(
            rows(&[patch]),
            BTreeMap::from([(2, key_and_quantity(2, 5))]),
            "{subscription} receives only the visible update",
        );
    }
    drop(signed_in);
    server.stop().await;
}

/// A change to a column a kind's copy hides tells that kind nothing while the
/// row stays in its view, and still moves the row out of and back into view
/// when the policy reads that column.
#[tokio::test]
async fn a_hidden_column_the_policy_reads_moves_the_row_and_nothing_else() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = start_granting(
        &fixture,
        &[
            "REVOKE ALL ON orders FROM authenticated",
            "GRANT SELECT (id, status) ON orders TO authenticated",
        ],
    )
    .await;
    let keys = |patch: Vec<u8>| rows(&[patch]).into_keys().collect::<Vec<_>>();

    let mut signed_in = server.connect_signed_in("status-reader").await;
    subscribe(&mut signed_in, "orders", "orders").await;
    snapshot_patches(&mut signed_in, "orders").await;
    // The next patch is the visible change, so the hidden one before it sent
    // nothing.
    fixture
        .exec("UPDATE orders SET quantity = 5 WHERE id = 2")
        .await;
    fixture
        .exec("UPDATE orders SET status = 'after' WHERE id = 1")
        .await;
    assert_eq!(keys(next_live_bytes(&mut signed_in).await.1), [1]);

    fixture
        .exec("UPDATE orders SET quantity = 0 WHERE id = 2")
        .await;
    assert!(
        keys(next_live_bytes(&mut signed_in).await.1).is_empty(),
        "the row leaves the caller's view",
    );
    fixture
        .exec("UPDATE orders SET quantity = 4 WHERE id = 2")
        .await;
    assert_eq!(
        keys(next_live_bytes(&mut signed_in).await.1),
        [2],
        "the row comes back into the caller's view",
    );
    drop(signed_in);
    server.stop().await;
}

/// A row subscription is refused to a kind whose client copy hides a key
/// column, since its rows could not be told apart.
#[tokio::test]
async fn a_kind_whose_copy_hides_the_key_is_refused_its_rows() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = start_granting(
        &fixture,
        &[
            "REVOKE ALL ON orders FROM authenticated",
            "GRANT SELECT (quantity, status) ON orders TO authenticated",
        ],
    )
    .await;

    let mut signed_in = server.connect_signed_in("keyless-reader").await;
    subscribe(&mut signed_in, "orders", "orders").await;
    assert_eq!(
        next_control(&mut signed_in).await,
        not_granted("orders", "orders", CallerKind::Authenticated),
    );
    drop(signed_in);
    server.stop().await;
}

/// A client resuming from its cursor catches up on what it missed with only
/// the columns its copy shows.
#[tokio::test]
async fn a_catchup_sends_a_partial_reader_only_its_columns() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    setup(&fixture, false).await;
    let server = start_granting(&fixture, &SIGNED_IN_READS_KEY_AND_QUANTITY).await;

    let mut offline = server.connect_signed_in("partial-offline").await;
    subscribe(&mut offline, "orders", "orders").await;
    let (_, cursor) = snapshot_patches(&mut offline, "orders").await;
    drop(offline);
    let mut observer = server.connect_signed_in("partial-observer").await;
    subscribe(&mut observer, "orders", "orders").await;
    snapshot_patches(&mut observer, "orders").await;
    fixture
        .exec("INSERT INTO orders VALUES (3, 4.5, 3, 'new')")
        .await;
    let (_, live) = next_live_bytes(&mut observer).await;
    assert_eq!(rows(&[live]), BTreeMap::from([(3, key_and_quantity(3, 3))]));

    let mut resumed = server
        .connect_signed_in_from("partial-offline", cursor)
        .await;
    subscribe(&mut resumed, "orders", "orders").await;
    let mut caught_up = Vec::new();
    loop {
        match resumed
            .recv()
            .await
            .expect("receive")
            .expect("open transport")
        {
            IncomingFrame::Bulk(BulkMessage::LivePatch(patch)) => {
                caught_up.push(patch.patchset_zstd);
            }
            IncomingFrame::Control(ControlMessage::SnapshotEnd(end)) => {
                assert_eq!(end.sub_id, "orders");
                break;
            }
            IncomingFrame::Control(ControlMessage::RevocationUpdate(_)) => {}
            other => panic!("unexpected catchup frame {other:?}"),
        }
    }
    assert_eq!(
        rows(&caught_up),
        BTreeMap::from([(3, key_and_quantity(3, 3))])
    );
    drop((resumed, observer));
    server.stop().await;
}
