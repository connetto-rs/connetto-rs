//! R40: a synced table carrying a row-level-security policy, on the production
//! sync path rather than in a hand-built fixture.
//!
//! `crates/connetto-client/tests/rls_name_mapping.rs` is the sibling of this
//! file and stays the regression guard on the mechanism: it builds the split by
//! hand, pins the silent loss, and proves `ParsedDiffSet::rename_tables` in
//! isolation. This file drives the same split through
//! [`ConnettoConnection`], so what is asserted is what an application sees.
//!
//! The failure being prevented is silent. `sqlite3changeset_apply` resolves a
//! policy view through `PRAGMA table_xinfo`, synthesizes an implicit rowid key
//! because a view declares no primary key, passes its shape checks, and then
//! fails every row as a per-row `Constraint` conflict, which the client's
//! `server_wins` policy maps to Omit. Apply reports success and delivers
//! nothing. So every assertion here counts rows rather than trusting a
//! returned `Ok`, and each test names both what must be there and what must
//! not, since "applied nothing" and "applied everything" are otherwise
//! indistinguishable.

use connetto_client::{ClientBuilder, ClientError, ClientEvent, ConnettoConnection, SyncSchema};
use connetto_core::Cursor;
use connetto_core::auth::{CapabilityKey, CapabilitySubject};
use connetto_core::messages::{
    BulkMessage, ControlMessage, FullResyncReason, FullResyncRequired, HandshakeAck, MutationPatch,
    SnapshotBegin, SnapshotEnd, SnapshotPatch,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_server::{LoopbackTransport, loopback};
use diesel::prelude::*;
use pg2sqlite::prelude::{
    Pg2Sqlite, Pg2SqliteOptions, SessionVariableMapping, UuidRepresentation, WrapperKind,
};
use sqlite_diff_rs::{DiffOps, Insert, ParsedDiffSet, PatchSet, SimpleTable, Value};

/// The Postgres source document, shaped like the demo's: one policy-bearing
/// table whose policy names the caller.
const PG_DDL: &str = "-- connetto:major 1
CREATE TABLE orders (
    id BIGINT PRIMARY KEY,
    owner_id UUID NOT NULL,
    quantity BIGINT NOT NULL
);

ALTER TABLE orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY orders_p ON orders
    FOR ALL
    USING (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid);
";

/// Alice may read every order but may insert only her own.
const SHARED_READ_DDL: &str = "-- connetto:major 1
CREATE TABLE orders (
    id BIGINT PRIMARY KEY,
    owner_id UUID NOT NULL,
    quantity BIGINT NOT NULL
);

ALTER TABLE orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY orders_select ON orders
    FOR SELECT
    USING (true);

CREATE POLICY orders_insert ON orders
    FOR INSERT
    WITH CHECK (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid);
";

/// Alice reads through an ownership row but only Bob may create the order.
const NESTED_OWNERSHIP_DDL: &str = "-- connetto:major 1
CREATE TABLE order_ownership (
    order_id BIGINT PRIMARY KEY,
    reader_id UUID NOT NULL,
    writer_id UUID NOT NULL
);

INSERT INTO order_ownership (order_id, reader_id, writer_id)
VALUES (1, 'f7d8be13-2a72-5104-bd02-7a5964737a91'::uuid, '515e93c6-3782-59db-96be-ad5b8cf872a5'::uuid);

CREATE TABLE orders (
    id BIGINT PRIMARY KEY,
    owner_id UUID NOT NULL,
    quantity BIGINT NOT NULL
);

ALTER TABLE orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY orders_select ON orders
    FOR SELECT
    USING (
        EXISTS (
            SELECT 1
            FROM order_ownership AS ownership
            WHERE ownership.order_id = orders.id
              AND ownership.reader_id = NULLIF(current_setting('app.user_id', true), '')::uuid
        )
    );

CREATE POLICY orders_insert ON orders
    FOR INSERT
    WITH CHECK (
        EXISTS (
            SELECT 1
            FROM order_ownership AS ownership
            WHERE ownership.order_id = orders.id
              AND ownership.writer_id = NULLIF(current_setting('app.user_id', true), '')::uuid
        )
    );
";

/// Every insert into `orders` appends to `order_log` through a translated
/// `AFTER INSERT` trigger.
const ORDER_LOG_DDL: &str = "-- connetto:major 1
CREATE TABLE orders (
    id BIGINT PRIMARY KEY,
    owner_id UUID NOT NULL,
    quantity BIGINT NOT NULL
);

ALTER TABLE orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY orders_p ON orders
    FOR ALL
    USING (owner_id = NULLIF(current_setting('app.user_id', true), '')::uuid);

CREATE TABLE order_log (
    order_id BIGINT PRIMARY KEY
);

CREATE FUNCTION log_order() RETURNS TRIGGER AS $$
BEGIN
    INSERT INTO order_log (order_id) VALUES (NEW.id);
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER orders_log AFTER INSERT ON orders
    FOR EACH ROW EXECUTE FUNCTION log_order();
";

/// The signed-in caller for every test here. The replica is named from the
/// identity that opened it, so this value is fixed for its whole life.
const ALICE: &str = "alice";

diesel::table! {
    /// The logical table, which the translation turned into a policy view.
    orders (id) {
        /// Order identifier, the primary key.
        id -> BigInt,
        /// Who the row belongs to.
        owner_id -> rosetta_uuid::sql_types::Uuid,
        /// How many units.
        quantity -> BigInt,
    }
}

diesel::table! {
    /// The backing table the rows physically live in, read directly so a test
    /// can tell "hidden by the policy" apart from "never arrived".
    orders_rls (id) {
        /// Order identifier, the primary key.
        id -> BigInt,
        /// Who the row belongs to.
        owner_id -> rosetta_uuid::sql_types::Uuid,
        /// How many units.
        quantity -> BigInt,
    }
}

diesel::table! {
    /// The audit trail the translation emits beside a split table. Its monitor
    /// triggers record a row that reached the backing table without becoming
    /// visible through the view, which every server patch for another owner
    /// does.
    rls_audit (id) {
        /// Audit row identifier, the primary key.
        id -> BigInt,
        /// The logical table the entry is about.
        table_name -> Text,
    }
}

diesel::table! {
    /// The rows the `orders_log` trigger appends.
    order_log (order_id) {
        /// The order the trigger saw inserted.
        order_id -> BigInt,
    }
}

fn options() -> Pg2SqliteOptions {
    Pg2SqliteOptions::default()
        .with_uuid_representation(UuidRepresentation::Blob)
        .with_deployment(
            connetto_translate::deployment::<String>(
                connetto_test_harness::FIXTURE_READER,
                connetto_core::KindRoles::defaults(),
                connetto_translate::UnsetSettings::ALWAYS_BOUND,
            )
            .expect("the deployment description builds"),
        )
        .with_session_variable(SessionVariableMapping::new(
            "app.user_id",
            connetto_core::CALLER_FUNCTION,
        ))
        .with_rls_audit_table_name("rls_audit".to_string())
        // connetto holds these functions true while it applies server-authoritative data.
        .with_rls_exemption_function(connetto_core::WRITE_EXEMPTION_FUNCTION)
        .with_delivery_function(connetto_core::DELIVERY_FUNCTION)
}

/// Emits the SQLite DDL, policy table pairs and policy views for `pg_ddl`.
fn translation_for(pg_ddl: &str) -> (String, Vec<(String, String)>, Vec<String>) {
    let statements = Pg2Sqlite::default()
        .sql(pg_ddl)
        .expect("parse the Postgres document")
        .translate_to_sql(&options())
        .expect("translate to SQLite");
    let mut ddl = statements.into_vec().join(";\n");
    ddl.push(';');

    let manifest = Pg2Sqlite::default()
        .sql(pg_ddl)
        .expect("parse the Postgres document")
        .translation_manifest(&options())
        .expect("manifest");
    let pairs: Vec<(String, String)> = manifest
        .tables
        .iter()
        .filter(|entry| entry.wrapper == WrapperKind::RlsView)
        .map(|entry| (entry.logical.clone(), entry.physical.clone()))
        .collect();
    assert_eq!(
        pairs,
        vec![("orders".to_owned(), "orders_rls".to_owned())],
        "the translation splits exactly the policy-bearing table",
    );

    let mut probe = SqliteConnection::establish(":memory:").expect("open the probe database");
    diesel::connection::SimpleConnection::batch_execute(&mut probe, &ddl)
        .expect("SQLite accepts the translated DDL");
    let views: Vec<String> = sqlite_catalog::table
        .select(sqlite_catalog::name)
        .filter(sqlite_catalog::kind.eq("view"))
        .load::<String>(&mut probe)
        .expect("list the views the translation created");

    (ddl, pairs, views)
}

fn translation() -> SyncSchema {
    schema_for(PG_DDL)
}

/// The schema the sync path tests build, translated from `pg_ddl`.
fn schema_for(pg_ddl: &str) -> SyncSchema {
    let (ddl, pairs, views) = translation_for(pg_ddl);
    SyncSchema::new(
        SchemaBundle::new(
            pg_ddl,
            "",
            connetto_core::ReplicaCopy::new(ddl, pairs, views),
            None::<&str>,
        )
        .expect("the source declares major 1"),
    )
}

diesel::table! {
    /// SQLite's own catalogue, read the way a build script reads it.
    #[sql_name = "sqlite_master"]
    sqlite_catalog (name) {
        /// The object kind: `table`, `view`, `index` or `trigger`.
        #[sql_name = "type"]
        kind -> diesel::sql_types::Text,
        /// The object name.
        name -> diesel::sql_types::Text,
    }
}

fn orders_wire_table() -> SimpleTable {
    SimpleTable::new(
        "orders",
        &[("id", ""), ("owner_id", ""), ("quantity", "")],
        &[0],
    )
}

/// A snapshot payload naming the logical Postgres table, which is what the
/// server builds from its own catalog and what the wire carries.
fn snapshot_payload(rows: &[(i64, &str, i64)]) -> Vec<u8> {
    let mut patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new();
    for &(id, owner, quantity) in rows {
        let insert = Insert::<_, String, Vec<u8>>::from(orders_wire_table())
            .set(0, Value::Integer(id))
            .expect("set id")
            .set(
                1,
                Value::Blob(
                    AsRef::<[u8; 16]>::as_ref(&connetto_test_harness::ids::user(owner)).to_vec(),
                ),
            )
            .expect("set owner_id")
            .set(2, Value::Integer(quantity))
            .expect("set quantity");
        patchset = patchset.insert(insert);
    }
    zstd::encode_all(patchset.build().as_slice(), 3).expect("compress")
}

async fn ack_handshake(server: &mut LoopbackTransport) {
    let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_)))) = server.recv().await else {
        panic!("expected a handshake");
    };
    server
        .send_control(ControlMessage::HandshakeAck(HandshakeAck {
            connection_id: "r40".to_owned(),
            session_token: "r40".to_owned(),
            resume_token: "r40".to_owned(),
            current_cursor: Cursor::new(Vec::new()),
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
}

async fn wait_subscribe(server: &mut LoopbackTransport) {
    loop {
        match server.recv().await {
            Ok(Some(IncomingFrame::Control(ControlMessage::Subscribe(_)))) => return,
            Ok(Some(_)) => {}
            _ => panic!("closed before subscribing"),
        }
    }
}

async fn send_snapshot(
    server: &mut LoopbackTransport,
    sub_id: &str,
    rows: &[(i64, &str, i64)],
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

async fn pump_to_snapshot_end(conn: &mut ConnettoConnection<LoopbackTransport>) {
    loop {
        match conn.pump_one().await.expect("pump") {
            ClientEvent::SnapshotEnd { .. } => return,
            ClientEvent::Closed => panic!("closed before the snapshot ended"),
            _ => {}
        }
    }
}

/// Alice's connection subscribed to `orders` under `sub`, against a server
/// that answers the subscription with one snapshot of `rows`.
async fn subscribed_to_snapshot(
    schema: SyncSchema,
    rows: &'static [(i64, &'static str, i64)],
) -> ConnettoConnection<LoopbackTransport> {
    let (mut server, client_end) = loopback();
    tokio::spawn(async move {
        ack_handshake(&mut server).await;
        wait_subscribe(&mut server).await;
        send_snapshot(&mut server, "sub", rows, 1).await;
        while let Ok(Some(_)) = server.recv().await {}
    });

    let mut conn = ClientBuilder::new(schema, super::support::Once::new(client_end))
        .signed_in(super::support::held(ALICE))
        .connect_driven()
        .await
        .expect("connect");
    conn.subscribe("sub", "SELECT * FROM orders")
        .await
        .expect("subscribe");
    conn
}

/// The table names a mutation frame carries, decompressed and parsed as the
/// server's write target would.
fn uploaded_tables(patch: &MutationPatch) -> Vec<String> {
    let bytes = zstd::decode_all(patch.patchset_zstd.as_slice()).expect("decompress the mutation");
    ParsedDiffSet::parse(&bytes)
        .expect("parse the mutation")
        .table_schemas()
        .iter()
        .map(|schema| schema.name().clone())
        .collect()
}

/// A server-sent row lands in the replica and the application can read it
/// through the logical name, with the policy still filtering what it shows.
///
/// The three assertions are one proof and none of them stands alone. Alice's
/// row visible proves rows arrived. Bob's row present in the backing table
/// proves the apply went underneath the policy rather than through it, which
/// is the deliberate choice: the server already decided what this client may
/// hold. Bob's row absent through the view proves the policy is real and the
/// apply did not simply bypass the split.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_row_lands_and_the_view_still_filters() {
    let mut conn = subscribed_to_snapshot(translation(), &[(1, ALICE, 5), (2, "bob", 7)]).await;
    pump_to_snapshot_end(&mut conn).await;

    let visible: Vec<i64> = orders::table
        .select(orders::id)
        .order(orders::id.asc())
        .load(conn.conn())
        .expect("read through the logical name");
    assert_eq!(
        visible,
        vec![1],
        "the application sees its own row through the logical name, and only it",
    );
    let stored: Vec<i64> = orders_rls::table
        .select(orders_rls::id)
        .order(orders_rls::id.asc())
        .load(conn.conn())
        .expect("read the backing table");
    assert_eq!(
        stored,
        vec![1, 2],
        "both server-sent rows landed physically, the policy triggers bypassed",
    );

    // The translation also emits an audit table with monitor triggers that
    // record a row landing in the backing table without being visible through
    // the view. The apply holds the exemption, under which the view shows
    // every row as it does to the table owner, so bob's row leaves no audit
    // entry. Nor is it captured, since uploading it would name a table
    // Postgres does not have.
    let audited: i64 = rls_audit::table
        .count()
        .get_result(conn.conn())
        .expect("read the audit trail");
    assert_eq!(audited, 0, "the exempt apply records no hidden row");
    assert!(
        conn.push().await.expect("push").is_none(),
        "and nothing was captured for upload, because the apply suspends capture",
    );
}

/// A readable server row is not rejudged under the local INSERT policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authoritative_shared_row_is_not_rejudged_as_a_local_insert() {
    let mut conn = subscribed_to_snapshot(schema_for(SHARED_READ_DDL), &[(2, "bob", 7)]).await;
    pump_to_snapshot_end(&mut conn).await;

    let stored: Vec<i64> = orders_rls::table
        .select(orders_rls::id)
        .load(conn.conn())
        .expect("read the backing table");
    assert_eq!(stored, vec![2], "the authoritative row must land");

    let visible: Vec<i64> = orders::table
        .select(orders::id)
        .load(conn.conn())
        .expect("read through the logical name");
    assert_eq!(visible, vec![2], "the SELECT policy admits the row");
}

/// Local writes remain subject to the INSERT policy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_insert_still_obeys_the_owner_check() {
    let schema = schema_for(SHARED_READ_DDL);
    let (mut server, client_end) = loopback();
    tokio::spawn(async move {
        ack_handshake(&mut server).await;
        while let Ok(Some(_)) = server.recv().await {}
    });

    let mut conn = ClientBuilder::new(schema, super::support::Once::new(client_end))
        .signed_in(super::support::held("alice"))
        .connect_driven()
        .await
        .expect("connect");

    let error = diesel::insert_into(orders::table)
        .values((
            orders::id.eq(2),
            orders::owner_id.eq(connetto_test_harness::ids::user("bob")),
            orders::quantity.eq(7),
        ))
        .execute(conn.conn())
        .expect_err("Alice may not create Bob's row");
    assert!(
        error.to_string().contains("row-level security policy"),
        "the policy refusal must remain explicit: {error}",
    );
    assert_eq!(
        orders_rls::table
            .count()
            .get_result::<i64>(conn.conn())
            .expect("count backing rows"),
        0,
    );
}

/// A row the server delivers fires none of the replica's translated triggers,
/// as a PostgreSQL subscriber applying with `session_replication_role =
/// replica` fires none, while a local insert still fires them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delivered_row_fires_no_translated_trigger() {
    let mut conn = subscribed_to_snapshot(schema_for(ORDER_LOG_DDL), &[(1, ALICE, 5)]).await;
    pump_to_snapshot_end(&mut conn).await;

    let visible: Vec<i64> = orders::table
        .select(orders::id)
        .load(conn.conn())
        .expect("read through the logical name");
    assert_eq!(visible, vec![1], "the delivered row must land");

    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(2),
            orders::owner_id.eq(connetto_test_harness::ids::user(ALICE)),
            orders::quantity.eq(7),
        ))
        .execute(conn.conn())
        .expect("Alice inserts her own order");

    let logged: Vec<i64> = order_log::table
        .select(order_log::order_id)
        .order(order_log::order_id.asc())
        .load(conn.conn())
        .expect("read the trigger's log");
    assert_eq!(
        logged,
        vec![2],
        "only the local insert fires the trigger, the delivered row does not",
    );
}

/// A nested ownership predicate has the same authoritative apply contract.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authoritative_row_allowed_by_nested_ownership_is_not_rejudged_as_a_local_insert() {
    let mut conn = subscribed_to_snapshot(schema_for(NESTED_OWNERSHIP_DDL), &[(1, "bob", 7)]).await;
    pump_to_snapshot_end(&mut conn).await;

    let stored: Vec<i64> = orders_rls::table
        .select(orders_rls::id)
        .load(conn.conn())
        .expect("read the backing table");
    assert_eq!(stored, vec![1], "the authoritative row must land");

    let visible: Vec<i64> = orders::table
        .select(orders::id)
        .load(conn.conn())
        .expect("read through the logical name");
    assert_eq!(visible, vec![1], "the nested SELECT policy admits the row");
}

/// The application is told the logical table changed, not the backing one.
///
/// SQLite's update hook never fires for a view, so the apply above reports
/// `orders_rls` unless the boundary maps it back. A live query registers the
/// tables its own SQL names, so the physical name would intersect nothing and
/// no live query over this table would ever refresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_changed_table_is_reported_under_its_logical_name() {
    let mut conn = subscribed_to_snapshot(translation(), &[(1, ALICE, 5)]).await;

    let mut changed: Vec<String> = Vec::new();
    loop {
        let step = conn.next_event().await.expect("step");
        changed.extend(step.changed_tables);
        if matches!(step.event, ClientEvent::SnapshotEnd { .. }) {
            break;
        }
    }
    changed.sort();
    changed.dedup();
    assert_eq!(
        changed,
        vec!["orders".to_owned()],
        "the logical name is reported, and the backing table is not reported beside it",
    );
}

diesel::table! {
    /// A table one of whose columns the anonymous kind may not read.
    coded (id) {
        /// The key.
        id -> Integer,
        /// The unique column hidden from the anonymous kind.
        code -> Nullable<Text>,
        /// A column every kind reads.
        slug -> Nullable<Text>,
    }
}

/// An upload carries the columns the source declares alone, though the replica
/// stores a marker column beside them for the role that cannot read a unique
/// key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_leaves_out_the_columns_the_translation_adds() {
    use sqlite_diff_rs::DynTable as _;
    let roles = format!(
        "{}\nREVOKE SELECT ON coded FROM anon;\nGRANT SELECT (id, slug) ON coded TO anon;",
        connetto_test_harness::FIXTURE_ROLES
    );
    let bundle = connetto_test_harness::bundle(connetto_translate::Documents::new(
        "-- connetto:major 1
CREATE TABLE coded (id INT PRIMARY KEY, code TEXT, slug TEXT, UNIQUE NULLS NOT DISTINCT (code));",
        "",
        &roles,
        connetto_test_harness::FIXTURE_READER,
    ));
    assert_eq!(
        bundle.replica().markers(),
        ["pg2sqlite_unbound:anon"],
        "the hidden unique key takes a marker"
    );
    let (mut server, client_end) = loopback();
    let uploaded = tokio::spawn(async move {
        ack_handshake(&mut server).await;
        loop {
            match server.recv().await {
                Ok(Some(IncomingFrame::Bulk(BulkMessage::MutationPatch(patch)))) => {
                    let bytes = zstd::decode_all(patch.patchset_zstd.as_slice())
                        .expect("decompress the mutation");
                    return ParsedDiffSet::parse(&bytes)
                        .expect("parse the mutation")
                        .table_schemas()
                        .iter()
                        .map(|table| (table.name().to_string(), table.number_of_columns()))
                        .collect::<Vec<_>>();
                }
                Ok(Some(_)) => {}
                _ => panic!("closed before the mutation arrived"),
            }
        }
    });

    let mut conn = ClientBuilder::new(
        SyncSchema::new(bundle),
        super::support::Once::new(client_end),
    )
    .signed_in(super::support::held("alice"))
    .connect_driven()
    .await
    .expect("connect");
    diesel::insert_into(coded::table)
        .values((coded::id.eq(1), coded::code.eq("c"), coded::slug.eq("s")))
        .execute(conn.conn())
        .expect("alice writes a row");
    conn.push().await.expect("push").expect("a write to upload");
    assert_eq!(
        uploaded.await.expect("the server task"),
        [("coded".to_owned(), 3)],
        "id, code and slug go up, and the marker stays"
    );
}

/// A local write goes up under the logical name Postgres knows.
///
/// The write travels through the view's `INSTEAD OF` insert trigger, so the
/// outbox records the backing table. Uploading that name would make
/// the server's write target apply to a Postgres table that does not exist.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_write_travels_up_under_its_logical_name() {
    let schema = translation();
    let (mut server, client_end) = loopback();
    let uploaded = tokio::spawn(async move {
        ack_handshake(&mut server).await;
        loop {
            match server.recv().await {
                Ok(Some(IncomingFrame::Bulk(BulkMessage::MutationPatch(patch)))) => {
                    return uploaded_tables(&patch);
                }
                Ok(Some(_)) => {}
                _ => panic!("closed before the mutation arrived"),
            }
        }
    });

    let mut conn = ClientBuilder::new(schema, super::support::Once::new(client_end))
        .signed_in(super::support::held("alice"))
        .connect_driven()
        .await
        .expect("connect");

    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(9),
            orders::owner_id.eq(connetto_test_harness::ids::user(ALICE)),
            orders::quantity.eq(3),
        ))
        .execute(conn.conn())
        .expect("write through the logical name");
    conn.push().await.expect("push").expect("a sequence number");

    assert_eq!(
        uploaded.await.expect("the upload task"),
        vec!["orders".to_owned()],
        "the wire keeps speaking the Postgres name",
    );
    let stored: Vec<i64> = orders_rls::table
        .select(orders_rls::id)
        .load(conn.conn())
        .expect("read the backing table");
    assert_eq!(
        stored,
        vec![9],
        "and the row itself went through the trigger into the backing table",
    );
}

/// A full resync clears the backing table, so a row the local policy hides is
/// removed too and a sibling subscription's row survives.
///
/// This is the resync half, unverified against real translator output until
/// now. Clearing through the view would fire the generated `INSTEAD OF` delete
/// trigger, which only ever sees rows the policy admits, stranding every
/// hidden row where nothing later removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resync_clears_hidden_rows_and_spares_a_sibling() {
    let schema = translation();
    let (mut server, client_end) = loopback();
    tokio::spawn(async move {
        ack_handshake(&mut server).await;
        wait_subscribe(&mut server).await;
        // Subscription A: one visible row and one the local policy hides, both
        // of which A must lose on its resync.
        send_snapshot(&mut server, "sub-a", &[(1, ALICE, 20), (3, "bob", 30)], 1).await;
        wait_subscribe(&mut server).await;
        send_snapshot(&mut server, "sub-b", &[(2, ALICE, 5)], 2).await;
        server
            .send_control(ControlMessage::FullResyncRequired(FullResyncRequired {
                sub_id: "sub-a".to_owned(),
                reason: FullResyncReason::CursorOutsideRetention,
            }))
            .await
            .expect("resync");
        send_snapshot(&mut server, "sub-a", &[(1, ALICE, 20)], 3).await;
        while let Ok(Some(_)) = server.recv().await {}
    });

    let mut conn = ClientBuilder::new(schema, super::support::Once::new(client_end))
        .signed_in(super::support::held("alice"))
        .connect_driven()
        .await
        .expect("connect");
    conn.subscribe("sub-a", "SELECT * FROM orders WHERE quantity > 10")
        .await
        .expect("subscribe a");
    pump_to_snapshot_end(&mut conn).await;
    conn.subscribe("sub-b", "SELECT * FROM orders WHERE quantity <= 10")
        .await
        .expect("subscribe b");
    pump_to_snapshot_end(&mut conn).await;

    let before: Vec<i64> = orders_rls::table
        .select(orders_rls::id)
        .order(orders_rls::id.asc())
        .load(conn.conn())
        .expect("read the backing table");
    assert_eq!(
        before,
        vec![1, 2, 3],
        "control: every snapshot row is physically present before the resync",
    );

    pump_to_snapshot_end(&mut conn).await;
    let after: Vec<i64> = orders_rls::table
        .select(orders_rls::id)
        .order(orders_rls::id.asc())
        .load(conn.conn())
        .expect("read the backing table");
    assert_eq!(
        after,
        vec![1, 2],
        "row 3 goes even though the policy hid it, and subscription B's row 2 stays",
    );
}

/// A replica whose views the configured map does not account for refuses to
/// open, naming what disagreed.
///
/// The map is application configuration, so the reachable mistake is a schema
/// that grew a policy against a client that was not rebuilt. Allowing the open
/// would restore exactly the silent loss this phase removes.
#[test]
fn an_unaccounted_policy_view_refuses_to_open() {
    let (ddl, _, _) = translation_for(PG_DDL);
    let refused = ClientBuilder::new(
        SyncSchema::new(
            SchemaBundle::new(
                PG_DDL,
                "",
                connetto_core::ReplicaCopy::new(
                    ddl,
                    Vec::<(String, String)>::new(),
                    Vec::<String>::new(),
                ),
                None::<&str>,
            )
            .expect("the source declares major 1"),
        ),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .signed_in(super::support::held("alice"))
    .open_driven()
    .err()
    .expect("opening must be refused");
    let ClientError::PolicyTablesStale { unmapped } = refused else {
        panic!("expected a stale-map refusal, got {refused}");
    };
    assert_eq!(
        unmapped,
        vec![
            "orders is a view the build's translation does not account for".to_owned(),
            "orders_rls_violations is a view the build's translation does not account for"
                .to_owned(),
        ],
        "both the policy view and the translation's own view are named",
    );
}

/// A grant with nothing readable in it, which the client presents rather than
/// withholding, so it stands for a key that is still alive.
fn live_grant() -> connetto_client::Grant {
    connetto_client::Grant::new("opaque-to-this-side".to_owned())
}

/// A grant whose payload says it died in 1970.
fn dead_grant() -> connetto_client::Grant {
    use base64::Engine as _;
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"exp":1}"#);
    connetto_client::Grant::new(format!("header.{payload}.signature"))
}

/// A key whose grant has died is left out of what the replica answers.
///
/// The handshake already withholds a dead grant, so the server stops binding
/// that subject. A durable replica registering it anyway would keep serving
/// the rows it had cached under that key, which is the one direction this
/// must never fail in.
#[test]
fn a_dead_grants_subject_is_left_out_of_the_set() {
    use diesel::RunQueryDsl;

    let schema = translation();
    let held = [
        (live_grant(), CapabilitySubject::<String>::new("key:alive")),
        (dead_grant(), CapabilitySubject::<String>::new("key:dead")),
    ];
    let mut connection = ClientBuilder::new(
        schema,
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .with_share_keys(held)
    .signed_in(super::support::held("alice"))
    .open_driven()
    .expect("the replica opens");
    let answered: String = diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(
        "current_app_subjects()",
    ))
    .get_result(connection.conn())
    .expect("the registered function answers");
    assert_eq!(
        answered, "key:alive",
        "the dead key is absent from the set the replica compares against"
    );
}

/// The replica answers the caller's subject set the way the server binds it,
/// because a policy compiled against the set is evaluated on both ends and
/// the two renderings have to agree.
///
/// Packed through the one `CapabilityKey` rendering rather than spelled
/// again here: a second spelling is how the replica starts admitting rows the
/// server does not, or refusing rows it does, with nothing reported.
#[test]
fn the_replica_answers_the_packed_subject_set() {
    use diesel::RunQueryDsl;

    let schema = translation();
    let held = [
        (live_grant(), CapabilitySubject::<String>::new("key:a")),
        (live_grant(), CapabilitySubject::<String>::new("key:b")),
    ];
    let mut connection = ClientBuilder::new(
        schema,
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .with_share_keys(held)
    .signed_in(super::support::held("alice"))
    .open_driven()
    .expect("the replica opens");
    let answered: String = diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(
        "current_app_subjects()",
    ))
    .get_result(connection.conn())
    .expect("the registered function answers");
    assert_eq!(
        answered, "key:a,key:b",
        "the replica packs the set exactly as the server binds it"
    );
}

/// A caller holding no key answers NULL rather than the empty string, which
/// is what makes an absent capability fail closed: a membership over the set
/// compares against NULL and admits nothing.
#[test]
fn a_caller_holding_no_key_answers_null() {
    use diesel::RunQueryDsl;

    let schema = translation();
    let mut connection = ClientBuilder::new(
        schema,
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .with_share_keys::<String>([])
    .signed_in(super::support::held("alice"))
    .open_driven()
    .expect("the replica opens");
    let answered: Option<String> = diesel::select(diesel::dsl::sql::<
        diesel::sql_types::Nullable<diesel::sql_types::Text>,
    >("current_app_subjects()"))
    .get_result(connection.conn())
    .expect("the registered function answers");
    assert_eq!(answered, None, "no key held is unbound, never empty");
}

/// A deployment's own key type carries its own separator, and the replica
/// joins on that one rather than on the default.
///
/// The generic makes this true by construction, since `Key::pack` cannot
/// reach another type's separator. The test exists because nothing else
/// fails if the body is ever written back to one concrete type: the replica
/// would then join on a comma while the policy unpacks on something else,
/// and the two ends would disagree about which keys are held with nothing
/// reported.
#[test]
fn the_replica_joins_on_the_deployments_own_separator() {
    use diesel::RunQueryDsl;

    /// A share key joined by a character the default packing never uses.
    #[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
    struct PipeKey(String);

    impl std::fmt::Display for PipeKey {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(&self.0)
        }
    }

    impl CapabilityKey for PipeKey {
        const SEPARATOR: char = '|';
    }

    let schema = translation();
    let held: [(connetto_client::Grant, CapabilitySubject<PipeKey>); 2] = [
        (
            live_grant(),
            CapabilitySubject::new(PipeKey("key:a".to_owned())),
        ),
        (
            live_grant(),
            CapabilitySubject::new(PipeKey("key:b".to_owned())),
        ),
    ];
    let mut connection = ClientBuilder::new(
        schema,
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .with_share_keys(held)
    .signed_in(super::support::held("alice"))
    .open_driven()
    .expect("the replica opens");
    let answered: String = diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(
        "current_app_subjects()",
    ))
    .get_result(connection.conn())
    .expect("the registered function answers");
    assert_eq!(
        answered, "key:a|key:b",
        "the replica joins on the key type's separator, never on the default"
    );
}
