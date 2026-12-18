//! Needs Docker: the fixture starts its own Postgres.
//!
//! Exercises the real-Postgres write path: `subql`'s diesel-async apply over a
//! bb8-pooled `AsyncPgConnection`, driven by [`Materializer::apply_diffset_async`].
//!
// A Docker-gated test that stands up a database, drives DML and asserts several
// properties of one round trip is legitimately long, and splitting it would
// duplicate the fixture on a suite that already costs a container. Seven test
// files here take the same allow.
#![expect(
    clippy::too_many_lines,
    reason = "the test walks its scenario in order and a split would hide the sequence"
)]

use std::collections::BTreeMap;
use std::sync::Arc;

use connetto_core::PROTOCOL_VERSION;
use connetto_core::messages::{ControlMessage, Handshake, Subscribe, SubscriptionSpec};
use connetto_core::test_support::TestGrantChecker;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_schema_sync::connetto_oplog_entries;
use connetto_schema_sync::public_connetto_change_op::ConnettoChangeOp;
use connetto_server::{
    ChangeRecord, InMemoryOplog, ManagerBuilder, Materializer, Oplog, OplogConfig, PageSpec,
    PgOplog, PgReadConnector, PgSnapshotSource, ReadBudget, RuntimeWritableCatalog, SnapshotError,
    SnapshotEstimate, SnapshotPage, SnapshotSource, UnseenIds, loopback, pg_write_target,
    split_snapshot_cursor,
};
use connetto_test_harness::{ConnettoDefaults, Fixture, RosterAuth, WITHHELD_ID};
use diesel::prelude::{ExpressionMethods, QueryDsl, Queryable, Selectable, SelectableHelper};
use diesel::{Connection, SqliteConnection, sql_query};
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use sqlite_diff_rs::{ParsedDiffSet, PatchsetOp, Value};
use subql::{
    CdcSource, PgCommit, PgCommitPosition, PgLsn, PgSqliteEmuSource, PgXid, Seen, SourceItem,
};

use super::writer_shared::{PG_DDL, insert_changeset};

diesel::table! {
    /// Row from the notes test fixture.
    notes (id) {
        /// Note identifier, the primary key.
        id -> diesel::sql_types::BigInt,
        /// Note text.
        body -> diesel::sql_types::Text,
        /// Timestamp of the last edit.
        edited_at -> diesel::sql_types::Text,
    }
}
diesel::table! {
    /// Row from the orders test fixture.
    orders (id) {
        /// Order identifier, the primary key.
        id -> diesel::sql_types::BigInt,
        /// Unit price.
        price -> diesel::sql_types::Double,
        /// Number of units.
        quantity -> diesel::sql_types::BigInt,
        /// Order status.
        status -> diesel::sql_types::Text,
    }
}
diesel::table! {
    /// Aggregate value row.
    aggs (id) {
        /// Aggregate identifier, the primary key.
        id -> diesel::sql_types::BigInt,
        /// Aggregate amount.
        amount -> diesel::sql_types::BigInt,
    }
}
diesel::table! {
    /// Row with a UUID key and bigint value.
    things (id) {
        /// Thing identifier, the primary key.
        id -> diesel::sql_types::Uuid,
        /// Integer value.
        n -> diesel::sql_types::BigInt,
    }
}

#[tokio::test]
async fn async_pg_apply_inserts_row() {
    let fixture = Fixture::acquire().await;
    let url = fixture.admin_url();
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    let pool = Pool::builder().build(manager).await.expect("build pool");
    let mut conn = pool.get().await.expect("get connection");

    sql_query("DROP TABLE IF EXISTS notes")
        .execute(&mut *conn)
        .await
        .expect("drop table");
    sql_query(PG_DDL)
        .execute(&mut *conn)
        .await
        .expect("create table");

    let materializer = Materializer::builder(PG_DDL)
        .build()
        .expect("build materializer");
    let payload =
        zstd::encode_all(insert_changeset(1, "async", "t0").as_slice(), 3).expect("compress");
    let affected = materializer
        .apply_diffset_async(&payload, &mut conn)
        .await
        .expect("async apply");
    assert_eq!(affected, 1, "one row applied through the async path");

    let count: i64 = notes::table
        .filter(notes::id.eq(1_i64))
        .count()
        .get_result(&mut *conn)
        .await
        .expect("count rows");
    assert_eq!(count, 1);
}

const ORDERS_PG_DDL: &str =
    "CREATE TABLE orders (id INT PRIMARY KEY, price FLOAT, quantity INT, status TEXT);";
const ORDERS_SQLITE_DDL: &str =
    "CREATE TABLE orders (id INTEGER PRIMARY KEY, price REAL, quantity INTEGER, status TEXT);";

#[derive(Queryable, Selectable, Debug, PartialEq)]
#[diesel(table_name = orders)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct Order {
    id: i64,
    price: f64,
    quantity: i64,
    status: String,
}

#[tokio::test]
async fn async_pg_snapshot_reads_rows() {
    let fixture = Fixture::acquire().await;
    let url = fixture.admin_url();
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    let pool = Pool::builder().build(manager).await.expect("build pool");
    {
        let mut conn = pool.get().await.expect("get connection");
        sql_query("DROP TABLE IF EXISTS orders")
            .execute(&mut *conn)
            .await
            .expect("drop table");
        sql_query(ORDERS_PG_DDL)
            .execute(&mut *conn)
            .await
            .expect("create table");
        diesel::insert_into(orders::table)
            .values(vec![
                (
                    orders::id.eq(7_i64),
                    orders::price.eq(9.5_f64),
                    orders::quantity.eq(1_i64),
                    orders::status.eq("paid"),
                ),
                (
                    orders::id.eq(8_i64),
                    orders::price.eq(4.0_f64),
                    orders::quantity.eq(2_i64),
                    orders::status.eq("new"),
                ),
                (
                    orders::id.eq(9_i64),
                    orders::price.eq(1.0_f64),
                    orders::quantity.eq(0_i64),
                    orders::status.eq("void"),
                ),
            ])
            .execute(&mut *conn)
            .await
            .expect("seed rows");
    }

    let source = PgSnapshotSource::from_ddl(pool, ORDERS_PG_DDL).expect("build source");
    let page = source
        .snapshot_page(
            "SELECT * FROM orders WHERE quantity > 0",
            &[],
            &connetto_core::Principal::<String>::unidentified(
                connetto_core::SessionId::from_token_hash("test-user"),
            ),
            &PageSpec {
                after: None,
                max_rows: 1024,
                timeout: std::time::Duration::from_secs(30),
            },
        )
        .await
        .expect("produce snapshot");
    assert!(
        !page.cursor.as_bytes().is_empty(),
        "a real read carries an LSN cursor"
    );

    // The snapshot reproduces the matching rows on a SQLite replica.
    let mut replica = SqliteConnection::establish(":memory:").expect("open sqlite");
    diesel::RunQueryDsl::execute(sql_query(ORDERS_SQLITE_DDL), &mut replica)
        .expect("create replica");
    let applier = Materializer::builder(ORDERS_PG_DDL)
        .build()
        .expect("build applier");
    let compressed = zstd::encode_all(page.patchset.as_slice(), 3).expect("compress");
    applier
        .apply_diffset(&compressed, &mut replica)
        .expect("apply snapshot");
    let rows: Vec<Order> = diesel::RunQueryDsl::load(
        orders::table.order(orders::id).select(Order::as_select()),
        &mut replica,
    )
    .expect("read replica");
    assert_eq!(
        rows,
        vec![
            Order {
                id: 7,
                price: 9.5,
                quantity: 1,
                status: "paid".to_owned()
            },
            Order {
                id: 8,
                price: 4.0,
                quantity: 2,
                status: "new".to_owned()
            },
        ],
        "only quantity > 0 rows, void row excluded by the SELECT"
    );
}

const THINGS_PG_DDL: &str = "CREATE TABLE things (id UUID PRIMARY KEY, n BIGINT);";

/// The uuid identity guard at the connetto seam: a `uuid` primary key must
/// snapshot as the same 16-byte [`Value::Blob`] the CDC path emits, or a row
/// present in both a snapshot and a later CDC patch would carry two identities
/// and duplicate. Reads a real uuid row in Postgres binary through
/// [`PgSnapshotSource`] and asserts the produced insert carries the raw 16 uuid
/// bytes as a blob and the bigint as an integer.
#[tokio::test]
async fn async_pg_snapshot_uuid_is_blob16() {
    let fixture = Fixture::acquire().await;
    let url = fixture.admin_url();
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    let pool = Pool::builder().build(manager).await.expect("build pool");
    let id = uuid::Uuid::from_bytes([
        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd,
        0xef,
    ]);
    {
        let mut conn = pool.get().await.expect("get connection");
        sql_query("DROP TABLE IF EXISTS things")
            .execute(&mut *conn)
            .await
            .expect("drop table");
        sql_query(THINGS_PG_DDL)
            .execute(&mut *conn)
            .await
            .expect("create table");
        diesel::insert_into(things::table)
            .values((things::id.eq(id), things::n.eq(42_i64)))
            .execute(&mut *conn)
            .await
            .expect("seed row");
    }

    let source = PgSnapshotSource::from_ddl(pool, THINGS_PG_DDL).expect("build source");
    let page = source
        .snapshot_page(
            "SELECT * FROM things",
            &[],
            &connetto_core::Principal::<String>::unidentified(
                connetto_core::SessionId::from_token_hash("test-user"),
            ),
            &PageSpec {
                after: None,
                max_rows: 1024,
                timeout: std::time::Duration::from_secs(30),
            },
        )
        .await
        .expect("produce snapshot");

    let ParsedDiffSet::Patchset(diff) =
        ParsedDiffSet::parse(page.patchset.as_slice()).expect("parse patchset")
    else {
        panic!("snapshot is not a patchset");
    };
    let ops: Vec<_> = diff.iter().collect();
    assert_eq!(ops.len(), 1, "one inserted row");
    let PatchsetOp::Insert { table, values, .. } = &ops[0] else {
        panic!("expected an insert op, got {:?}", ops[0]);
    };
    assert_eq!(table.name(), "things");
    assert_eq!(
        values.to_vec(),
        vec![Value::Blob(id.as_bytes().to_vec()), Value::Integer(42),],
        "uuid lands as the raw 16-byte blob, bigint as an integer"
    );
}

const AGGS_PG_DDL: &str = "CREATE TABLE aggs (id INT PRIMARY KEY, amount BIGINT);";

/// Aggregate subscriptions never snapshot.
struct NoSnapshot;

impl SnapshotSource for NoSnapshot {
    type Error = std::convert::Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[subql::backend::Value<subql::backend::Postgres>],
        _auth: &connetto_core::Principal,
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
        _binds: &[subql::backend::Value<subql::backend::Postgres>],
        _auth: &connetto_core::Principal,
        _page: &PageSpec,
    ) -> Result<SnapshotPage, Self::Error> {
        Ok(SnapshotPage {
            patchset: Vec::new(),
            cursor: connetto_core::Cursor::new(Vec::new()),
            next: None,
            filled: false,
            widest_row: 0,
            rows: 0,
            bytes: 0,
        })
    }
}

#[tokio::test]
async fn async_pg_reexec_bootstraps_min() {
    let fixture = Fixture::acquire().await;
    let url = fixture.admin_url();
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    let pool = Pool::builder().build(manager).await.expect("build pool");
    {
        let mut conn = pool.get().await.expect("get connection");
        sql_query("DROP TABLE IF EXISTS aggs")
            .execute(&mut *conn)
            .await
            .expect("drop table");
        sql_query(AGGS_PG_DDL)
            .execute(&mut *conn)
            .await
            .expect("create table");
        diesel::insert_into(aggs::table)
            .values(vec![
                (aggs::id.eq(1_i64), aggs::amount.eq(5_i64)),
                (aggs::id.eq(2_i64), aggs::amount.eq(10_i64)),
            ])
            .execute(&mut *conn)
            .await
            .expect("seed rows");
    }

    let materializer = Materializer::builder(AGGS_PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(PgReadConnector::with_session_setup(pool.clone()))
        .build()
        .expect("build materializer");
    let target =
        pg_write_target::<ConnettoDefaults>(pool.clone(), AGGS_PG_DDL).expect("build write target");
    let session = ManagerBuilder::new(
        materializer,
        NoSnapshot,
        // Aggregate results never go through the policy.
        RosterAuth::granting_nobody(crate::served_tables(AGGS_PG_DDL)).withholding(WITHHELD_ID),
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(pool),
        target,
    )
    .build();

    let (server_transport, mut client) = loopback();
    let server = tokio::spawn(session.clone().serve(server_transport));

    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "aggregator").with_grant(
                connetto_core::messages::Grant::new(format!(
                    "user:{}",
                    connetto_test_harness::ids::user("aggregator")
                )),
            ),
        ))
        .await
        .expect("send handshake");
    // The server leads every connection with a challenge a person ignores (R91).
    let ControlMessage::Challenge(_) = next_control(&mut client).await else {
        panic!("expected the leading challenge");
    };
    let ControlMessage::HandshakeAck(_) = next_control(&mut client).await else {
        panic!("expected handshake ack");
    };

    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: "cheapest".to_owned(),
            spec: SubscriptionSpec::new("SELECT MIN(amount) FROM aggs"),
        }))
        .await
        .expect("send subscribe");
    assert!(matches!(
        next_control(&mut client).await,
        ControlMessage::AggregateColumns(_)
    ));
    let update = match next_control(&mut client).await {
        ControlMessage::AggregateUpdate(update) => update,
        other => panic!("expected aggregate update, got {other:?}"),
    };
    assert_eq!(update.sub_id, "cheapest");
    assert_eq!(
        super::reexec::integer(&update),
        5,
        "bootstrap reflects the real MIN in PG"
    );

    client.close().await.expect("close client");
    server.await.expect("join server").expect("session ok");
}

async fn next_control<T: Transport>(transport: &mut T) -> ControlMessage {
    match transport.recv().await.expect("recv frame") {
        Some(IncomingFrame::Control(msg)) => msg,
        other => panic!("expected control frame, got {other:?}"),
    }
}

/// The `pg_typeof` of a column, as text.
#[derive(diesel::QueryableByName)]
struct TypeNameRow {
    #[diesel(sql_type = diesel::sql_types::Text)]
    name: String,
}

#[tokio::test]
async fn pg_oplog_appends_and_reads_back() {
    let fixture = Fixture::acquire().await;
    let url = fixture.admin_url();
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    let pool = Pool::builder().build(manager).await.expect("build pool");

    {
        let mut conn = pool.get().await.expect("get connection");
        sql_query("SELECT connetto_oplog_drop_major(2)")
            .execute(&mut *conn)
            .await
            .expect("drop oplog major");
    }
    let oplog = PgOplog::new(pool.clone(), 2, OplogConfig::default());
    oplog.provision_major().await.expect("provision major");

    // Turn insert, update, and delete events from the emulator into oplog
    // records and append each. The emulator now stamps monotonic LSNs, so no
    // test-side stamping is needed.
    let mat = Materializer::builder(ORDERS_PG_DDL)
        .build()
        .expect("build materializer");
    let mut source = PgSqliteEmuSource::open_in_memory(ORDERS_PG_DDL).expect("open emu source");
    let mut expected: Vec<(PgCommitPosition, String, bool, Vec<u8>)> = Vec::new();
    for sql in [
        "INSERT INTO orders (id, price, quantity, status) VALUES (1, 9.5, 3, 'paid')",
        "UPDATE orders SET quantity = 7 WHERE id = 1",
        "DELETE FROM orders WHERE id = 1",
    ] {
        source.execute_sql(sql).expect("execute dml");
        while let Some(item) = source.next_item().await.expect("poll source") {
            let SourceItem::Event(event) = item else {
                continue;
            };
            let record = mat
                .oplog_record(&event)
                .expect("encode the event's patch")
                .expect("build oplog record");
            expected.push((
                record.position(),
                record.table().to_owned(),
                record.is_tombstone(),
                record.pk().to_vec(),
            ));
            oplog.append(&record).await.expect("append record");
        }
    }
    assert_eq!(expected.len(), 3, "one record per statement");
    let first_position = expected[0].0;
    let last_position = expected[expected.len() - 1].0;

    assert_eq!(
        oplog.min_position().await.expect("min position"),
        Some(first_position)
    );
    assert_eq!(
        oplog.current_position().await.expect("current position"),
        Some(last_position)
    );

    let entries = oplog
        .entries_since(PgCommitPosition::before_commit(PgLsn(0)))
        .await
        .expect("read entries");
    let got: Vec<(PgCommitPosition, String, bool, Vec<u8>)> = entries
        .iter()
        .map(|record| {
            (
                record.position(),
                record.table().to_owned(),
                record.is_tombstone(),
                record.pk().to_vec(),
            )
        })
        .collect();
    assert_eq!(
        got, expected,
        "records round-trip through Postgres in LSN order, key included",
    );
    assert!(
        entries.iter().all(|record| !record.pk().is_empty()),
        "an empty key would round-trip unnoticed without this",
    );
    assert!(
        entries.last().expect("has entries").is_tombstone(),
        "the delete round-trips as a tombstone",
    );

    // A mid-stream read returns only the entries after the given position.
    let tail = oplog
        .entries_since(first_position)
        .await
        .expect("read tail");
    assert_eq!(
        tail.len(),
        2,
        "entries_since is strictly after the position"
    );

    // Nothing in the read path consults the verb column, so these three
    // assertions are the only thing standing between it and going back to
    // text. Each pins something the others do not: the values written, the
    // column's declared type, and the refusal.
    let mut conn = pool.get().await.expect("get connection");
    let ops: Vec<ConnettoChangeOp> = connetto_oplog_entries::table
        .filter(connetto_oplog_entries::major.eq(2_i64))
        .order((
            connetto_oplog_entries::commit_lsn,
            connetto_oplog_entries::xid,
            connetto_oplog_entries::ordinal,
        ))
        .select(connetto_oplog_entries::op)
        .load(&mut *conn)
        .await
        .expect("read the verbs back");
    assert_eq!(
        ops,
        vec![
            ConnettoChangeOp::Insert,
            ConnettoChangeOp::Update,
            ConnettoChangeOp::Delete
        ],
        "each record carries the verb of the change it retains",
    );
    // Postgres sends an enum label as its text, so decoding alone would pass
    // against a text column. Only the declared type separates the two.
    let declared: Vec<TypeNameRow> = sql_query(
        "SELECT pg_typeof(op)::text AS name FROM connetto_oplog_entries WHERE major = 2 LIMIT 1",
    )
    .load(&mut *conn)
    .await
    .expect("read the column type");
    assert_eq!(
        <[_]>::first(&declared).map(|row| row.name.as_str()),
        Some("connetto_change_op"),
        "the verb column is the enum type rather than text",
    );
    // No cast, so the column's own type is what rejects this.
    let refused = sql_query(
        "INSERT INTO connetto_oplog_entries \
         (major, commit_lsn, xid, ordinal, table_name, op, pk, is_tombstone, event, payload) \
         VALUES (2, 9999, 1, 0, 'orders', 'nonsense', '\\x00', false, '\\x00', '\\x00')",
    )
    .execute(&mut *conn)
    .await;
    assert!(
        refused.is_err(),
        "a verb outside the set is refused, which is what the enum buys over text",
    );

    sql_query("SELECT connetto_oplog_drop_major(2)")
        .execute(&mut *conn)
        .await
        .expect("drop oplog major");
}

/// A two-column key survives the oplog, and two rows differing only in the
/// second column stay distinct.
///
/// The key is one `BYTEA` holding an encoding of every key value, which is
/// reasonable because connetto is the only reader, but a composite key is where
/// a single opaque blob has to carry the most. Every other oplog test uses a
/// single-column key, and until this one the stored key was written, read back,
/// and never compared to anything.
#[tokio::test]
async fn pg_oplog_round_trips_a_composite_key() {
    const PAIRS_DDL: &str = "CREATE TABLE pairs (tenant TEXT NOT NULL, id INT NOT NULL, note TEXT, \
         PRIMARY KEY (tenant, id));";

    let fixture = Fixture::acquire().await;
    let url = fixture.admin_url();
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    let pool = Pool::builder().build(manager).await.expect("build pool");
    {
        let mut conn = pool.get().await.expect("get connection");
        sql_query("SELECT connetto_oplog_drop_major(3)")
            .execute(&mut *conn)
            .await
            .expect("drop oplog major");
    }
    let oplog = PgOplog::new(pool.clone(), 3, OplogConfig::default());
    oplog.provision_major().await.expect("provision major");

    let mat = Materializer::builder(PAIRS_DDL)
        .build()
        .expect("build materializer");
    let mut source = PgSqliteEmuSource::open_in_memory(PAIRS_DDL).expect("open emu source");
    let mut appended: Vec<Vec<u8>> = Vec::new();
    for sql in [
        "INSERT INTO pairs (tenant, id, note) VALUES ('acme', 1, 'first')",
        // Same second column, different first: the encoding must not collapse
        // them, which a key carrying only one column would.
        "INSERT INTO pairs (tenant, id, note) VALUES ('other', 1, 'second')",
        // Same first column, different second.
        "INSERT INTO pairs (tenant, id, note) VALUES ('acme', 2, 'third')",
    ] {
        source.execute_sql(sql).expect("execute dml");
        while let Some(item) = source.next_item().await.expect("poll source") {
            let SourceItem::Event(event) = item else {
                continue;
            };
            let record = mat
                .oplog_record(&event)
                .expect("encode the event's patch")
                .expect("build oplog record");
            appended.push(record.pk().to_vec());
            oplog.append(&record).await.expect("append record");
        }
    }
    assert_eq!(appended.len(), 3, "one record per insert");

    let entries = oplog
        .entries_since(PgCommitPosition::before_commit(PgLsn(0)))
        .await
        .expect("read entries");
    let read_back: Vec<Vec<u8>> = entries.iter().map(|r| r.pk().to_vec()).collect();
    assert_eq!(
        read_back, appended,
        "a two-column key round-trips through Postgres unchanged"
    );

    let distinct: std::collections::HashSet<&Vec<u8>> = read_back.iter().collect();
    assert_eq!(
        distinct.len(),
        3,
        "three different key pairs must encode to three different keys, got {read_back:?}"
    );

    let mut conn = pool.get().await.expect("get connection");
    sql_query("SELECT connetto_oplog_drop_major(3)")
        .execute(&mut *conn)
        .await
        .expect("drop oplog major");
}

/// Postgres counts an entry's bytes exactly as `ChangeRecord::stored_bytes` does, so a budget of the two newest rows keeps both and one byte less keeps only the newest, as the in-memory log would.
#[tokio::test]
async fn pg_oplog_drops_the_oldest_rows_past_its_byte_budget() {
    let fixture = Fixture::acquire().await;
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(fixture.admin_url());
    let pool = Pool::builder().build(manager).await.expect("build pool");
    let (records, _) = two_transactions();
    let two_newest: u64 = records[1..].iter().map(ChangeRecord::stored_bytes).sum();
    for (budget, kept_from) in [(two_newest, 1), (two_newest - 1, 2)] {
        let oplog = fresh_oplog(&pool, 4, OplogConfig::default().with_max_bytes(budget)).await;
        for record in &records {
            oplog.append(record).await.expect("append");
        }
        let kept: Vec<PgCommitPosition> = oplog
            .entries_since(PgCommitPosition::before_commit(PgLsn(0)))
            .await
            .expect("read")
            .iter()
            .map(ChangeRecord::position)
            .collect();
        let newest: Vec<PgCommitPosition> = records[kept_from..]
            .iter()
            .map(ChangeRecord::position)
            .collect();
        assert_eq!(kept, newest, "a budget of {budget} bytes");
    }
}

/// The log line naming the bound that pruned is what tells an operator that extra full resyncs come from a retention setting, so each bound names itself when it takes over from another, and only then.
#[tokio::test]
async fn each_bound_names_itself_when_it_takes_over_pruning() {
    let capture = super::logging::with_capture(
        "each_bound_names_itself_when_it_takes_over_pruning",
        |capture| async move {
            let small = |n| single_row(n).0;
            let big = {
                let row = small(7);
                ChangeRecord::new(
                    "orders",
                    row.pk().to_vec(),
                    row.event().clone(),
                    vec![0; 4096],
                )
            };
            let clock = Arc::new(subql::ManualClock::new(0));
            let handle: subql::ClockHandle = clock.clone();
            let oplog = InMemoryOplog::with_clock(
                OplogConfig::default()
                    .with_max_entries(3)
                    .with_max_age(std::time::Duration::from_secs(10))
                    .with_max_bytes(big.stored_bytes() + small(1).stored_bytes() / 2),
                handle,
            );
            for n in 1..=2 {
                oplog.append(&small(n)).await.expect("append");
            }
            clock.advance(std::time::Duration::from_secs(11));
            // Rows 1 and 2 age out.
            oplog.append(&small(3)).await.expect("append");
            // Row 3 is the fourth of three.
            for n in 4..=6 {
                oplog.append(&small(n)).await.expect("append");
            }
            oplog
                .forget_through(small(5).position())
                .await
                .expect("forget");
            // Row 6 no longer fits beside the wide row 7, and row 8 keeps the byte bound pruning.
            oplog.append(&big).await.expect("append");
            oplog.append(&small(8)).await.expect("append");
            capture
        },
    )
    .await;
    let named: Vec<serde_json::Value> = capture
        .lines()
        .into_iter()
        .filter(|line| line["message"] == "the oplog started pruning by another bound")
        .map(|line| line["bound"].clone())
        .collect();
    assert_eq!(named, ["age", "entries", "bytes"]);
}

/// Two transactions as the emulator stamps them, the first of two rows and the second of one, with their records and commits.
fn two_transactions() -> (Vec<ChangeRecord>, Vec<PgCommit>) {
    let mat = Materializer::builder(ORDERS_PG_DDL)
        .build()
        .expect("build materializer");
    let mut source = PgSqliteEmuSource::open_in_memory(ORDERS_PG_DDL).expect("open emu source");
    let mut records = Vec::new();
    let mut commits = Vec::new();
    for statements in [
        &[
            "INSERT INTO orders (id, price, quantity, status) VALUES (1, 1.0, 1, 'a')",
            "INSERT INTO orders (id, price, quantity, status) VALUES (2, 2.0, 2, 'b')",
        ][..],
        &["INSERT INTO orders (id, price, quantity, status) VALUES (3, 3.0, 3, 'c')"][..],
    ] {
        for sql in statements {
            source.execute_sql(sql).expect("execute dml");
        }
        for item in source.drain().expect("drain") {
            match item {
                SourceItem::Event(event) => {
                    records.push(
                        mat.oplog_record(&event)
                            .expect("encode the event's patch")
                            .expect("build oplog record"),
                    );
                }
                SourceItem::Relation(_) => {}
                SourceItem::Commit(commit) => commits.push(commit),
            }
        }
    }
    assert_eq!(records.len(), 3);
    assert_eq!(commits.len(), 2);
    assert_eq!(
        records[0].position().commit_lsn(),
        records[1].position().commit_lsn(),
        "the first two rows share one commit"
    );
    (records, commits)
}

/// A fresh `PgOplog` for `major`, retaining what `config` allows.
async fn fresh_oplog(pool: &Pool<AsyncPgConnection>, major: u32, config: OplogConfig) -> PgOplog {
    let mut connection = pool.get().await.expect("get connection");
    // Partition removal is a deployment function.
    sql_query("SELECT connetto_oplog_drop_major($1)")
        .bind::<diesel::sql_types::BigInt, _>(i64::from(major))
        .execute(&mut *connection)
        .await
        .expect("drop oplog major");
    let oplog = PgOplog::new(pool.clone(), major, config);
    oplog.provision_major().await.expect("provision major");
    oplog
}

/// Rows of one transaction share its commit LSN in Postgres too, so every read, trim and prune orders by the commit and then the ordinal.
#[tokio::test]
async fn pg_oplog_orders_the_rows_of_one_transaction_by_their_ordinal() {
    let fixture = Fixture::acquire().await;
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(fixture.admin_url());
    let pool = Pool::builder().build(manager).await.expect("build pool");
    let (records, _) = two_transactions();
    let at: Vec<PgCommitPosition> = records.iter().map(ChangeRecord::position).collect();
    let positions = |entries: Vec<ChangeRecord>| -> Vec<PgCommitPosition> {
        entries.iter().map(ChangeRecord::position).collect()
    };

    let oplog = fresh_oplog(&pool, 5, OplogConfig::default().with_max_entries(100)).await;
    for record in &records {
        oplog.append(record).await.expect("append");
    }
    oplog
        .append(&records[1])
        .await
        .expect("append a row delivered again");
    assert_eq!(
        positions(oplog.entries_since(at[0]).await.expect("read")),
        vec![at[1], at[2]],
        "a client holding the first row catches up the second row of its transaction and the next transaction"
    );
    assert_eq!(
        positions(oplog.entries_since(at[1]).await.expect("read")),
        vec![at[2]]
    );
    assert_eq!(oplog.min_position().await.expect("min"), Some(at[0]));
    assert_eq!(
        oplog.current_position().await.expect("current"),
        Some(at[2]),
        "the window's ends are whole positions, ordinal included"
    );
    assert_eq!(
        positions(oplog.entries_page(at[0], at[2], 10).await.expect("page")),
        vec![at[1], at[2]],
        "a page starts after its first position, the rest of that transaction included"
    );
    assert_eq!(
        positions(oplog.entries_page(at[0], at[2], 1).await.expect("page")),
        vec![at[1]],
        "a page holds at most its limit"
    );
    assert_eq!(
        positions(oplog.entries_page(at[0], at[1], 10).await.expect("page")),
        vec![at[1]],
        "a page stops at its last position"
    );
    oplog.forget_through(at[0]).await.expect("forget");
    assert_eq!(
        positions(
            oplog
                .entries_since(PgCommitPosition::before_commit(PgLsn(0)))
                .await
                .expect("read")
        ),
        vec![at[1], at[2]],
        "trimming through a transaction's first row keeps its second"
    );
    oplog
        .append(&records[0])
        .await
        .expect("restore the first row");

    let pruned = fresh_oplog(&pool, 6, OplogConfig::default().with_max_entries(2)).await;
    for record in &records {
        pruned.append(record).await.expect("append");
    }
    assert_eq!(
        positions(
            pruned
                .entries_since(PgCommitPosition::before_commit(PgLsn(0)))
                .await
                .expect("read")
        ),
        vec![at[1], at[2]],
        "a window of two keeps the newest two in commit order, dropping the transaction's first row"
    );
    assert_eq!(
        positions(
            oplog
                .entries_since(PgCommitPosition::before_commit(PgLsn(0)))
                .await
                .expect("read the other major")
        ),
        at,
        "pruning one major preserves the other major's larger window"
    );
    pruned
        .forget_through(at[2])
        .await
        .expect("forget the pruned major");
    assert_eq!(
        positions(
            oplog
                .entries_since(PgCommitPosition::before_commit(PgLsn(0)))
                .await
                .expect("read the other major")
        ),
        at,
        "forgetting one major preserves the other major's entries"
    );

    let mut conn = pool.get().await.expect("get connection");
    for major in [5, 6] {
        sql_query("SELECT connetto_oplog_drop_major($1)")
            .bind::<diesel::sql_types::BigInt, _>(major)
            .execute(&mut *conn)
            .await
            .expect("drop oplog major");
    }
}

/// The recorded commit only moves forward, since the slot never resumes before a commit it was released past.
#[tokio::test]
async fn pg_oplog_keeps_the_later_of_two_recorded_commits() {
    let fixture = Fixture::acquire().await;
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(fixture.admin_url());
    let pool = Pool::builder().build(manager).await.expect("build pool");
    let (_, commits) = two_transactions();
    let (earlier, later) = (commits[0], commits[1]);
    assert!(earlier.end_lsn() < later.end_lsn());

    let oplog = fresh_oplog(&pool, 7, OplogConfig::default().with_max_entries(100)).await;
    assert_eq!(oplog.last_commit().await.expect("read"), None);
    oplog.record_commit(earlier).await.expect("record");
    assert_eq!(oplog.last_commit().await.expect("read"), Some(earlier));
    oplog.record_commit(later).await.expect("record");
    oplog
        .record_commit(earlier)
        .await
        .expect("record an older commit");
    assert_eq!(
        oplog.last_commit().await.expect("read"),
        Some(later),
        "an older commit recorded after a newer one leaves the newer in place"
    );

    let mut conn = pool.get().await.expect("get connection");
    sql_query("SELECT connetto_oplog_drop_major(7)")
        .execute(&mut *conn)
        .await
        .expect("drop oplog major");
}

/// Rules records land where the change stream resumes, carrying their own verb,
/// and each table's fingerprint is replaced without touching the others.
#[tokio::test]
async fn pg_oplog_records_rules_at_the_resume_position_and_upserts_fingerprints() {
    const MAJOR: u32 = 8;
    let fixture = Fixture::acquire().await;
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(fixture.admin_url());
    let pool = Pool::builder().build(manager).await.expect("build pool");
    let oplog = fresh_oplog(&pool, MAJOR, OplogConfig::default().with_max_entries(100)).await;
    let other = fresh_oplog(&pool, 14, OplogConfig::default().with_max_entries(100)).await;
    let other_fingerprints = BTreeMap::from([("orders".to_owned(), "other".to_owned())]);
    other
        .record_rules(&["orders".to_owned()], &other_fingerprints)
        .await
        .expect("record the other major's rules");
    let (_, other_commit) = single_row(2);
    other
        .record_commit(other_commit)
        .await
        .expect("record the other major's commit");
    assert_eq!(oplog.last_commit().await.expect("read commit"), None);

    let first = BTreeMap::from([("orders".to_owned(), "first".to_owned())]);
    oplog
        .record_rules(&["orders".to_owned()], &first)
        .await
        .expect("record before any commit");
    assert_eq!(oplog.rules_fingerprints().await.expect("read"), first);
    assert_eq!(
        oplog.current_position().await.expect("position"),
        None,
        "a log that never recorded a commit gets no record, since every resume from it resyncs"
    );

    let (row, commit) = single_row(1);
    oplog.append(&row).await.expect("append");
    oplog.record_commit(commit).await.expect("record commit");
    let second = BTreeMap::from([
        ("orders".to_owned(), "second".to_owned()),
        ("readers".to_owned(), "first".to_owned()),
    ]);
    oplog
        .record_rules(&["orders".to_owned(), "readers".to_owned()], &second)
        .await
        .expect("record");
    let records = oplog.entries_since(row.position()).await.expect("read");
    assert_eq!(
        records
            .iter()
            .map(|record| (record.table(), record.is_rules()))
            .collect::<Vec<_>>(),
        [("orders", true), ("readers", true)]
    );
    assert!(
        records
            .iter()
            .all(|record| record.position().commit_lsn() == commit.end_lsn()),
        "rules records sit at the commit the stream resumes after"
    );
    assert_eq!(oplog.rules_fingerprints().await.expect("read"), second);
    assert_eq!(
        other
            .rules_fingerprints()
            .await
            .expect("read the other rules"),
        other_fingerprints
    );
    assert_eq!(
        oplog.last_commit().await.expect("read commit"),
        Some(commit)
    );
    assert_eq!(
        other.last_commit().await.expect("read the other commit"),
        Some(other_commit)
    );

    let mut conn = pool.get().await.expect("get connection");
    let ops: Vec<ConnettoChangeOp> = connetto_oplog_entries::table
        .filter(connetto_oplog_entries::major.eq(i64::from(MAJOR)))
        .order((
            connetto_oplog_entries::commit_lsn,
            connetto_oplog_entries::xid,
            connetto_oplog_entries::ordinal,
        ))
        .select(connetto_oplog_entries::op)
        .load(&mut *conn)
        .await
        .expect("read the verbs back");
    assert_eq!(
        ops,
        [
            ConnettoChangeOp::Insert,
            ConnettoChangeOp::Rules,
            ConnettoChangeOp::Rules
        ]
    );
    other
        .record_refusal("orders")
        .await
        .expect("refuse in the other major");
    assert_eq!(
        oplog.refusals().await.expect("read refusals"),
        [] as [String; 0]
    );
    oplog.record_refusal("orders").await.expect("refuse");
    assert_eq!(oplog.refusals().await.expect("read refusals"), ["orders"]);
    oplog
        .readmit(&["orders".to_owned()])
        .await
        .expect("readmit");
    assert_eq!(
        oplog.refusals().await.expect("read refusals"),
        [] as [String; 0]
    );
    assert_eq!(
        other.refusals().await.expect("read the other refusals"),
        ["orders"]
    );
    for major in [i64::from(MAJOR), 14] {
        sql_query("SELECT connetto_oplog_drop_major($1)")
            .bind::<diesel::sql_types::BigInt, _>(major)
            .execute(&mut *conn)
            .await
            .expect("drop oplog major");
    }
}

/// One single-row transaction `n` at commit `0x100 * n`, as the change stream numbers its row.
fn single_row(n: u32) -> (ChangeRecord, PgCommit) {
    let commit_lsn = PgLsn(0x100 * u64::from(n));
    let mut data = pg_walstream::RowData::with_capacity(1);
    data.push(
        Arc::from("id"),
        pg_walstream::ColumnValue::text(&n.to_string()),
    );
    let change = pg_walstream::ChangeEvent::insert(
        "public",
        "orders",
        1,
        data,
        pg_walstream::Lsn::new(commit_lsn.0),
    );
    let record = ChangeRecord::new(
        "orders",
        n.to_be_bytes().to_vec(),
        subql::PgChangeEvent::new(change, PgCommitPosition::new(commit_lsn, PgXid(n), 1)),
        Vec::new(),
    );
    let commit = PgCommit::new(
        PgCommitPosition::at_commit(commit_lsn, PgXid(n)),
        PgLsn(commit_lsn.0 + 0x30),
    );
    (record, commit)
}

/// Whether the Postgres log says rows of a transaction a fence listing `running` and `from` could not see may be gone.
async fn pg_dropped(oplog: &PgOplog, running: &[u64], from: u64) -> bool {
    let min = oplog
        .min_position()
        .await
        .expect("min")
        .expect("a non-empty log");
    let unseen = UnseenIds {
        running: running.to_vec(),
        from,
    };
    oplog
        .commits_of(&unseen, min.commit_lsn())
        .await
        .expect("read")
        .may_have_dropped(&unseen, min)
}

/// The Postgres transaction index counts a fence's missed transaction as gone exactly when its rows were pruned, and its horizon forgets old ones in the same statement that moves it.
#[tokio::test]
async fn pg_oplog_tells_a_pruned_missed_transaction_from_a_retained_one() {
    let fixture = Fixture::acquire().await;
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(fixture.admin_url());
    let pool = Pool::builder().build(manager).await.expect("build pool");
    let oplog = fresh_oplog(&pool, 9, OplogConfig::default().with_max_entries(10)).await;
    for n in 1..=20 {
        let (record, commit) = single_row(n);
        oplog.append(&record).await.expect("append");
        oplog.record_commit(commit).await.expect("record");
    }
    assert!(
        pg_dropped(&oplog, &[5], 21).await,
        "pruned and still indexed"
    );
    assert!(!pg_dropped(&oplog, &[15], 21).await, "retained");
    assert!(!pg_dropped(&oplog, &[4_000], 21).await, "never wrote a row");
    assert!(
        pg_dropped(&oplog, &[], 5).await,
        "a pruned one from xmax on"
    );

    for n in 21..=1_100 {
        let (record, commit) = single_row(n);
        oplog.append(&record).await.expect("append");
        oplog.record_commit(commit).await.expect("record");
    }
    let unseen = UnseenIds {
        running: Vec::new(),
        from: u64::MAX >> 1,
    };
    let horizon = oplog
        .commits_of(&unseen, PgLsn(0))
        .await
        .expect("read")
        .horizon;
    assert_eq!(
        horizon,
        Some(1_025),
        "the oldest transaction whose rows the log held at the truncation"
    );
    assert!(
        pg_dropped(&oplog, &[5], 1_101).await,
        "forgotten behind the horizon"
    );
    assert!(
        pg_dropped(&oplog, &[1_050], 1_101).await,
        "pruned since the truncation and still indexed"
    );
    assert!(!pg_dropped(&oplog, &[1_095], 1_101).await, "retained");
    assert!(
        pg_dropped(&oplog, &[], 1_000).await,
        "a range from xmax that starts behind the horizon"
    );
}

/// Subscribe to an aggregate and return the bootstrap value the server seeds
/// through the connector, asserting it is a full result for `sub_id`.
async fn bootstrap_agg<T: Transport>(
    client: &mut T,
    sub_id: &str,
    query: &str,
) -> connetto_core::messages::SqliteValue {
    client
        .send_control(ControlMessage::Subscribe(Subscribe {
            snapshot_complete: true,
            sub_id: sub_id.to_owned(),
            spec: SubscriptionSpec::new(query),
        }))
        .await
        .expect("send subscribe");
    assert!(matches!(
        next_control(client).await,
        ControlMessage::AggregateColumns(_)
    ));
    match next_control(client).await {
        ControlMessage::AggregateUpdate(update) => {
            assert_eq!(update.sub_id, sub_id);
            let connetto_core::messages::AggregateChange::Replace { mut rows } = update.change
            else {
                panic!("expected whole answer");
            };
            assert_eq!(rows.len(), 1);
            let mut row = rows.pop().expect("one row");
            assert_eq!(row.len(), 1);
            row.pop().expect("one cell")
        }
        other => panic!("expected aggregate update, got {other:?}"),
    }
}

#[tokio::test]
async fn async_pg_delta_aggregate_bootstraps_family() {
    // The delta aggregate family seeds through the real connector's
    // multi-column `execute_scalar_row`, which the SQLite-emulator tests cannot
    // exercise. It pins the Postgres decode: `SUM` over a `BIGINT` column comes
    // back as `NUMERIC` and must decode to a double, and the two- and
    // three-column seeds (`AVG`, `VAR_POP`) must line up with the accumulator.
    let fixture = Fixture::acquire().await;
    let url = fixture.admin_url();
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    let pool = Pool::builder().build(manager).await.expect("build pool");
    {
        // A dedicated table so this test never races the shared `aggs` DDL of
        // `async_pg_reexec_bootstraps_min` under the concurrent test harness.
        let mut conn = pool.get().await.expect("get connection");
        sql_query("DROP TABLE IF EXISTS agg_family")
            .execute(&mut *conn)
            .await
            .expect("drop table");
        sql_query("CREATE TABLE agg_family (id INT PRIMARY KEY, amount BIGINT)")
            .execute(&mut *conn)
            .await
            .expect("create table");
        sql_query("INSERT INTO agg_family (id, amount) VALUES (1, 10), (2, 20), (3, 30)")
            .execute(&mut *conn)
            .await
            .expect("seed rows");
    }

    let materializer =
        Materializer::builder("CREATE TABLE agg_family (id INT PRIMARY KEY, amount BIGINT);")
            .with_write_catalog(RuntimeWritableCatalog::default())
            .with_read_connector(PgReadConnector::with_session_setup(pool.clone()))
            .build()
            .expect("build materializer");
    let target = pg_write_target::<ConnettoDefaults>(
        pool.clone(),
        "CREATE TABLE agg_family (id INT PRIMARY KEY, amount BIGINT);",
    )
    .expect("build write target");
    let session = ManagerBuilder::new(
        materializer,
        NoSnapshot,
        RosterAuth::granting_nobody(crate::served_tables(
            "CREATE TABLE agg_family (id INT PRIMARY KEY, amount BIGINT);",
        ))
        .withholding(WITHHELD_ID),
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(pool),
        target,
    )
    .build();

    let (server_transport, mut client) = loopback();
    let server = tokio::spawn(session.clone().serve(server_transport));

    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "aggregator").with_grant(
                connetto_core::messages::Grant::new(format!(
                    "user:{}",
                    connetto_test_harness::ids::user("aggregator")
                )),
            ),
        ))
        .await
        .expect("send handshake");
    // The server leads every connection with a challenge a person ignores (R91).
    let ControlMessage::Challenge(_) = next_control(&mut client).await else {
        panic!("expected the leading challenge");
    };
    let ControlMessage::HandshakeAck(_) = next_control(&mut client).await else {
        panic!("expected handshake ack");
    };

    // COUNT(*) is an exact integer.
    assert_eq!(
        bootstrap_agg(&mut client, "count", "SELECT COUNT(*) FROM agg_family").await,
        connetto_core::messages::SqliteValue::Integer(3),
    );
    // A decimal keeps its exact text.
    assert_eq!(
        bootstrap_agg(&mut client, "sum", "SELECT SUM(amount) FROM agg_family").await,
        connetto_core::messages::SqliteValue::Text("60".to_owned()),
    );
    // The average keeps its decimal scale.
    assert_eq!(
        bootstrap_agg(&mut client, "avg", "SELECT AVG(amount) FROM agg_family").await,
        connetto_core::messages::SqliteValue::Text("20.0000000000000000".to_owned()),
    );
    // VAR_POP exercises the three-column (SUM, SUM(x*x), COUNT) seed. Assert with
    // a tolerance since the value is not exactly representable.
    let variance =
        bootstrap_agg(&mut client, "var", "SELECT VAR_POP(amount) FROM agg_family").await;
    let connetto_core::messages::SqliteValue::Real(variance) = variance else {
        panic!("expected real variance");
    };
    assert!((variance - 200.0_f64 / 3.0).abs() < 1e-9);

    client.close().await.expect("close client");
    server.await.expect("join server").expect("session ok");
}

const TRANSLATED_PG_DDL: &str = "CREATE TABLE translated (id INT PRIMARY KEY, quantity INT);";
const TRANSLATED_SQLITE_DDL: &str =
    "CREATE TABLE translated (id INTEGER PRIMARY KEY, quantity INTEGER);";

diesel::table! {
    /// Row from the translated query fixture.
    translated (id) {
        /// Row identifier, the primary key.
        id -> diesel::sql_types::BigInt,
        /// Quantity value.
        quantity -> diesel::sql_types::BigInt,
    }
}

#[derive(Queryable, Selectable, Debug, PartialEq)]
#[diesel(table_name = translated)]
#[diesel(check_for_backend(diesel::sqlite::Sqlite))]
struct TranslatedRow {
    id: i64,
    quantity: i64,
}

/// The coverage cell the desktop e2e caught missing: the exact wire shape a
/// typed live query produces (backticked SQLite rendering with a `?` bind),
/// registered through the materializer and snapshotted through the real
/// [`PgSnapshotSource`] with the bind attached. The registration's
/// translation is the snapshot's input, never the client dialect.
#[tokio::test]
async fn snapshot_runs_the_translated_diesel_shape_with_binds() {
    let fixture = Fixture::acquire().await;
    let url = fixture.admin_url();
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    let pool = Pool::builder().build(manager).await.expect("build pool");
    {
        let mut conn = pool.get().await.expect("get connection");
        sql_query("DROP TABLE IF EXISTS translated")
            .execute(&mut *conn)
            .await
            .expect("drop table");
        sql_query(TRANSLATED_PG_DDL)
            .execute(&mut *conn)
            .await
            .expect("create table");
        sql_query("INSERT INTO translated VALUES (1, 5), (2, 0), (3, 9)")
            .execute(&mut *conn)
            .await
            .expect("seed rows");
    }

    // Register the diesel-rendered SQLite shape with a typed bind and keep
    // the translation the registration used.
    let mut materializer = Materializer::builder(TRANSLATED_PG_DDL)
        .build()
        .expect("build materializer");
    let binds = vec![connetto_core::messages::SqliteValue::Integer(0)];
    let reg = materializer
        .register_sqlite(
            1,
            connetto_server::RequestCaller {
                kind: connetto_core::CallerKind::Authenticated,
                request: &subql::rlsish::Request {
                    role: "authenticated".to_owned(),
                    settings: std::collections::BTreeMap::new(),
                },
            },
            "SELECT `translated`.`id`, `translated`.`quantity` FROM `translated` \
             WHERE (`translated`.`quantity` > ?) ORDER BY `translated`.`id`",
            &binds,
            ReadBudget::new(core::time::Duration::from_secs(30)),
        )
        .expect("register the diesel shape");
    assert!(
        reg.pg_sql.contains("$1"),
        "the translation is parameterized, got {}",
        reg.pg_sql
    );

    // Snapshot with the translated SQL plus the same binds, on real Postgres.
    let source = PgSnapshotSource::from_ddl(pool, TRANSLATED_PG_DDL).expect("build source");
    let page = source
        .snapshot_page(
            &reg.pg_sql,
            &reg.binds,
            &connetto_core::Principal::<String>::unidentified(
                connetto_core::SessionId::from_token_hash("test-user"),
            ),
            &PageSpec {
                after: None,
                max_rows: 1024,
                timeout: std::time::Duration::from_secs(30),
            },
        )
        .await
        .expect("snapshot the translated query");

    // The snapshot applies onto a SQLite replica and carries only the rows
    // the bound predicate admits.
    let mut replica = SqliteConnection::establish(":memory:").expect("open sqlite");
    diesel::RunQueryDsl::execute(sql_query(TRANSLATED_SQLITE_DDL), &mut replica)
        .expect("create replica");
    let applier = Materializer::builder(TRANSLATED_PG_DDL)
        .build()
        .expect("build applier");
    let compressed = zstd::encode_all(page.patchset.as_slice(), 3).expect("compress");
    applier
        .apply_diffset(&compressed, &mut replica)
        .expect("apply snapshot");
    let rows: Vec<TranslatedRow> = diesel::RunQueryDsl::load(
        translated::table
            .order(translated::id)
            .select(TranslatedRow::as_select()),
        &mut replica,
    )
    .expect("read replica");
    assert_eq!(
        rows,
        vec![
            TranslatedRow { id: 1, quantity: 5 },
            TranslatedRow { id: 3, quantity: 9 },
        ],
        "the bound predicate filtered on the backend"
    );
}

/// A client binds a value in the shape its replica stores it, sixteen bytes
/// for a `uuid` and minor units for a `NUMERIC`, so the snapshot has to
/// compare each bind as the Postgres value it stands for. A `NULL` bind and a
/// `bytea` bind keep their own type, and a bind no client sends is refused
/// before the read.
#[tokio::test]
async fn snapshot_compares_binds_as_the_values_the_replica_stores() {
    use connetto_core::messages::SqliteValue;
    const DDL: &str = "CREATE TABLE stored (id UUID PRIMARY KEY, amount NUMERIC(10,2) NOT NULL, \
                       tag BYTEA NOT NULL);";
    let first = uuid::Uuid::from_u128(1);
    let second = uuid::Uuid::from_u128(2);
    let fixture = Fixture::acquire().await;
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(fixture.admin_url());
    let pool = Pool::builder().build(manager).await.expect("build pool");
    {
        let mut conn = pool.get().await.expect("get connection");
        sql_query("DROP TABLE IF EXISTS stored")
            .execute(&mut *conn)
            .await
            .expect("drop table");
        sql_query(DDL)
            .execute(&mut *conn)
            .await
            .expect("create table");
        sql_query(format!(
            "INSERT INTO stored VALUES ('{first}', 19.99, '\\x01'), ('{second}', 20.00, '\\x02')"
        ))
        .execute(&mut *conn)
        .await
        .expect("seed rows");
    }
    let materializer: Materializer<_, _, connetto_server::NoConnector> = Materializer::builder(DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_caller(
            connetto_server::CallerMappings::of::<String>(
                connetto_test_harness::FIXTURE_READER,
                connetto_core::KindRoles::defaults(),
                connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
            )
            .expect("the deployment description builds"),
        )
        .build()
        .expect("the catalog parses");
    let source = PgSnapshotSource::from_ddl(pool, DDL).expect("build source");
    let caller = connetto_core::Principal::<String>::unidentified(
        connetto_core::SessionId::from_token_hash("test-user"),
    );
    let page = PageSpec {
        after: None,
        max_rows: 16,
        timeout: std::time::Duration::from_secs(30),
    };
    for (sqlite_sql, bind, rows) in [
        (
            "SELECT * FROM stored WHERE id = ?",
            SqliteValue::Blob(second.as_bytes().to_vec()),
            1,
        ),
        (
            "SELECT * FROM stored WHERE amount = ?",
            SqliteValue::Integer(1999),
            1,
        ),
        (
            "SELECT * FROM stored WHERE tag = ?",
            SqliteValue::Blob(vec![2]),
            1,
        ),
        ("SELECT * FROM stored WHERE ? IS NULL", SqliteValue::Null, 2),
    ] {
        let translated = materializer
            .translate_subscription(sqlite_sql, None)
            .expect("the query translates");
        let read = source
            .snapshot_page(&translated.sql, &translated.binds(&[bind]), &caller, &page)
            .await
            .unwrap_or_else(|err| panic!("{sqlite_sql} has to read: {err}"));
        let Ok(ParsedDiffSet::Patchset(set)) = ParsedDiffSet::parse(&read.patchset) else {
            panic!("{sqlite_sql} has to answer a patchset");
        };
        assert_eq!(
            set.iter().count(),
            rows,
            "{sqlite_sql} matches exactly the rows its bind stands for"
        );
    }

    let flag = [subql::backend::Value::Bool(true)];
    let unbindable = |outcome: Result<_, SnapshotError>| {
        matches!(outcome, Err(SnapshotError::Backend(message))
            if message.contains("no Postgres parameter form"))
    };
    let sql = "SELECT * FROM stored WHERE id = $1";
    assert!(
        unbindable(
            source
                .snapshot_page(sql, &flag, &caller, &page)
                .await
                .map(drop)
        ),
        "a page refuses a bind with no parameter form"
    );
    assert!(
        unbindable(source.estimate(sql, &flag, &caller).await.map(drop)),
        "an estimate refuses a bind with no parameter form"
    );
}

/// A page's cursor carries the fence of the snapshot it was read under, holding a transaction committed before it and missing one still running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_cursor_fences_the_snapshot_it_was_read_under() {
    const DDL: &str = "CREATE TABLE fenced (id INT PRIMARY KEY, body TEXT);";
    #[derive(diesel::QueryableByName)]
    struct Xid {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        xid: i64,
    }
    async fn own_xid(conn: &mut AsyncPgConnection) -> PgXid {
        let row: Xid = sql_query("SELECT (txid_current() % 4294967296)::bigint AS xid")
            .get_result(conn)
            .await
            .expect("read the transaction id");
        PgXid(u32::try_from(row.xid).expect("the remainder fits 32 bits"))
    }

    let fixture = Fixture::acquire().await;
    fixture
        .setup(&["DROP TABLE IF EXISTS fenced", DDL.trim_end_matches(';')])
        .await;
    let pool = fixture.admin().clone();
    let mut committing = pool.get().await.expect("connection");
    sql_query("BEGIN")
        .execute(&mut *committing)
        .await
        .expect("begin");
    sql_query("INSERT INTO fenced VALUES (1, 'committed')")
        .execute(&mut *committing)
        .await
        .expect("insert");
    let committed = own_xid(&mut committing).await;
    sql_query("COMMIT")
        .execute(&mut *committing)
        .await
        .expect("commit");
    let mut running_conn = pool.get().await.expect("connection");
    sql_query("BEGIN")
        .execute(&mut *running_conn)
        .await
        .expect("begin");
    sql_query("INSERT INTO fenced VALUES (2, 'running')")
        .execute(&mut *running_conn)
        .await
        .expect("insert");
    let running = own_xid(&mut running_conn).await;

    let source = PgSnapshotSource::from_ddl(pool.clone(), DDL).expect("build source");
    let page = source
        .snapshot_page(
            "SELECT * FROM fenced",
            &[],
            &connetto_core::Principal::<String>::unidentified(
                connetto_core::SessionId::from_token_hash("test-user"),
            ),
            &PageSpec {
                after: None,
                max_rows: 1024,
                timeout: std::time::Duration::from_secs(30),
            },
        )
        .await
        .expect("read a page");
    sql_query("ROLLBACK")
        .execute(&mut *running_conn)
        .await
        .expect("rollback");

    let (read, fence) = split_snapshot_cursor(page.cursor.as_bytes()).expect("a page cursor");
    let fence = fence.expect("a read of Postgres takes a fence");
    let below = PgLsn(read.commit_lsn().0 - 1);
    assert_eq!(
        fence.seen(PgCommitPosition::new(below, committed, 1)),
        Seen::Held,
        "a transaction committed before the read is in it"
    );
    assert_eq!(
        fence.seen(PgCommitPosition::new(below, running, 1)),
        Seen::Missed,
        "one still running is not, whatever position its commit takes below the read"
    );
    assert!(
        fence.unseen().contains(running),
        "{running:?} is among the transactions {fence:?} did not see"
    );
}

/// A page's cursor becomes the client's resume point, so it sits at or past every commit made before the read, and a later read after another commit sits strictly later. A cursor behind a delivered change would move the resume point backwards, widening the catchup or forcing a resync.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_cursor_never_falls_behind_a_commit_made_before_the_read() {
    const DDL: &str = "CREATE TABLE watermarked (id INT PRIMARY KEY);";
    #[derive(diesel::QueryableByName)]
    struct Wal {
        #[diesel(sql_type = diesel::sql_types::Text)]
        lsn: String,
    }
    async fn commit_one(conn: &mut AsyncPgConnection, id: i32) -> PgLsn {
        sql_query(format!("INSERT INTO watermarked VALUES ({id})"))
            .execute(conn)
            .await
            .expect("insert");
        let wal: Wal = sql_query("SELECT pg_current_wal_lsn()::text AS lsn")
            .get_result(conn)
            .await
            .expect("read the flushed WAL position");
        PgLsn::parse(&wal.lsn).expect("Postgres prints a position")
    }

    let fixture = Fixture::acquire().await;
    fixture
        .setup(&[
            "DROP TABLE IF EXISTS watermarked",
            DDL.trim_end_matches(';'),
        ])
        .await;
    let pool = fixture.admin().clone();
    let source = PgSnapshotSource::from_ddl(pool.clone(), DDL).expect("build source");
    let read = || async {
        let page = source
            .snapshot_page(
                "SELECT * FROM watermarked",
                &[],
                &connetto_core::Principal::<String>::unidentified(
                    connetto_core::SessionId::from_token_hash("test-user"),
                ),
                &PageSpec {
                    after: None,
                    max_rows: 1024,
                    timeout: std::time::Duration::from_secs(30),
                },
            )
            .await
            .expect("read a page");
        split_snapshot_cursor(page.cursor.as_bytes())
            .expect("a page cursor")
            .0
    };
    let mut conn = pool.get().await.expect("connection");

    let first_commit = commit_one(&mut conn, 1).await;
    let first = read().await;
    assert!(
        first.commit_lsn() >= first_commit,
        "the cursor {first:?} sits behind the commit ending at {first_commit:?}"
    );

    let second_commit = commit_one(&mut conn, 2).await;
    let second = read().await;
    assert!(
        second.commit_lsn() >= second_commit,
        "the cursor {second:?} sits behind the commit ending at {second_commit:?}"
    );
    assert!(
        second > first,
        "a later read after a commit moves the cursor forward"
    );
}
