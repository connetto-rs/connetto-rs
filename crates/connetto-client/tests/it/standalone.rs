//! R121 slice 2: a replica booted from a snapshot with no server, acting as
//! the snapshot's identity, its writes final where they commit.

use core::future::Future;
use core::time::Duration;
use std::collections::HashMap;

use connetto_client::{
    ClientBuilder, ClientError, ClientEvent, ConnettoClient, ConnettoConnection, CoreClient,
    LiveGroups, LiveQuery, LiveRows, LiveValue, Snapshot, StandaloneRefusal, SyncSchema,
    SyncStatus,
};
use connetto_core::auth::CapabilitySubject;
use diesel::prelude::*;
use sqlite_diff_rs::{DiffOps, Insert, PatchSet, SimpleTable, Value};

use super::support::{self, NeverDial, Script};

const DOCUMENT: &str = "-- connetto:major 1
CREATE TABLE orders (
    id BIGINT PRIMARY KEY,
    owner_id TEXT NOT NULL,
    quantity BIGINT NOT NULL
);

ALTER TABLE orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY orders_select ON orders
    FOR SELECT
    USING (true);

CREATE POLICY orders_insert ON orders
    FOR INSERT
    WITH CHECK (owner_id = current_setting('app.user_id', true));

CREATE POLICY orders_delete ON orders
    FOR DELETE
    USING (owner_id = current_setting('app.user_id', true));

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

const ALICE: &str = "alice";

const SEEDED: [(i64, &str, i64); 2] = [(1, "alice", 5), (2, "bob", 7)];

diesel::table! {
    orders (id) {
        id -> BigInt,
        owner_id -> Text,
        quantity -> BigInt,
    }
}

diesel::table! {
    order_log (order_id) {
        order_id -> BigInt,
    }
}

fn schema() -> SyncSchema {
    translated(DOCUMENT)
}

/// A schema with no row-level security, so no table is split and a seed
/// reaches the replica as the snapshot carries it.
fn unsplit_schema() -> SyncSchema {
    translated(
        "-- connetto:major 1
CREATE TABLE notes (
    id BIGINT PRIMARY KEY
);
",
    )
}

fn translated(document: &str) -> SyncSchema {
    SyncSchema::new(
        connetto_translate::translate::<String, connetto_core::bots::TextIds>(
            connetto_translate::Documents::new(
                document,
                "",
                connetto_test_harness::FIXTURE_ROLES,
                connetto_test_harness::FIXTURE_READER,
            ),
        )
        .expect("translate the sources"),
    )
}

/// The seed a snapshot carries, one compressed patchset under the logical
/// table name, as a server's `SnapshotPatch` carries it.
fn seed(rows: &[(i64, &str, i64)]) -> Vec<u8> {
    let table = SimpleTable::new(
        "orders",
        &[("id", ""), ("owner_id", ""), ("quantity", "")],
        &[0],
    );
    let mut patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new();
    for &(id, owner, quantity) in rows {
        let insert = Insert::<_, String, Vec<u8>>::from(table.clone())
            .set(0, Value::Integer(id))
            .expect("set id")
            .set(1, Value::Text(owner.to_owned()))
            .expect("set owner_id")
            .set(2, Value::Integer(quantity))
            .expect("set quantity");
        patchset = patchset.insert(insert);
    }
    zstd::encode_all(patchset.build().as_slice(), 3).expect("compress the seed")
}

fn builder() -> ClientBuilder<Script> {
    ClientBuilder::new(schema(), NeverDial::<Script>::default())
}

fn snapshot() -> Snapshot {
    Snapshot::new(ALICE, schema().version(), seed(&SEEDED)).expect("the identity serializes")
}

fn open() -> ConnettoConnection<Script> {
    builder()
        .standalone(snapshot())
        .open_driven()
        .expect("the standalone replica opens")
}

fn order_rows(connection: &mut SqliteConnection) -> Vec<(i64, String, i64)> {
    orders::table
        .order(orders::id)
        .load(connection)
        .expect("read orders")
}

fn logged(connection: &mut SqliteConnection) -> Vec<i64> {
    order_log::table
        .select(order_log::order_id)
        .order(order_log::order_id)
        .load(connection)
        .expect("read the order log")
}

fn owned(rows: &[(i64, &str, i64)]) -> Vec<(i64, String, i64)> {
    rows.iter()
        .map(|&(id, owner, quantity)| (id, owner.to_owned(), quantity))
        .collect()
}

fn insert_order(
    connection: &mut SqliteConnection,
    id: i64,
    owner: &str,
) -> diesel::QueryResult<usize> {
    diesel::insert_into(orders::table)
        .values((
            orders::id.eq(id),
            orders::owner_id.eq(owner),
            orders::quantity.eq(1),
        ))
        .execute(connection)
}

#[tokio::test]
async fn the_connection_states_standalone() {
    let mut connection = open();
    assert_eq!(
        connection.pump_one().await.expect("the opening state"),
        ClientEvent::SyncStatus(SyncStatus::Standalone)
    );
}

#[test]
fn every_seeded_row_reads_back_and_fires_no_trigger() {
    let mut connection = open();
    assert_eq!(order_rows(connection.conn()), owned(&SEEDED));
    assert!(
        logged(connection.conn()).is_empty(),
        "a seeded row lands as a delivered one does, under the triggers"
    );
    assert!(connection.has_ever_synced());
}

#[test]
fn a_write_the_policy_refuses_is_refused() {
    let mut connection = open();
    let error = insert_order(connection.conn(), 3, "bob").expect_err("alice may not create bob's");
    assert!(
        error.to_string().contains("row-level security policy"),
        "the policy refusal is explicit: {error}"
    );
    assert_eq!(order_rows(connection.conn()), owned(&SEEDED));
}

#[tokio::test]
async fn an_accepted_write_is_final_with_its_derived_row() {
    let mut connection = open();
    insert_order(connection.conn(), 3, ALICE).expect("alice creates her own order");
    assert_eq!(
        connection.push().await.expect("push"),
        None,
        "nothing recorded the write"
    );
    let unsynced = connection.unsynced_work().expect("unsynced work");
    assert!(
        unsynced.writes.is_empty(),
        "nothing is pending: {unsynced:?}"
    );
    assert_eq!(
        order_rows(connection.conn()),
        owned(&[SEEDED[0], SEEDED[1], (3, ALICE, 1)])
    );
    assert_eq!(logged(connection.conn()), vec![3]);
}

#[test]
fn a_snapshot_of_another_bundle_is_refused() {
    let other = support::bundle("CREATE TABLE elsewhere (id INTEGER PRIMARY KEY);").version();
    let snapshot = Snapshot::new(ALICE, other.clone(), seed(&SEEDED)).expect("serializes");
    let Err(refused) = builder().standalone(snapshot).open_driven() else {
        panic!("a snapshot of another bundle must be refused");
    };
    let ClientError::Standalone(StandaloneRefusal::AnotherBundle { snapshot, build }) = refused
    else {
        panic!("expected the bundle refusal, got {refused}");
    };
    assert_eq!(snapshot, other);
    assert_eq!(build, schema().version());
}

#[tokio::test]
async fn a_server_attach_a_share_key_change_and_an_import_are_refused() {
    let mut connection = open();
    assert!(matches!(
        connection.attach(Script::default()).await,
        Err(ClientError::Standalone(StandaloneRefusal::Server))
    ));
    assert!(matches!(
        connection
            .add_share_key(
                &connetto_client::Grant::new("grant".to_owned()),
                &CapabilitySubject::<String>::new("key:a"),
            )
            .await,
        Err(ClientError::Standalone(StandaloneRefusal::ShareKeys))
    ));
    assert!(matches!(
        connection.import_local_data(std::io::Cursor::new(Vec::new())),
        Err(ClientError::Standalone(StandaloneRefusal::Import))
    ));
}

#[tokio::test]
async fn a_running_client_reads_the_seed_and_follows_a_write() {
    let (client, pump) = builder()
        .standalone(snapshot())
        .open_with_pump()
        .expect("the standalone client opens");
    let pump = tokio::spawn(pump);
    let client: &ConnettoClient<Script> = client.client();
    let mut live: LiveQuery<(i64, String, i64)> = client
        .watch(orders::table.order(orders::id))
        .await
        .expect("watch orders");
    assert_eq!(live.rows(), owned(&SEEDED));
    assert!(!live.never_synced(), "a seeded replica holds its rows");
    client
        .write(|connection| insert_order(connection, 3, ALICE))
        .await
        .expect("alice writes");
    tokio::time::timeout(core::time::Duration::from_secs(10), live.changed())
        .await
        .expect("the write refreshes the watch in time")
        .expect("the client is alive");
    assert_eq!(live.rows(), owned(&[SEEDED[0], SEEDED[1], (3, ALICE, 1)]));
    pump.abort();
}

fn running() -> (CoreClient<Script>, tokio::task::JoinHandle<()>) {
    let (client, pump) = builder()
        .standalone(snapshot())
        .open_with_pump()
        .expect("the standalone client opens");
    (client, tokio::spawn(pump))
}

async fn within(change: impl Future<Output = Result<(), ClientError>>) {
    tokio::time::timeout(Duration::from_secs(10), change)
        .await
        .expect("the change arrives in time")
        .expect("the client is alive");
}

#[tokio::test]
async fn a_count_follows_a_write() {
    let (client, pump) = running();
    let client = client.client();
    let mut count: LiveValue<i64> = client
        .watch_value(orders::table.count())
        .await
        .expect("watch the count");
    assert_eq!(count.value(), Some(2));
    client
        .write(|connection| insert_order(connection, 3, ALICE))
        .await
        .expect("alice writes");
    within(count.changed()).await;
    assert_eq!(count.value(), Some(3));
    pump.abort();
}

#[tokio::test]
async fn grouped_and_row_answers_follow_a_write() {
    let (client, pump) = running();
    let client = client.client();
    let mut groups: LiveGroups<String, i64> = client
        .watch_groups(
            orders::table
                .group_by(orders::owner_id)
                .select((orders::owner_id, diesel::dsl::count_star())),
        )
        .await
        .expect("watch the groups");
    let mut doubled: LiveRows<(i64, i64)> = client
        .watch_rows(
            orders::table
                .select((orders::id, orders::quantity * 2))
                .order(orders::id),
        )
        .await
        .expect("watch the doubled quantities");
    assert_eq!(
        groups.map(),
        HashMap::from([("alice".to_owned(), 1), ("bob".to_owned(), 1)])
    );
    assert_eq!(doubled.rows(), vec![(1, 10), (2, 14)]);
    client
        .write(|connection| insert_order(connection, 3, ALICE))
        .await
        .expect("alice writes");
    within(groups.changed()).await;
    within(doubled.changed()).await;
    assert_eq!(
        groups.map(),
        HashMap::from([("alice".to_owned(), 2), ("bob".to_owned(), 1)])
    );
    assert_eq!(doubled.rows(), vec![(1, 10), (2, 14), (3, 2)]);
    pump.abort();
}

#[tokio::test]
async fn a_reset_restores_the_seed_while_live_queries_follow() {
    let (client, pump) = running();
    let client = client.client();
    let mut live: LiveQuery<(i64, String, i64)> = client
        .watch(orders::table.order(orders::id))
        .await
        .expect("watch orders");
    client
        .write(|connection| {
            diesel::delete(orders::table.filter(orders::id.eq(1))).execute(connection)?;
            insert_order(connection, 3, ALICE)
        })
        .await
        .expect("alice deletes her seeded order and adds one");
    within(live.changed()).await;
    assert_eq!(live.rows(), owned(&[SEEDED[1], (3, ALICE, 1)]));
    client.reset_to_snapshot().await.expect("the reset");
    within(live.changed()).await;
    assert_eq!(live.rows(), owned(&SEEDED));
    let log = client
        .with_conn(|connection| logged(connection.conn()))
        .await
        .expect("read the log");
    assert!(log.is_empty(), "the derived row went with the reset");
    pump.abort();
}

#[test]
fn a_reset_on_a_replica_with_a_server_is_refused() {
    let mut connection = builder()
        .signed_in(support::held(ALICE))
        .open_driven()
        .expect("the replica opens");
    assert!(matches!(
        connection.reset_to_snapshot(),
        Err(ClientError::Standalone(StandaloneRefusal::NotStandalone))
    ));
}

#[test]
fn a_snapshot_with_no_row_boots_empty_and_resets_empty() {
    let empty =
        Snapshot::new(ALICE, schema().version(), seed(&[])).expect("the identity serializes");
    let mut connection = builder()
        .standalone(empty)
        .open_driven()
        .expect("an empty snapshot opens");
    assert_eq!(order_rows(connection.conn()), Vec::new());
    insert_order(connection.conn(), 1, ALICE).expect("alice inserts her own order");
    connection.reset_to_snapshot().expect("the reset");
    assert_eq!(
        order_rows(connection.conn()),
        Vec::new(),
        "the reset leaves no row of an empty seed"
    );
}

#[test]
fn a_seed_the_replica_cannot_apply_is_refused_at_open() {
    let unreadable = zstd::encode_all(&b"not a patchset"[..], 3).expect("compress the bytes");
    for schema in [schema(), unsplit_schema()] {
        let snapshot = Snapshot::new(ALICE, schema.version(), unreadable.clone())
            .expect("the identity serializes");
        let opened = ClientBuilder::new(schema, NeverDial::<Script>::default())
            .standalone(snapshot)
            .open_driven();
        assert!(matches!(opened, Err(ClientError::Apply(_))));
    }
}

#[tokio::test]
async fn a_reset_while_the_gate_is_locked_is_refused() {
    let (client, pump) = running();
    let client = client.client();
    client
        .enable_gate(None, std::sync::Arc::new(support::LockedMechanism::new()))
        .await;
    assert!(matches!(
        client.reset_to_snapshot().await,
        Err(ClientError::Locked)
    ));
    pump.abort();
}
