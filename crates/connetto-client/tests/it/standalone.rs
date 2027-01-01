//! R121 slice 2: a replica booted from a snapshot with no server, acting as
//! the snapshot's identity, its writes final where they commit.

use core::future::Future;
use core::time::Duration;
use std::collections::HashMap;

use connetto_client::{
    ClientBuilder, ClientError, ClientEvent, Colleague, ConnettoClient, ConnettoConnection,
    CoreClient, LiveGroups, LiveQuery, LiveRows, LiveValue, Snapshot, StandaloneRefusal,
    SyncSchema, SyncStatus,
};
use connetto_core::auth::{ActingApp, CapabilitySubject, NamespacedId};
use connetto_core::bots::{BotList, Verb};
use diesel::prelude::*;
use sqlite_diff_rs::{DiffOps, Insert, PatchSet, SimpleTable, Value};

use super::support::{self, NeverDial, Script, translated};

#[cfg(feature = "native-transport")]
mod durable;

const DOCUMENT: &str = "-- connetto:major 1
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

CREATE POLICY orders_delete ON orders
    FOR DELETE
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

CREATE TABLE fields (
    id BIGINT PRIMARY KEY,
    body TEXT NOT NULL,
    editor_id UUID
);

ALTER TABLE fields ENABLE ROW LEVEL SECURITY;

CREATE POLICY fields_select ON fields
    FOR SELECT
    USING (true);

CREATE POLICY fields_update ON fields
    FOR UPDATE
    USING (true)
    WITH CHECK (true);

CREATE FUNCTION refuse_held_field() RETURNS TRIGGER AS $$
BEGIN
    IF OLD.editor_id IS NOT NULL
        AND OLD.editor_id <> COALESCE(
            NULLIF(current_setting('app.user_id', true), '')::uuid,
            NULLIF(current_setting('app.installation_id', true), '')::uuid
        ) THEN
        RAISE EXCEPTION 'field % is held by %', OLD.id, OLD.editor_id;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER fields_held BEFORE UPDATE ON fields
    FOR EACH ROW EXECUTE FUNCTION refuse_held_field();

CREATE FUNCTION stamp_field_editor() RETURNS TRIGGER AS $$
BEGIN
    NEW.editor_id := COALESCE(
        NULLIF(current_setting('app.user_id', true), '')::uuid,
        NULLIF(current_setting('app.installation_id', true), '')::uuid
    );
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER fields_stamped BEFORE UPDATE ON fields
    FOR EACH ROW EXECUTE FUNCTION stamp_field_editor();
";

const ALICE: &str = "alice";

const BOB: &str = "bob";

const SEEDED: [(i64, &str, i64); 2] = [(1, "alice", 5), (2, "bob", 7)];

/// The installation the app colleagues act for.
fn installation() -> ActingApp {
    let pair = |name: &str| NamespacedId {
        namespace_id: connetto_test_harness::ids::user("namespace"),
        id: connetto_test_harness::ids::user(name),
    };
    ActingApp::new(pair("app-7"), Some(pair("installation-7")))
}

/// A list reading and updating each of `tables`.
fn list(tables: &[&str]) -> BotList {
    BotList::new(
        tables
            .iter()
            .flat_map(|table| [Verb::Read, Verb::Update].map(|verb| ((*table).to_owned(), verb))),
    )
    .expect("a list reading every table it updates")
}

diesel::table! {
    orders (id) {
        id -> BigInt,
        owner_id -> rosetta_uuid::sql_types::Uuid,
        quantity -> BigInt,
    }
}

diesel::table! {
    order_log (order_id) {
        order_id -> BigInt,
    }
}

diesel::table! {
    fields (id) {
        id -> BigInt,
        body -> Text,
        editor_id -> Nullable<rosetta_uuid::sql_types::Uuid>,
    }
}

fn schema() -> SyncSchema {
    translated(DOCUMENT)
}

/// The order rows a seed inserts.
fn order_inserts(rows: &[(i64, &str, i64)]) -> Vec<Insert<SimpleTable, String, Vec<u8>>> {
    let table = SimpleTable::new(
        "orders",
        &[("id", ""), ("owner_id", ""), ("quantity", "")],
        &[0],
    );
    rows.iter()
        .map(|&(id, owner, quantity)| {
            Insert::from(table.clone())
                .set(0, Value::Integer(id))
                .expect("set id")
                .set(
                    1,
                    Value::Blob(
                        AsRef::<[u8; 16]>::as_ref(&connetto_test_harness::ids::user(owner))
                            .to_vec(),
                    ),
                )
                .expect("set owner_id")
                .set(2, Value::Integer(quantity))
                .expect("set quantity")
        })
        .collect()
}

/// The seed a snapshot carries, one compressed patchset under the logical
/// table name, as a server's `SnapshotPatch` carries it.
fn seed(rows: &[(i64, &str, i64)]) -> Vec<u8> {
    let patchset = order_inserts(rows).into_iter().fold(
        PatchSet::<SimpleTable, String, Vec<u8>>::new(),
        DiffOps::insert,
    );
    zstd::encode_all(patchset.build().as_slice(), 3).expect("compress the seed")
}

fn builder() -> ClientBuilder<Script> {
    ClientBuilder::new(schema(), NeverDial::<Script>::default())
}

fn snapshot() -> Snapshot {
    Snapshot::new(
        &connetto_test_harness::ids::user(ALICE),
        schema().version(),
        seed(&SEEDED),
    )
    .expect("the identity serializes")
}

fn open() -> ConnettoConnection<Script> {
    builder()
        .standalone(snapshot())
        .open_driven()
        .expect("the standalone replica opens")
}

fn order_rows(connection: &mut SqliteConnection) -> Vec<(i64, rosetta_uuid::Uuid, i64)> {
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

fn owned(rows: &[(i64, &str, i64)]) -> Vec<(i64, rosetta_uuid::Uuid, i64)> {
    rows.iter()
        .map(|&(id, owner, quantity)| (id, connetto_test_harness::ids::user(owner), quantity))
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
            orders::owner_id.eq(connetto_test_harness::ids::user(owner)),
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
fn the_tables_a_write_changes_are_the_physical_tables_of_the_document() {
    let mut tables: Vec<String> = open()
        .standalone_tables()
        .expect("read the catalog")
        .into_iter()
        .filter(|table| !table.starts_with("connetto_"))
        .collect();
    tables.sort_unstable();
    assert_eq!(tables, ["fields_rls", "order_log_rls", "orders_rls"]);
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
    let snapshot = Snapshot::new(
        &connetto_test_harness::ids::user(ALICE),
        other.clone(),
        seed(&SEEDED),
    )
    .expect("serializes");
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

/// A seed of one `orders` row with no owner, which `NOT NULL` refuses.
fn ownerless_seed() -> Vec<u8> {
    let table = SimpleTable::new(
        "orders",
        &[("id", ""), ("owner_id", ""), ("quantity", "")],
        &[0],
    );
    let ownerless = Insert::<_, String, Vec<u8>>::from(table)
        .set(0, Value::Integer(1))
        .expect("set id")
        .set(1, Value::Null)
        .expect("set owner_id")
        .set(2, Value::Integer(1))
        .expect("set quantity");
    let patchset = PatchSet::<SimpleTable, String, Vec<u8>>::new()
        .insert(ownerless)
        .build();
    zstd::encode_all(patchset.as_slice(), 3).expect("compress the seed")
}

/// A schema whose `orders` table carries no policy, so no split table
/// renames a seed before it lands.
fn unsplit() -> SyncSchema {
    support::bundle(
        "CREATE TABLE orders (id BIGINT PRIMARY KEY, owner_id BLOB NOT NULL, \
         quantity BIGINT NOT NULL);",
    )
}

#[test]
fn a_seed_row_the_replica_refuses_refuses_the_boot() {
    for schema in [schema(), unsplit()] {
        let snapshot = Snapshot::new(
            &connetto_test_harness::ids::user(ALICE),
            schema.version(),
            ownerless_seed(),
        )
        .expect("serializes");
        let Err(refused) = ClientBuilder::new(schema, NeverDial::<Script>::default())
            .standalone(snapshot)
            .open_driven()
        else {
            panic!("a seed whose row the replica refuses must refuse the boot");
        };
        let ClientError::Standalone(StandaloneRefusal::SeedRefused { table }) = refused else {
            panic!("expected the seed refusal, got {refused}");
        };
        assert_eq!(table, "orders");
    }
}

#[test]
fn a_seed_that_is_no_diffset_is_refused_where_it_lands() {
    let garbage = zstd::encode_all(&b"not a diffset"[..], 3).expect("compress the seed");
    let snapshot = Snapshot::new(
        &connetto_test_harness::ids::user(ALICE),
        unsplit().version(),
        garbage,
    )
    .expect("serializes");
    assert!(matches!(
        ClientBuilder::new(unsplit(), NeverDial::<Script>::default())
            .standalone(snapshot)
            .open_driven(),
        Err(ClientError::Apply(_))
    ));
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
                &CapabilitySubject::new(connetto_core::test_support::share_link("key:a")),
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
    let mut live: LiveQuery<(i64, rosetta_uuid::Uuid, i64)> = client
        .live(Orders, connetto_client::Lifetime::Element)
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
        .live(OrderCount, connetto_client::Lifetime::Element)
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
    let mut groups: LiveGroups<rosetta_uuid::Uuid, i64> = client
        .live(OrdersByOwner, connetto_client::Lifetime::Element)
        .await
        .expect("watch the groups");
    let mut doubled: LiveRows<(i64, i64)> = client
        .live(DoubledQuantities, connetto_client::Lifetime::Element)
        .await
        .expect("watch the doubled quantities");
    assert_eq!(
        groups.map(),
        HashMap::from([
            (connetto_test_harness::ids::user(ALICE), 1),
            (connetto_test_harness::ids::user(BOB), 1)
        ])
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
        HashMap::from([
            (connetto_test_harness::ids::user(ALICE), 2),
            (connetto_test_harness::ids::user(BOB), 1)
        ])
    );
    assert_eq!(doubled.rows(), vec![(1, 10), (2, 14), (3, 2)]);
    pump.abort();
}

#[tokio::test]
async fn a_reset_restores_the_seed_while_live_queries_follow() {
    let (client, pump) = running();
    let client = client.client();
    let mut live: LiveQuery<(i64, rosetta_uuid::Uuid, i64)> = client
        .live(Orders, connetto_client::Lifetime::Element)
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
fn a_reset_and_a_colleague_call_on_a_replica_with_a_server_are_refused() {
    let mut connection = builder()
        .signed_in(support::held(ALICE))
        .open_driven()
        .expect("the replica opens");
    assert!(matches!(
        connection.reset_to_snapshot(),
        Err(ClientError::Standalone(StandaloneRefusal::NotStandalone))
    ));
    assert!(matches!(
        connection.write_as(
            &Colleague::person(&connetto_test_harness::ids::user(BOB)),
            |connection| insert_order(connection, 3, BOB)
        ),
        Err(ClientError::Standalone(StandaloneRefusal::NotStandalone))
    ));
}

fn insert_field(connection: &mut SqliteConnection, id: i64) -> diesel::QueryResult<usize> {
    diesel::insert_into(fields::table)
        .values((fields::id.eq(id), fields::body.eq("draft")))
        .execute(connection)
}

fn edit_field(
    connection: &mut SqliteConnection,
    id: i64,
    body: &str,
) -> diesel::QueryResult<usize> {
    diesel::update(fields::table.find(id))
        .set(fields::body.eq(body))
        .execute(connection)
}

fn field(connection: &mut SqliteConnection, id: i64) -> (String, Option<rosetta_uuid::Uuid>) {
    fields::table
        .find(id)
        .select((fields::body, fields::editor_id))
        .first(connection)
        .expect("read the field")
}

#[test]
fn a_colleague_write_skips_the_visitors_policy_and_fires_the_triggers() {
    let mut connection = open();
    connection
        .write_as(
            &Colleague::person(&connetto_test_harness::ids::user(BOB)),
            |connection| {
                insert_order(connection, 3, BOB)?;
                insert_field(connection, 1)?;
                edit_field(connection, 1, "bob's text")
            },
        )
        .expect("bob's write lands although the visitor's policy refuses it");
    assert_eq!(
        order_rows(connection.conn()),
        owned(&[SEEDED[0], SEEDED[1], (3, BOB, 1)])
    );
    assert_eq!(logged(connection.conn()), vec![3], "the log trigger fired");
    assert_eq!(
        field(connection.conn(), 1),
        (
            "bob's text".to_owned(),
            Some(connetto_test_harness::ids::user(BOB))
        ),
        "the claim trigger stamped the colleague as the editor"
    );
    assert!(
        insert_order(connection.conn(), 4, BOB).is_err(),
        "the visitor is alice again, so her policy refuses bob's order"
    );
}

#[test]
fn the_visitors_caller_is_restored_after_a_failing_colleague_call() {
    let mut connection = open();
    let failed = connection.write_as(
        &Colleague::person(&connetto_test_harness::ids::user(BOB)),
        |connection| {
            insert_order(connection, 3, BOB)?;
            insert_order(connection, 3, BOB)
        },
    );
    assert!(matches!(failed, Err(ClientError::Db(_))));
    assert_eq!(
        order_rows(connection.conn()),
        owned(&SEEDED),
        "the failed call left nothing"
    );
    assert!(
        insert_order(connection.conn(), 4, BOB).is_err(),
        "the visitor's policy judges as alice again"
    );
    insert_order(connection.conn(), 4, ALICE).expect("alice writes as herself");
}

#[test]
fn a_recorded_colleague_write_names_what_it_changed_under_logical_names() {
    let mut connection = open();
    let (written, changeset) = connection
        .write_as_recorded(
            &Colleague::person(&connetto_test_harness::ids::user(BOB)),
            |connection| insert_order(connection, 3, BOB).map(|_| "bob's order"),
        )
        .expect("bob's write lands");
    assert_eq!(written, "bob's order");
    let parsed = sqlite_diff_rs::ParsedDiffSet::parse(&changeset).expect("a changeset");
    let mut tables: Vec<&str> = parsed
        .table_schemas()
        .into_iter()
        .map(|schema| schema.name().as_str())
        .collect();
    tables.sort_unstable();
    assert_eq!(
        tables,
        ["order_log", "orders"],
        "the row and the row its trigger derived, under logical names"
    );
    let refused = connection.write_as_recorded(
        &Colleague::person(&connetto_test_harness::ids::user(BOB)),
        |connection| insert_order(connection, 3, BOB),
    );
    assert!(matches!(refused, Err(ClientError::Db(_))));
}

#[test]
fn a_recorded_colleague_write_that_changes_no_row_names_nothing() {
    let mut connection = open();
    let (updated, changeset) = connection
        .write_as_recorded(
            &Colleague::person(&connetto_test_harness::ids::user(BOB)),
            |connection| {
                diesel::update(orders::table.filter(orders::id.eq(999)))
                    .set(orders::quantity.eq(5))
                    .execute(connection)
            },
        )
        .expect("a write matching no row lands");
    assert_eq!(updated, 0);
    assert_eq!(changeset, Vec::<u8>::new());
}

#[test]
fn a_trigger_refuses_the_colleagues_write_to_a_field_the_visitor_holds() {
    let mut connection = open();
    connection
        .write_as(
            &Colleague::person(&connetto_test_harness::ids::user(BOB)),
            |connection| insert_field(connection, 1),
        )
        .expect("bob adds the field");
    connection
        .write(|connection| edit_field(connection, 1, "alice's text"))
        .expect("alice claims the field");
    let refused = connection.write_as(
        &Colleague::person(&connetto_test_harness::ids::user(BOB)),
        |connection| edit_field(connection, 1, "bob's text"),
    );
    assert!(
        matches!(refused, Err(ClientError::Db(_))),
        "got {refused:?}"
    );
    assert_eq!(
        field(connection.conn(), 1),
        (
            "alice's text".to_owned(),
            Some(connetto_test_harness::ids::user(ALICE))
        )
    );
}

#[tokio::test]
async fn a_colleague_write_reaches_a_live_query() {
    let (client, pump) = running();
    let client = client.client();
    let mut live: LiveQuery<(i64, rosetta_uuid::Uuid, i64)> = client
        .live(Orders, connetto_client::Lifetime::Element)
        .await
        .expect("watch orders");
    client
        .write_as(
            &Colleague::person(&connetto_test_harness::ids::user(BOB)),
            |connection| insert_order(connection, 3, BOB),
        )
        .await
        .expect("bob's order");
    within(live.changed()).await;
    assert_eq!(live.rows(), owned(&[SEEDED[0], SEEDED[1], (3, BOB, 1)]));
    pump.abort();
}

#[tokio::test]
async fn a_failing_colleague_write_through_a_running_client_lands_nothing() {
    let (client, pump) = running();
    let client = client.client();
    let failed = client
        .write_as(
            &Colleague::person(&connetto_test_harness::ids::user(BOB)),
            |connection| {
                insert_order(connection, 3, BOB)?;
                insert_order(connection, 1, BOB)
            },
        )
        .await;
    assert!(matches!(failed, Err(ClientError::Db(_))), "got {failed:?}");
    let rows: Vec<(i64, rosetta_uuid::Uuid, i64)> = client
        .live(Orders, connetto_client::Lifetime::Element)
        .await
        .expect("watch orders")
        .rows();
    assert_eq!(rows, owned(&SEEDED), "the failed call left nothing");
    pump.abort();
}

diesel::table! {
    notes (id) {
        id -> BigInt,
    }
}

diesel::table! {
    memos (id) {
        id -> BigInt,
    }
}

diesel::table! {
    tags (id) {
        id -> BigInt,
        label -> Text,
    }
}

/// A standalone replica of `notes`, which the installation kind may not
/// write, `memos`, which the signed-in kind may not write, and `tags`, whose
/// label the installation kind may not read.
fn open_split_grants() -> ConnettoConnection<Script> {
    open_empty(split_grants())
}

/// A standalone replica of `schema` holding no row.
fn open_empty(schema: SyncSchema) -> ConnettoConnection<Script> {
    let version = schema.version();
    let empty = zstd::encode_all(&[][..], 3).expect("compress the empty seed");
    ClientBuilder::new(schema, NeverDial::<Script>::default())
        .standalone(
            Snapshot::new(&connetto_test_harness::ids::user(ALICE), version, empty)
                .expect("the identity serializes"),
        )
        .open_driven()
        .expect("the standalone replica opens")
}

/// The schema of [`open_split_grants`].
fn split_grants() -> SyncSchema {
    SyncSchema::new(split_grants_bundle())
}

/// The bundle of [`split_grants`].
fn split_grants_bundle() -> connetto_core::schema::SchemaBundle {
    let roles = format!(
        "{}\nREVOKE INSERT, UPDATE, DELETE ON notes FROM bot_installation;\n\
         REVOKE SELECT ON tags FROM bot_installation;\n\
         GRANT SELECT (id) ON tags TO bot_installation;\n\
         REVOKE INSERT, UPDATE, DELETE ON memos FROM authenticated;",
        connetto_test_harness::FIXTURE_ROLES
    );
    connetto_test_harness::bundle(connetto_translate::Documents::new(
        "-- connetto:major 1
CREATE TABLE notes (id BIGINT PRIMARY KEY);
CREATE TABLE memos (id BIGINT PRIMARY KEY);
CREATE TABLE tags (id BIGINT PRIMARY KEY, label TEXT);",
        "",
        &roles,
        connetto_test_harness::FIXTURE_READER,
    ))
}

fn insert_note(connection: &mut SqliteConnection, id: i64) -> diesel::QueryResult<usize> {
    diesel::insert_into(notes::table)
        .values(notes::id.eq(id))
        .execute(connection)
}

fn insert_memo(connection: &mut SqliteConnection, id: i64) -> diesel::QueryResult<usize> {
    diesel::insert_into(memos::table)
        .values(memos::id.eq(id))
        .execute(connection)
}

/// A colleague's write is judged by the grants of its own kind, as
/// PostgreSQL judges it, so each kind writes the table it holds the grant
/// for and is refused the one revoked from it.
#[test]
fn a_colleague_writes_what_its_own_kind_may_write() {
    let mut connection = open_split_grants();
    let person = Colleague::person(&connetto_test_harness::ids::user(BOB));
    let app = Colleague::app(installation(), &list(&["memos"]));
    connection
        .write_as(&person, |connection| insert_note(connection, 1))
        .expect("a person may write notes");
    let refused = connection.write_as(&person, |connection| insert_memo(connection, 1));
    assert!(
        matches!(
            &refused,
            Err(ClientError::NotGranted { table, kind: connetto_core::CallerKind::Authenticated })
                if table == "memos"
        ),
        "a person may not write memos: {refused:?}"
    );
    connection
        .write_as(&app, |connection| insert_memo(connection, 2))
        .expect("an installation may write memos");
    let refused = connection.write_as(&app, |connection| insert_note(connection, 2));
    assert!(
        matches!(
            &refused,
            Err(ClientError::NotGranted { table, kind: connetto_core::CallerKind::BotInstallation })
                if table == "notes"
        ),
        "an installation may not write notes: {refused:?}"
    );
    let notes: Vec<i64> = notes::table
        .select(notes::id)
        .load(connection.conn())
        .expect("read notes");
    let memos: Vec<i64> = memos::table
        .select(memos::id)
        .load(connection.conn())
        .expect("read memos");
    assert_eq!((notes, memos), (vec![1], vec![2]));
}

/// A colleague is refused a write to a table its kind holds no grant on at
/// all, while the replica's own kind writes it.
#[test]
fn a_colleague_is_refused_a_table_its_kind_may_not_read() {
    let roles = format!(
        "{}\nREVOKE ALL ON notes FROM bot_installation;",
        connetto_test_harness::FIXTURE_ROLES
    );
    let mut connection = open_empty(SyncSchema::new(connetto_test_harness::bundle(
        connetto_translate::Documents::new(
            "-- connetto:major 1\nCREATE TABLE notes (id BIGINT PRIMARY KEY);",
            "",
            &roles,
            connetto_test_harness::FIXTURE_READER,
        ),
    )));
    let app = Colleague::app(installation(), &list(&["notes"]));
    let refused = connection.write_as(&app, |connection| insert_note(connection, 1));
    assert!(
        matches!(
            &refused,
            Err(ClientError::NotGranted { table, kind: connetto_core::CallerKind::BotInstallation })
                if table == "notes"
        ),
        "an installation holds no grant on notes: {refused:?}"
    );
    connection
        .write(|connection| insert_note(connection, 1))
        .expect("the replica's own kind may write notes");
}

/// A colleague's read is judged by the grants of its own kind too, inside
/// the call only.
#[test]
fn a_colleague_reads_what_its_own_kind_may_read() {
    let mut connection = open_split_grants();
    let person = Colleague::person(&connetto_test_harness::ids::user(BOB));
    let app = Colleague::app(installation(), &list(&["memos"]));
    let read = |connection: &mut SqliteConnection| {
        tags::table.select(tags::label).load::<String>(connection)
    };
    connection
        .write_as(&person, read)
        .expect("a person may read the labels");
    let refused = connection.write_as(&app, read);
    assert!(
        matches!(
            &refused,
            Err(ClientError::NotGranted { table, kind: connetto_core::CallerKind::BotInstallation })
                if table == "tags"
        ),
        "an installation may not read the labels: {refused:?}"
    );
    connection
        .write(read)
        .expect("the replica's own kind may read the labels");
}

/// The replica's own grants judge its writes again once a colleague's call
/// ends, even for the statement the colleague's call prepared.
#[test]
fn the_replica_kind_judges_again_after_a_colleague_call() {
    let mut connection = open_split_grants();
    let app = Colleague::app(installation(), &list(&["memos"]));
    connection
        .write_as(&app, |connection| insert_memo(connection, 1))
        .expect("an installation may write memos");
    let refused = connection.write(|connection| insert_memo(connection, 2));
    assert!(
        matches!(
            &refused,
            Err(ClientError::NotGranted { table, kind: connetto_core::CallerKind::Authenticated })
                if table == "memos"
        ),
        "the signed-in replica may not write memos: {refused:?}"
    );
}

/// A colleague of a kind whose copy records nothing for the role the bundle
/// names is refused the call, since nothing could judge its writes.
#[test]
fn a_colleague_whose_copy_records_nothing_for_its_role_writes_nothing() {
    let schema = SyncSchema::new(split_grants_bundle().with_kind_roles(
        connetto_core::KindRoles::default().with_role(
            connetto_core::CallerKind::BotInstallation,
            "nobody_translated",
        ),
    ));
    let mut connection = open_empty(schema);
    let app = Colleague::app(installation(), &list(&["memos"]));
    connection
        .write_as(&app, |connection| insert_memo(connection, 1))
        .expect_err("no refusals judge the installation");
    let memos: Vec<i64> = memos::table
        .select(memos::id)
        .load(connection.conn())
        .expect("read memos");
    assert!(memos.is_empty(), "the refused call wrote {memos:?}");
}

/// A bundle naming no roles refuses a colleague nothing.
#[test]
fn a_colleague_of_a_bundle_naming_no_roles_is_refused_nothing() {
    let mut connection = open_empty(support::bundle(
        "CREATE TABLE notes (id BIGINT PRIMARY KEY);",
    ));
    let app = Colleague::app(installation(), &list(&["notes"]));
    connection
        .write_as(&app, |connection| insert_note(connection, 1))
        .expect("nothing refuses the installation");
}

/// Only a missing grant is reported as one. A policy's refusal and an error
/// of the write itself reach the caller as they are.
#[test]
fn a_failure_that_is_no_missing_grant_reaches_the_caller_unchanged() {
    let mut connection = open();
    let refused = connection
        .write(|connection| insert_order(connection, 3, BOB))
        .expect_err("alice may not create bob's");
    assert!(
        matches!(&refused, ClientError::Db(_))
            && refused.to_string().contains("row-level security policy"),
        "the policy refusal is explicit: {refused:?}"
    );
    let failed = connection
        .write(|_| Err::<(), _>(diesel::result::Error::NotFound))
        .expect_err("the write fails");
    assert!(
        matches!(&failed, ClientError::Db(diesel::result::Error::NotFound)),
        "the write's own error: {failed:?}"
    );
}

#[test]
fn an_app_colleague_writes_as_its_installation() {
    let mut connection = open();
    let app = Colleague::app(installation(), &list(&["fields"]));
    connection
        .write_as(&app, |connection| {
            insert_field(connection, 1)?;
            edit_field(connection, 1, "the app's text")
        })
        .expect("the app's write lands");
    assert_eq!(
        field(connection.conn(), 1),
        (
            "the app's text".to_owned(),
            installation().installation().map(|pair| pair.id)
        ),
        "the claim trigger stamped the installation as the editor"
    );
}

#[test]
fn a_built_snapshot_boots_with_every_row_the_seed_wrote() {
    let snapshot = builder()
        .build_snapshot(&connetto_test_harness::ids::user(ALICE), |connection| {
            connection.write_as(
                &Colleague::person(&connetto_test_harness::ids::user(BOB)),
                |connection| {
                    insert_order(connection, 2, BOB)?;
                    insert_field(connection, 1)?;
                    edit_field(connection, 1, "bob's text")
                },
            )?;
            connection.write_as(
                &Colleague::person(&connetto_test_harness::ids::user(ALICE)),
                |connection| insert_order(connection, 1, ALICE),
            )?;
            Ok(())
        })
        .expect("the snapshot builds");
    let mut connection = builder()
        .standalone(snapshot)
        .open_driven()
        .expect("the built snapshot boots");
    assert_eq!(
        order_rows(connection.conn()),
        owned(&[(1, ALICE, 1), (2, BOB, 1)])
    );
    assert_eq!(
        logged(connection.conn()),
        vec![1, 2],
        "the rows the log trigger derived are in the seed"
    );
    assert_eq!(
        field(connection.conn(), 1),
        (
            "bob's text".to_owned(),
            Some(connetto_test_harness::ids::user(BOB))
        )
    );
}

/// A seed lays down as the tables' owner a row no signed-in caller may write,
/// while a person in the same seed is still refused it.
#[test]
fn a_seed_writes_as_the_owner_what_no_person_may_write() {
    let builder = || ClientBuilder::new(split_grants(), NeverDial::<Script>::default());
    let snapshot = builder()
        .build_snapshot(&connetto_test_harness::ids::user(ALICE), |seed| {
            seed.write_as_owner(|connection| insert_memo(connection, 1))?;
            let refused = seed.write_as(
                &Colleague::person(&connetto_test_harness::ids::user(BOB)),
                |connection| insert_memo(connection, 2),
            );
            assert!(
                matches!(&refused, Err(ClientError::NotGranted { table, .. }) if table == "memos"),
                "a person may not write memos in a seed: {refused:?}"
            );
            Ok(())
        })
        .expect("the snapshot builds");
    let mut connection = builder()
        .standalone(snapshot)
        .open_driven()
        .expect("the built snapshot boots");
    let memos: Vec<i64> = memos::table
        .select(memos::id)
        .load(connection.conn())
        .expect("read memos");
    assert_eq!(memos, [1]);
}

#[test]
fn a_seed_that_fails_builds_no_snapshot() {
    let built = builder().build_snapshot(&connetto_test_harness::ids::user(ALICE), |_| {
        Err(ClientError::Session("the seed refused".to_owned()))
    });
    assert!(
        matches!(&built, Err(ClientError::Session(reason)) if reason == "the seed refused"),
        "got {:?}",
        built.err()
    );
}

#[test]
fn a_snapshot_with_no_row_boots_empty_and_resets_empty() {
    let empty = Snapshot::new(
        &connetto_test_harness::ids::user(ALICE),
        schema().version(),
        seed(&[]),
    )
    .expect("the identity serializes");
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
    let snapshot = Snapshot::new(
        &connetto_test_harness::ids::user(ALICE),
        schema().version(),
        unreadable,
    )
    .expect("the identity serializes");
    assert!(matches!(
        builder().standalone(snapshot).open_driven(),
        Err(ClientError::Apply(_))
    ));
}

#[test]
fn a_seed_that_does_not_decompress_is_refused_at_open() {
    let snapshot = Snapshot::new(
        &connetto_test_harness::ids::user(ALICE),
        schema().version(),
        b"not zstd".to_vec(),
    )
    .expect("the identity serializes");
    assert!(matches!(
        builder().standalone(snapshot).open_driven(),
        Err(ClientError::Compression(_))
    ));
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

super::support::live_spec!(
    Orders,
    (i64, rosetta_uuid::Uuid, i64),
    connetto_client::LiveQuery<(i64, rosetta_uuid::Uuid, i64)>,
    orders::table.order(orders::id)
);

super::support::live_spec!(
    OrderCount,
    i64,
    connetto_client::LiveValue<i64>,
    connetto_client::Scalar::new(orders::table.count())
);

super::support::live_spec!(OrdersByOwner, (rosetta_uuid::Uuid, i64), connetto_client::LiveGroups<rosetta_uuid::Uuid, i64>, connetto_client::Groups::new(orders::table.group_by(orders::owner_id).select((orders::owner_id, diesel::dsl::count_star()))));

super::support::live_spec!(
    DoubledQuantities,
    (i64, i64),
    connetto_client::LiveRows<(i64, i64)>,
    connetto_client::Rows::new(
        orders::table
            .select((orders::id, orders::quantity * 2))
            .order(orders::id)
    )
);
