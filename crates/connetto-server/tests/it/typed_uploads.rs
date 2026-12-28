//! Uploads into columns whose declared type is not the one their value
//! travels in, against the real Postgres write target.
//!
//! The replica writes an enum label and a date as text, a `uuid` as sixteen
//! bytes, a boolean as an integer and a `NUMERIC(p,s)` as minor units, and a
//! domain in the form of its base type. Every case runs before one assertion,
//! so a failure lists every type that is wrong.
//!
//! Needs Docker, because the fixture starts its own Postgres.

use std::fmt::Write as _;
use std::sync::Arc;

use connetto_core::messages::{ControlMessage, MutationRejectReason};
use connetto_core::test_support::TestGrantChecker;
use connetto_server::{
    ManagerBuilder, Materializer, NoConnector, RuntimeWritableCatalog, loopback, pg_write_target,
};
use connetto_test_harness::{
    Client, ConnettoDefaults, Fixture, RosterAuth, RowValue, SeedSnapshot, WITHHELD_ID,
    insert_changeset,
};
use diesel::QueryableByName;
use diesel_async::RunQueryDsl;
use sqlite_diff_rs::{
    ChangeDelete, ChangeSet, ChangesetFormat, DiffOps, SimpleTable, Update, Value,
};

const TYPE_DDL: &str = "CREATE SCHEMA typed;\
    CREATE TYPE mood AS ENUM ('sad', 'happy');\
    CREATE DOMAIN mood_domain AS mood;\
    CREATE DOMAIN label AS TEXT CHECK (VALUE <> 'bad');\
    CREATE DOMAIN code3 AS VARCHAR(3);\
    CREATE DOMAIN amount AS NUMERIC;\
    CREATE DOMAIN money_amount AS NUMERIC(10,2) CHECK (VALUE < 1000);\
    CREATE DOMAIN positive AS INT CHECK (VALUE > 0);\
    CREATE DOMAIN uuid_domain AS UUID;\
    CREATE DOMAIN flag AS BOOLEAN;\
    CREATE DOMAIN day AS DATE;\
    CREATE DOMAIN moment AS TIMESTAMPTZ;\
    CREATE DOMAIN doc AS JSONB;\
    CREATE DOMAIN typed.\"Price\" AS money_amount;";

/// One column type, a value in the replica's form of it, and how Postgres
/// prints the value it stands for.
struct Case {
    declared: &'static str,
    value: RowValue,
    stored: &'static str,
}

const ID: &str = "00000000-0000-0000-0000-000000000007";
const MOMENT: &str = "2026-01-02 03:04:05.000000+00:00";

fn cases() -> Vec<Case> {
    let case = |declared, value, stored| Case {
        declared,
        value,
        stored,
    };
    let uuid = || Value::Blob(7_u128.to_be_bytes().to_vec());
    vec![
        case("mood", text("happy"), "happy"),
        case("mood_domain", text("happy"), "happy"),
        case("label", text("good"), "good"),
        case("code3", text("abc"), "abc"),
        case("amount", text("12.50"), "12.50"),
        case("amount", Value::Integer(5), "5"),
        case("money_amount", Value::Integer(1250), "12.50"),
        case("typed.\"Price\"", Value::Integer(1250), "12.50"),
        case("positive", Value::Integer(5), "5"),
        case("uuid", uuid(), ID),
        case("uuid_domain", uuid(), ID),
        case("flag", Value::Integer(1), "true"),
        case("day", text("2026-01-02"), "2026-01-02"),
        case("timestamptz", text(MOMENT), "2026-01-02 03:04:05+00"),
        case("moment", text(MOMENT), "2026-01-02 03:04:05+00"),
        case("doc", text("{\"a\": 1}"), "{\"a\": 1}"),
    ]
}

fn text(value: &str) -> RowValue {
    Value::Text(value.to_owned())
}

/// The first text cell of each row `sql` answers, joined by commas.
async fn cells(fixture: &Fixture, sql: &str) -> String {
    #[derive(QueryableByName)]
    struct Cell {
        #[diesel(sql_type = diesel::sql_types::Text)]
        cell: String,
    }
    let mut conn = fixture.admin().get().await.expect("an admin connection");
    let cells: Vec<Cell> = diesel::sql_query(sql)
        .load(&mut *conn)
        .await
        .expect("the read runs");
    let cells: Vec<String> = cells.into_iter().map(|row| row.cell).collect();
    cells.join(",")
}

/// A client writing the tables of `ddl` as `writable` allows.
async fn connect(fixture: &Fixture, ddl: &str, writable: RuntimeWritableCatalog) -> Client {
    fixture.setup(&[ddl]).await;
    let catalog = connetto_test_harness::catalog(ddl);
    let manager = ManagerBuilder::new(
        Materializer::builder(Arc::clone(&catalog))
            .with_write_catalog(writable)
            .build()
            .expect("build materializer"),
        SeedSnapshot,
        RosterAuth::granting("writer", crate::served_tables(ddl)).withholding(WITHHELD_ID),
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(fixture.admin().clone(), catalog),
    )
    .build();
    let (server_transport, client) = loopback();
    tokio::spawn(manager.serve(server_transport));
    let mut client = Client::new(client);
    client.handshake("writer").await;
    client
}

/// What the server answers the upload of `changeset` as sequence `seq`.
async fn answer(client: &mut Client, seq: u64, changeset: Vec<u8>) -> String {
    client.upload(seq, changeset).await;
    match client.next_control().await {
        ControlMessage::MutationApplied(_) => "applied".to_owned(),
        ControlMessage::MutationReject(reject) => match reject.reason {
            MutationRejectReason::Constraint { detail }
            | MutationRejectReason::Other { detail } => detail,
            reason => format!("{reason:?}"),
        },
        ControlMessage::MutationConflict(conflict) => {
            let row = conflict.server_row.map(|row| {
                let row: serde_json::Value =
                    serde_json::from_str(&row.row_json).expect("the row is JSON");
                row["body"].clone()
            });
            format!("conflict with {row:?}")
        }
        other => panic!("unexpected answer {other:?}"),
    }
}

/// The changeset writing `new` over `old` in `table`, keyed by its first
/// column.
fn update(table: &str, columns: &[&str], old: &[RowValue], new: &[RowValue]) -> Vec<u8> {
    let columns: Vec<(&str, &str)> = columns.iter().map(|name| (*name, "")).collect();
    let mut update = Update::<_, ChangesetFormat, String, Vec<u8>>::from(SimpleTable::new(
        table,
        &columns,
        &[0],
    ));
    for (index, (old, new)) in old.iter().zip(new).enumerate() {
        update = update
            .set(index, old.clone(), new.clone())
            .expect("set column");
    }
    ChangeSet::<SimpleTable, String, Vec<u8>>::new()
        .update(update)
        .build()
}

/// The changeset deleting `old` from `table`, keyed by its first column.
fn delete(table: &str, columns: &[&str], old: &[RowValue]) -> Vec<u8> {
    let columns: Vec<(&str, &str)> = columns.iter().map(|name| (*name, "")).collect();
    let mut delete =
        ChangeDelete::<_, String, Vec<u8>>::from(SimpleTable::new(table, &columns, &[0]));
    for (index, old) in old.iter().enumerate() {
        delete = delete.set(index, old.clone()).expect("set column");
    }
    ChangeSet::<SimpleTable, String, Vec<u8>>::new()
        .delete(delete)
        .build()
}

/// An inserted value is stored as the value of the column's declared type it
/// stands for, whatever form it travels in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_insert_stores_the_value_as_its_declared_type() {
    let fixture = Fixture::acquire().await;
    let cases = cases();
    let mut ddl = TYPE_DDL.to_owned();
    let mut writable = RuntimeWritableCatalog::builder();
    let tables: Vec<String> = (0..cases.len())
        .map(|index| format!("held_{index}"))
        .collect();
    for (table, case) in tables.iter().zip(&cases) {
        write!(
            ddl,
            "CREATE TABLE {table} (id INT PRIMARY KEY, v {});",
            case.declared
        )
        .expect("a string takes text");
        writable = writable.writable(table.as_str());
    }
    let mut client = connect(&fixture, &ddl, writable.build()).await;

    let mut wrong = Vec::new();
    for ((seq, table), case) in (1..).step_by(2).zip(&tables).zip(&cases) {
        let insert = |id, value| {
            insert_changeset(table, &["id", "v"], &[0], vec![Value::Integer(id), value])
        };
        let applied = answer(&mut client, seq, insert(1, case.value.clone())).await;
        let absent = answer(&mut client, seq + 1, insert(2, Value::Null)).await;
        let stored = cells(
            &fixture,
            &format!("SELECT coalesce(v::text, 'NULL') AS cell FROM {table} ORDER BY id"),
        )
        .await;
        if stored != format!("{},NULL", case.stored) {
            wrong.push((case.declared, applied, absent, stored));
        }
    }
    assert!(wrong.is_empty(), "stored wrongly: {wrong:#?}");
}

/// A value outside the declared type is refused with Postgres's own error,
/// one too long for its domain included, and nothing is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_outside_the_declared_type_is_refused_by_postgres() {
    let fixture = Fixture::acquire().await;
    let refused = [
        (
            "mood",
            text("angry"),
            "invalid input value for enum mood: \"angry\"",
        ),
        (
            "mood_domain",
            text("angry"),
            "invalid input value for enum mood: \"angry\"",
        ),
        (
            "label",
            text("bad"),
            "value for domain label violates check constraint \"label_check\"",
        ),
        (
            "code3",
            text("toolong"),
            "value too long for type character varying(3)",
        ),
        (
            "money_amount",
            Value::Integer(100_000),
            "value for domain money_amount violates check constraint \"money_amount_check\"",
        ),
        (
            "positive",
            Value::Integer(-1),
            "value for domain positive violates check constraint \"positive_check\"",
        ),
        (
            "day",
            text("someday"),
            "invalid input syntax for type date: \"someday\"",
        ),
        (
            "uuid_domain",
            Value::Blob(vec![1, 2]),
            "column \"v\" is of type uuid_domain but expression is of type bytea",
        ),
    ];
    let mut ddl = TYPE_DDL.to_owned();
    let mut writable = RuntimeWritableCatalog::builder();
    let tables: Vec<String> = (0..refused.len())
        .map(|index| format!("held_{index}"))
        .collect();
    for (table, (declared, ..)) in tables.iter().zip(&refused) {
        write!(
            ddl,
            "CREATE TABLE {table} (id INT PRIMARY KEY, v {declared});"
        )
        .expect("a string takes text");
        writable = writable.writable(table.as_str());
    }
    let mut client = connect(&fixture, &ddl, writable.build()).await;

    let mut wrong = Vec::new();
    for ((seq, table), (declared, value, expected)) in (1..).zip(&tables).zip(refused) {
        let insert = insert_changeset(table, &["id", "v"], &[0], vec![Value::Integer(1), value]);
        let detail = answer(&mut client, seq, insert).await;
        let stored = cells(&fixture, &format!("SELECT id::text AS cell FROM {table}")).await;
        if detail != expected || !stored.is_empty() {
            wrong.push((declared, detail, stored));
        }
    }
    assert!(wrong.is_empty(), "not refused as expected: {wrong:#?}");
}

/// A versioned row is found by a key or a version of any declared type, so an
/// update on the current version applies, one on a stale version reports the
/// row as it stands, now and on a redelivery, and a delete applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_versioned_row_is_found_by_its_declared_type() {
    let fixture = Fixture::acquire().await;
    let mut cases = cases();
    // Postgres has no `=` for a domain over an enum, not even with itself.
    cases.retain(|case| case.declared != "mood_domain");
    let mut ddl = TYPE_DDL.to_owned();
    let mut writable = RuntimeWritableCatalog::builder();
    let mut tables = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let declared = case.declared;
        let (keyed, versioned) = (format!("keyed_{index}"), format!("versioned_{index}"));
        write!(
            ddl,
            "CREATE TABLE {keyed} (v {declared} PRIMARY KEY, n INT, body TEXT);\
             CREATE TABLE {versioned} (id INT PRIMARY KEY, v {declared}, body TEXT);"
        )
        .expect("a string takes text");
        writable = writable
            .versioned(keyed.as_str(), "n")
            .versioned(versioned.as_str(), "v");
        let one = Value::Integer(1);
        tables.push((
            keyed,
            declared,
            ["v", "n", "body"],
            [case.value.clone(), one.clone()],
        ));
        tables.push((
            versioned,
            declared,
            ["id", "v", "body"],
            [one, case.value.clone()],
        ));
    }
    let mut client = connect(&fixture, &ddl, writable.build()).await;

    let mut wrong = Vec::new();
    let mut seq = 0;
    for (table, declared, columns, [key, version]) in tables {
        let row = |body: &str| [key.clone(), version.clone(), text(body)];
        let mut answers = Vec::new();
        for changeset in [
            insert_changeset(&table, &columns, &[0], row("first").to_vec()),
            update(&table, &columns, &row("first"), &row("second")),
        ] {
            seq += 1;
            answers.push(answer(&mut client, seq, changeset).await);
        }
        // Another writer moves the version, so the client's basis is stale.
        let moved = if columns[1] == "n" {
            "n = 2"
        } else {
            "v = NULL"
        };
        fixture
            .exec(&format!("UPDATE {table} SET {moved}, body = 'theirs'"))
            .await;
        let stale = update(&table, &columns, &row("second"), &row("third"));
        seq += 1;
        answers.push(answer(&mut client, seq, stale.clone()).await);
        fixture
            .exec(&format!("UPDATE {table} SET body = 'later'"))
            .await;
        answers.push(answer(&mut client, seq, stale).await);
        if columns[1] == "n" {
            seq += 1;
            let current = [key.clone(), Value::Integer(2), text("later")];
            answers.push(answer(&mut client, seq, delete(&table, &columns, &current)).await);
        }
        let left = cells(&fixture, &format!("SELECT body AS cell FROM {table}")).await;
        answers.push(left);

        let mut expected = vec![
            "applied",
            "applied",
            "conflict with Some(String(\"theirs\"))",
            "conflict with Some(String(\"later\"))",
        ];
        if columns[1] == "n" {
            expected.extend(["applied", ""]);
        } else {
            expected.push("later");
        }
        if answers != expected {
            wrong.push((table, declared, answers));
        }
    }
    assert!(wrong.is_empty(), "answered wrongly: {wrong:#?}");
}

/// A key or a version that is no value of its declared type refuses the
/// update naming what is wrong with it, and leaves the row as it stands.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_key_or_version_refuses_the_update() {
    let fixture = Fixture::acquire().await;
    let ddl = format!(
        "{TYPE_DDL}\
         CREATE TABLE by_uuid (v uuid PRIMARY KEY, n INT, body TEXT);\
         CREATE TABLE by_mood (v mood PRIMARY KEY, n INT, body TEXT);\
         CREATE TABLE at_moment (id INT PRIMARY KEY, v timestamptz, body TEXT);"
    );
    let writable = RuntimeWritableCatalog::builder()
        .versioned("by_uuid", "n")
        .versioned("by_mood", "n")
        .versioned("at_moment", "v")
        .build();
    let mut client = connect(&fixture, &ddl, writable).await;
    fixture
        .exec(&format!(
            "INSERT INTO by_uuid VALUES ('{ID}', 1, 'kept');\
             INSERT INTO by_mood VALUES ('happy', 1, 'kept');\
             INSERT INTO at_moment VALUES (1, '{MOMENT}', 'kept');"
        ))
        .await;

    let one = Value::Integer(1);
    let refused = [
        (
            "by_uuid",
            ["v", "n", "body"],
            [Value::Blob(vec![1, 2]), one.clone()],
            "column `v` expects 16-byte BLOB or hyphenated TEXT, got BLOB of length 2",
        ),
        (
            "by_mood",
            ["v", "n", "body"],
            [text("angry"), one.clone()],
            "invalid input value for enum mood: \"angry\"",
        ),
        (
            "at_moment",
            ["id", "v", "body"],
            [one, text("someday")],
            "column `v` expects timestamptz TEXT or NULL, got unparseable TEXT",
        ),
    ];
    for (seq, (name, columns, [key, version], expected)) in (1..).zip(refused) {
        let row = |body: &str| [key.clone(), version.clone(), text(body)];
        let changeset = update(name, &columns, &row("kept"), &row("changed"));
        let detail = answer(&mut client, seq, changeset).await;
        assert!(detail.contains(expected), "{name} answered {detail}");
        let left = cells(&fixture, &format!("SELECT body AS cell FROM {name}")).await;
        assert_eq!(left, "kept", "{name} is unchanged");
    }
}
