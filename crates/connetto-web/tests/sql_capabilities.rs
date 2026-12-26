//! The SQL capabilities `SQLITE_WASM_RS_FLAGS` compiles into the browser's
//! SQLite, each proven by a query an application can write.

#![cfg(all(target_family = "wasm", target_os = "unknown"))]

use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Double, Nullable, Text};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

diesel::table! {
    /// An ordinary table.
    items (id) {
        /// Item identifier, the primary key.
        id -> BigInt,
        /// Item label, indexed.
        label -> Text,
    }
}

diesel::table! {
    /// A full-text table on the FTS3 module.
    notes3 (rowid) {
        /// Row identifier.
        rowid -> BigInt,
        /// Searched text.
        body -> Text,
    }
}

diesel::table! {
    /// A full-text table on the FTS4 module.
    notes4 (rowid) {
        /// Row identifier.
        rowid -> BigInt,
        /// Searched text.
        body -> Text,
    }
}

diesel::table! {
    /// The index samples `ANALYZE` stores.
    sqlite_stat4 (tbl, idx) {
        /// Sampled table.
        tbl -> Text,
        /// Sampled index.
        idx -> Text,
    }
}

diesel::table! {
    /// The compiled program of the statement in the hidden `stmt` column.
    bytecode (addr) {
        /// Instruction address.
        addr -> BigInt,
        /// Instruction name.
        opcode -> Text,
        /// The statement to compile.
        stmt -> Text,
    }
}

diesel::table! {
    /// The tables the statement in the hidden `stmt` column reads or writes.
    tables_used (name) {
        /// Table or index name.
        name -> Text,
        /// The statement to compile.
        stmt -> Text,
    }
}

diesel::table! {
    /// The raw pages of the database.
    sqlite_dbpage (pgno) {
        /// Page number, from 1.
        pgno -> BigInt,
        /// Page content.
        data -> Binary,
    }
}

diesel::table! {
    /// The connection's prepared statements.
    sqlite_stmt (sql) {
        /// Statement text.
        sql -> Text,
    }
}

#[diesel::declare_sql_function]
extern "SQL" {
    /// The square root.
    fn sqrt(x: Double) -> Double;
    /// The Soundex code of a word.
    fn soundex(word: Text) -> Text;
    /// The byte offset of the record a column is read from.
    fn sqlite_offset(column: Text) -> Nullable<BigInt>;
}

diesel::infix_operator!(Matches, " MATCH ", backend: diesel::sqlite::Sqlite);

/// `column MATCH query`.
fn matches<C: Expression<SqlType = Text>>(
    column: C,
    query: &str,
) -> Matches<C, diesel::dsl::AsExprOf<&str, Text>> {
    Matches::new(column, query.into_sql::<Text>())
}

fn open() -> SqliteConnection {
    let mut connection = SqliteConnection::establish(":memory:").expect("open a database");
    connection
        .batch_execute(
            "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
             CREATE INDEX items_by_label ON items (label);
             INSERT INTO items VALUES (1, 'lamp'), (2, 'desk'), (3, 'desk');",
        )
        .expect("create the items table");
    connection
}

#[wasm_bindgen_test]
fn math_functions_answer() {
    let root: f64 = diesel::select(sqrt(16.0))
        .get_result(&mut open())
        .expect("call sqrt");
    assert!((root - 4.0).abs() < f64::EPSILON, "sqrt(16) is {root}");
}

#[wasm_bindgen_test]
fn soundex_matches_words_that_sound_alike() {
    let codes: (String, String) = diesel::select((soundex("Robert"), soundex("Rupert")))
        .get_result(&mut open())
        .expect("call soundex");
    assert_eq!(codes, ("R163".to_owned(), "R163".to_owned()));
}

/// Under the standard query syntax `AND` is a searched word, so neither query
/// would find a row.
#[wasm_bindgen_test]
fn fts3_and_fts4_take_the_enhanced_query_syntax() {
    const QUERY: &str = "(red OR blue) AND shoe";
    let mut connection = open();
    connection
        .batch_execute(
            "CREATE VIRTUAL TABLE notes3 USING fts3(body);
             CREATE VIRTUAL TABLE notes4 USING fts4(body);
             INSERT INTO notes3 (rowid, body) VALUES (1, 'red shoe'), (2, 'blue hat');
             INSERT INTO notes4 (rowid, body) VALUES (1, 'red shoe'), (2, 'blue hat');",
        )
        .expect("create the full-text tables");

    let from_fts3: Vec<i64> = notes3::table
        .filter(matches(notes3::body, QUERY))
        .select(notes3::rowid)
        .load(&mut connection)
        .expect("search the FTS3 table");
    let from_fts4: Vec<i64> = notes4::table
        .filter(matches(notes4::body, QUERY))
        .select(notes4::rowid)
        .load(&mut connection)
        .expect("search the FTS4 table");
    assert_eq!((from_fts3, from_fts4), (vec![1], vec![1]));
}

#[wasm_bindgen_test]
fn analyze_samples_the_index() {
    let mut connection = open();
    connection.batch_execute("ANALYZE;").expect("analyze");
    let samples: i64 = sqlite_stat4::table
        .filter(sqlite_stat4::tbl.eq("items"))
        .filter(sqlite_stat4::idx.eq("items_by_label"))
        .count()
        .get_result(&mut connection)
        .expect("read the index samples");
    assert!(samples > 0, "ANALYZE stored no sample");
}

#[wasm_bindgen_test]
fn sqlite_offset_locates_a_record() {
    let offset: Option<i64> = items::table
        .find(1)
        .select(sqlite_offset(items::label))
        .get_result(&mut open())
        .expect("call sqlite_offset");
    assert!(offset.is_some_and(|offset| offset > 0), "got {offset:?}");
}

#[wasm_bindgen_test]
fn bytecode_and_tables_used_describe_a_statement() {
    const STATEMENT: &str = "SELECT id FROM items NOT INDEXED";
    let mut connection = open();
    let opcodes: Vec<String> = bytecode::table
        .filter(bytecode::stmt.eq(STATEMENT))
        .select(bytecode::opcode)
        .load(&mut connection)
        .expect("read the program");
    assert!(
        opcodes.iter().any(|opcode| opcode == "OpenRead"),
        "the program opens the table, got {opcodes:?}"
    );
    let tables: Vec<String> = tables_used::table
        .filter(tables_used::stmt.eq(STATEMENT))
        .select(tables_used::name)
        .load(&mut connection)
        .expect("read the tables used");
    assert_eq!(tables, ["items"]);
}

#[wasm_bindgen_test]
fn sqlite_dbpage_reads_the_first_page() {
    let page: Vec<u8> = sqlite_dbpage::table
        .find(1)
        .select(sqlite_dbpage::data)
        .get_result(&mut open())
        .expect("read page 1");
    assert!(page.starts_with(b"SQLite format 3\0"));
}

#[wasm_bindgen_test]
fn sqlite_stmt_lists_the_running_statement() {
    let statements: Vec<String> = sqlite_stmt::table
        .select(sqlite_stmt::sql)
        .load(&mut open())
        .expect("read the prepared statements");
    assert!(
        statements.iter().any(|sql| sql.contains("sqlite_stmt")),
        "got {statements:?}"
    );
}

/// Only `EXPLAIN` takes a function SQLite does not have, so running the
/// statement still fails.
#[wasm_bindgen_test]
fn explain_takes_an_unknown_function() {
    let mut connection = open();
    diesel::sql_query("EXPLAIN SELECT absent_function(label) FROM items")
        .execute(&mut connection)
        .expect("explain a call SQLite cannot make");
    assert!(
        diesel::sql_query("SELECT absent_function(label) FROM items")
            .execute(&mut connection)
            .is_err(),
        "the call itself is refused"
    );
}
