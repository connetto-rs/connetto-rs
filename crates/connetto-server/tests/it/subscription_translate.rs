//! Server-side handling of the client's SQLite-dialect subscription query:
//! reverse translation into the Postgres SQL that subql parses, placeholder
//! syntax included, with bind values riding the registration natively.
//!
//! The client speaks SQLite (the dialect it runs against its local replica)
//! and ships `?` placeholders with typed bind values. The server owns the
//! schema, so translation happens server-side on the AST, and the binds are
//! never rendered into SQL text: pg2sqlite maps the placeholder syntax to
//! `$N` and subql resolves the values at registration. These tests pin that
//! seam: a dialect-divergent query is actually rewritten, placeholders
//! translate as syntax, a missing bind fails registration cleanly, and an
//! unparseable query fails as `Translate` rather than reaching subql.

use connetto_core::CallerKind;
use connetto_core::messages::SqliteValue;
use connetto_server::{
    CallerMappings, Materializer, MaterializerError, NoConnector, ReadBudget, Registration,
    RequestCaller, RuntimeWritableCatalog, SeedPlan, subject_set_reach,
};

const PG_DDL: &str =
    "CREATE TABLE t (id INT PRIMARY KEY, name TEXT, amount INT, price FLOAT, tag BYTEA);";

static REQUEST: std::sync::LazyLock<subql::rlsish::Request> =
    std::sync::LazyLock::new(|| subql::rlsish::Request {
        role: "authenticated".to_owned(),
        settings: std::collections::BTreeMap::new(),
    });

fn person() -> RequestCaller<'static> {
    RequestCaller {
        kind: CallerKind::Authenticated,
        request: &REQUEST,
    }
}

fn materializer() -> Materializer {
    Materializer::builder(connetto_test_harness::catalog(PG_DDL))
        .build()
        .expect("build materializer")
}

#[test]
fn reverse_translates_a_dialect_divergent_function() {
    // SQLite `unicode(x)` reverse-translates to Postgres `ascii(x)`, proving the
    // translation actually fires and is dialect-aware rather than a passthrough.
    let pg = materializer()
        .translate_subscription("SELECT * FROM t WHERE unicode(name) > 65", None)
        .expect("translate")
        .sql
        .to_lowercase();
    assert!(
        pg.contains("ascii"),
        "expected ascii in translated SQL, got {pg}"
    );
    assert!(
        !pg.contains("unicode"),
        "unicode should be rewritten, got {pg}"
    );
}

#[test]
fn translates_plain_placeholders_to_numbered_parameters() {
    let pg = materializer()
        .translate_subscription("SELECT * FROM t WHERE amount > ? AND name = ?", None)
        .expect("translate")
        .sql;
    assert!(
        pg.contains("$1") && pg.contains("$2"),
        "bare placeholders number in textual order, got {pg}"
    );
    assert!(
        !pg.contains('?'),
        "no SQLite placeholder survives translation, got {pg}"
    );
}

#[test]
fn numbered_placeholders_keep_their_index_and_may_repeat() {
    let pg = materializer()
        .translate_subscription("SELECT * FROM t WHERE amount > ?1 AND id < ?1", None)
        .expect("translate")
        .sql;
    assert_eq!(
        pg.matches("$1").count(),
        2,
        "both `?1` references keep parameter one, got {pg}",
    );
}

#[test]
fn mixed_placeholders_follow_the_sqlite_assignment_rule() {
    // A bare `?` takes one greater than the largest index assigned so far, so
    // `?` after `?2` becomes `$3`.
    let pg = materializer()
        .translate_subscription("SELECT * FROM t WHERE amount > ?2 AND id < ?", None)
        .expect("translate")
        .sql;
    assert!(
        pg.contains("$2") && pg.contains("$3"),
        "bare placeholder numbers past the explicit one, got {pg}",
    );
}

#[test]
fn placeholder_inside_string_literal_is_not_a_bind() {
    let pg = materializer()
        .translate_subscription("SELECT * FROM t WHERE name = '?'", None)
        .expect("translate")
        .sql;
    assert!(
        pg.contains("'?'"),
        "a question mark inside a string literal is data, got {pg}",
    );
}

#[test]
fn register_sqlite_rejects_a_missing_bind() {
    // Placeholder pairing is subql's job now: a `$1` with no bind behind it
    // fails registration, not translation.
    let mut mat = materializer();
    match mat.register_sqlite(
        1,
        person(),
        "SELECT * FROM t WHERE amount > ?",
        &[],
        ReadBudget::new(core::time::Duration::from_secs(5)),
    ) {
        Err(MaterializerError::Register(_)) => {}
        Err(other) => panic!("expected a registration error, got {other:?}"),
        Ok(_) => panic!("a placeholder without a bind must not register"),
    }
}

#[test]
fn register_sqlite_classifies_translated_query() {
    let mut mat = materializer();
    let agg = mat
        .register_sqlite(
            1,
            person(),
            "SELECT COUNT(*) FROM t",
            &[],
            ReadBudget::new(core::time::Duration::from_secs(5)),
        )
        .expect("register aggregate");
    assert!(
        matches!(&agg.registration, Registration::Computed(cap) if matches!(cap.seed, SeedPlan::Fold { .. })),
        "COUNT(*) should classify as a fold subscription after translation",
    );

    let row = mat
        .register_sqlite(
            2,
            person(),
            "SELECT * FROM t WHERE amount > ?",
            &[SqliteValue::Integer(0)],
            ReadBudget::new(core::time::Duration::from_secs(5)),
        )
        .expect("register row");
    assert!(
        matches!(row.registration, Registration::Row(_)),
        "a bound row filter should classify as a row subscription after translation",
    );
    assert!(
        row.pg_sql.contains("$1"),
        "the registration carries the translated parameterized SQL, got {}",
        row.pg_sql,
    );
}

#[test]
fn register_sqlite_accepts_a_real_bind() {
    // Float binds ride natively as typed values. Under the old literal
    // substitution they were rejected outright.
    let mut mat = materializer();
    let row = mat
        .register_sqlite(
            1,
            person(),
            "SELECT * FROM t WHERE price > ?",
            &[SqliteValue::Real(1.5)],
            ReadBudget::new(core::time::Duration::from_secs(5)),
        )
        .expect("a REAL bind registers");
    assert!(matches!(row.registration, Registration::Row(_)));
}

#[test]
fn register_sqlite_accepts_a_blob_bind() {
    // Blob binds resolve through subql's hex literal round trip.
    let mut mat = materializer();
    let row = mat
        .register_sqlite(
            1,
            person(),
            "SELECT * FROM t WHERE tag = ?",
            &[SqliteValue::Blob(vec![0xde, 0xad, 0xbe, 0xef])],
            ReadBudget::new(core::time::Duration::from_secs(5)),
        )
        .expect("a BLOB bind registers");
    assert!(matches!(row.registration, Registration::Row(_)));
}

/// A replica stores a `uuid` as sixteen bytes, which is what the client binds,
/// so the registration has to read the bind as the `uuid` it stands for.
#[test]
fn register_sqlite_reads_a_uuid_blob_bind_as_the_uuid() {
    const DDL: &str = "CREATE TABLE u (id UUID PRIMARY KEY, name TEXT);";
    let mut mat: Materializer<_, NoConnector> =
        Materializer::builder(connetto_test_harness::catalog(DDL))
            .with_write_catalog(RuntimeWritableCatalog::default())
            .with_caller(
                CallerMappings::of::<String>(
                    connetto_test_harness::FIXTURE_READER,
                    connetto_core::KindRoles::defaults(),
                    connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
                )
                .expect("the deployment description builds"),
            )
            .with_read_connector(NoConnector)
            .build()
            .expect("the catalog parses");
    let id = uuid::Uuid::from_u128(7);
    let row = mat
        .register_sqlite(
            1,
            person(),
            "SELECT * FROM u WHERE id = ?",
            &[SqliteValue::Blob(id.as_bytes().to_vec())],
            ReadBudget::new(core::time::Duration::from_secs(5)),
        )
        .expect("a uuid blob bind registers");
    assert!(matches!(row.registration, Registration::Row(_)));
}

/// A replica stores an enum label, a date and a timestamp as text and a
/// boolean as an integer, which is what the client binds, so a change matches
/// a subscription by the value its bind stands for, an enum comparing in the
/// enum's own order.
#[test]
fn a_change_matches_a_bind_by_the_value_its_column_stores() {
    const DDL: &str = "CREATE TYPE typed_state AS ENUM ('draft', 'done'); \
                       CREATE TABLE typed (id INT PRIMARY KEY, state typed_state NOT NULL, \
                       day DATE NOT NULL, flag BOOLEAN NOT NULL, at TIMESTAMPTZ NOT NULL);";
    let row = [
        ("id", "1"),
        ("state", "done"),
        ("day", "2026-01-02"),
        ("flag", "t"),
        ("at", "2026-01-02 03:04:05+00"),
    ];
    let mut feed = connetto_test_harness::change_feed::ChangeFeed::default();
    let table = feed.table("typed", &["id"]);
    let event = feed.one(table.insert(&row));
    let mut wrong = Vec::new();
    for (sqlite_sql, bind, matches) in [
        (
            "SELECT * FROM typed WHERE state = ?",
            SqliteValue::Text("done".to_owned()),
            true,
        ),
        (
            "SELECT * FROM typed WHERE state = ?",
            SqliteValue::Text("draft".to_owned()),
            false,
        ),
        (
            "SELECT * FROM typed WHERE state > ?",
            SqliteValue::Text("draft".to_owned()),
            true,
        ),
        (
            "SELECT * FROM typed WHERE day = ?",
            SqliteValue::Text("2026-01-02".to_owned()),
            true,
        ),
        (
            "SELECT * FROM typed WHERE day = ?",
            SqliteValue::Text("2026-01-03".to_owned()),
            false,
        ),
        (
            "SELECT * FROM typed WHERE flag = ?",
            SqliteValue::Integer(1),
            true,
        ),
        (
            "SELECT * FROM typed WHERE flag = ?",
            SqliteValue::Integer(0),
            false,
        ),
        (
            "SELECT * FROM typed WHERE at = ?",
            SqliteValue::Text("2026-01-02 03:04:05.000000+00:00".to_owned()),
            true,
        ),
    ] {
        let mut mat: Materializer = Materializer::builder(connetto_test_harness::catalog(DDL))
            .build()
            .expect("the catalog parses");
        let outcome = mat
            .register_sqlite(
                1,
                person(),
                sqlite_sql,
                core::slice::from_ref(&bind),
                ReadBudget::new(core::time::Duration::from_secs(5)),
            )
            .map_err(|err| err.to_string())
            .and_then(|_| {
                mat.replay_match(&event, 1)
                    .map(|matched| matched.is_some())
                    .map_err(|err| err.to_string())
            });
        if outcome != Ok(matches) {
            wrong.push(format!("{sqlite_sql} with {bind:?}: {outcome:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn register_sqlite_rejects_unparseable_query() {
    let mut mat = materializer();
    match mat.register_sqlite(
        1,
        person(),
        "SELECT ((( FROM",
        &[],
        ReadBudget::new(core::time::Duration::from_secs(5)),
    ) {
        Err(MaterializerError::Translate(_)) => {}
        Err(other) => panic!("expected a translation error, got {other:?}"),
        Ok(_) => panic!("unparseable query must not register"),
    }
}

#[test]
fn registers_the_exact_shape_diesel_renders() {
    // diesel's SQLite rendering emits backtick-quoted identifiers, the
    // complete column list as an explicit projection, a parenthesized WHERE
    // with a `?` bind, and any ORDER BY the app added. This is the wire shape
    // every typed live query produces, so it must register end to end, and
    // its translation must be parameterized Postgres SQL with double-quoted
    // identifiers.
    //
    // A bare ORDER BY changes nothing about which rows are in the answer, so
    // since subql `0832db4` (U12) the ordered and unordered statements both
    // register as row subscriptions and the replica applies the ordering at
    // local execution. Only LIMIT or OFFSET moves a query to a read tier.
    let mut mat = materializer();
    let reg = mat
        .register_sqlite(
            1,
            person(),
            "SELECT `t`.`id`, `t`.`name`, `t`.`amount`, `t`.`price`, `t`.`tag` FROM `t` \
             WHERE (`t`.`amount` > ?) ORDER BY `t`.`id`",
            &[SqliteValue::Integer(0)],
            ReadBudget::new(core::time::Duration::from_secs(5)),
        )
        .expect("diesel-rendered shape registers");
    assert!(
        matches!(&reg.registration, Registration::Row(_)),
        "the diesel shape with a bare ORDER BY stays a row subscription (U12)",
    );
    assert!(
        reg.pg_sql.contains("$1") && !reg.pg_sql.contains('`') && !reg.pg_sql.contains('?'),
        "the translation is parameterized Postgres SQL, got {}",
        reg.pg_sql,
    );
}

/// Pins the R60 defect closure: a "latest N" query with ORDER BY and LIMIT but
/// no WHERE predicate used to register as a filterless row subscription, which
/// synced the whole table forever and disabled eviction. It must now register as
/// a read-tier computed subscription (`SeedPlan::Snapshot`), never as `Row`.
#[test]
fn latest_n_row_query_registers_as_snapshot_not_row() {
    let mut mat = Materializer::builder(connetto_test_harness::catalog(PG_DDL))
        .build()
        .expect("build materializer");
    let reg = mat
        .register(1, "SELECT * FROM t ORDER BY id DESC LIMIT 3")
        .expect("register");
    assert!(
        matches!(&reg, Registration::Computed(cap) if matches!(cap.seed, SeedPlan::Snapshot)),
        "ORDER BY + LIMIT without WHERE must register as Computed(Snapshot), not Row",
    );
    assert!(
        !matches!(reg, Registration::Row(_)),
        "ORDER BY + LIMIT must never register as a row subscription",
    );
}

/// **Every aggregate connetto serves has to survive the reverse translation.**
///
/// A client's query reaches `register_sqlite` in the SQLite dialect, so an
/// aggregate whose name the reverse translator does not recognise is refused
/// before subql ever sees it, and the client is told only `subscription
/// refused`. That is not hypothetical: a pg2sqlite revision refused `var_pop`,
/// `var_samp`, `stddev_pop` and `stddev_samp` as names PostgreSQL does not have,
/// which took out the whole variance family and was caught by one Docker-gated
/// aggregate test rather than here.
///
/// The list is the nine the materializer classifies, plus `variance` and
/// `stddev`, PostgreSQL's own aliases for `var_samp` and `stddev_samp`, which a
/// client is equally free to write.
#[test]
fn every_aggregate_survives_the_reverse_translation() {
    let mat = materializer();
    for name in [
        "COUNT",
        "SUM",
        "AVG",
        "MIN",
        "MAX",
        "VAR_POP",
        "VAR_SAMP",
        "STDDEV_POP",
        "STDDEV_SAMP",
        "VARIANCE",
        "STDDEV",
    ] {
        let query = format!("SELECT {name}(amount) FROM t");
        let pg = mat
            .translate_subscription(&query, None)
            .unwrap_or_else(|err| panic!("{name} has to survive the translation: {err}"))
            .sql;
        assert!(
            pg.to_uppercase().contains(name),
            "{name} should reach Postgres under its own name, got {pg}"
        );
    }
}

/// The mirror's own spelling has to be the one pg2sqlite reads back as a
/// membership over the delimited setting, and the obvious spelling is not.
///
/// A bare `instr` search reverse translates as a position query and the
/// set-valued guard refuses it, which cost this feature a wrong upstream
/// report. The authority for the shape is pg2sqlite's `src/impls/idioms.rs`,
/// so this asserts against the translator rather than against a literal: a
/// change there fails here instead of silently widening what the mirror
/// admits.
#[test]
fn the_subject_set_reach_reverses_to_the_membership_it_came_from() {
    const DDL: &str = "CREATE TABLE members (member TEXT NOT NULL);";
    let materializer: Materializer<_, NoConnector> =
        Materializer::builder(connetto_test_harness::catalog(DDL))
            .with_write_catalog(RuntimeWritableCatalog::default())
            .with_caller(
                CallerMappings::of::<String>(
                    connetto_test_harness::FIXTURE_READER,
                    connetto_core::KindRoles::defaults(),
                    connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
                )
                .expect("the deployment description builds"),
            )
            .with_read_connector(NoConnector)
            .build()
            .expect("the catalog parses");
    let reach = subject_set_reach("current_app_subjects", "member", ',');
    let pg = materializer
        .translate_subscription(&format!("SELECT * FROM members WHERE {reach}"), None)
        .expect("the mirror's own spelling has to translate")
        .sql;
    assert!(
        pg.contains("member = ANY(string_to_array(current_setting('app.subjects'), ','))"),
        "the reach has to read back as the membership it stands for, got {pg}"
    );
}
