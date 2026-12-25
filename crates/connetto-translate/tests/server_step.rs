//! The translation step over a leased PostgreSQL 18 cluster.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use connetto_core::{CallerKind, KindRoles, ReplicaCopy};
use connetto_translate::{
    Acknowledgements, Artifact, Documents, SchemaError, ServerStep, StepReport, TierSource,
    WarningPlace, cap_policies, export_tier, export_tier_on_server, roles_beside, translate,
    with_registry,
};
use diesel::connection::SimpleConnection;
use diesel::{Connection, ConnectionResult, PgConnection, QueryDsl, RunQueryDsl};
use pg_diesel::test_support::{Lease, Pool};
use sql_traits::traits::{DatabaseLike, TableLike};
use sqlparser::ast::Statement;
use sqlparser::dialect::SQLiteDialect;
use sqlparser::parser::Parser;

diesel::table! {
    /// The databases of the cluster.
    pg_catalog.pg_database (oid) {
        /// The row identifier.
        oid -> diesel::sql_types::Oid,
        /// The name of the database.
        datname -> diesel::sql_types::Text,
    }
}

diesel::table! {
    /// The roles of the cluster.
    pg_catalog.pg_roles (oid) {
        /// The row identifier.
        oid -> diesel::sql_types::Oid,
        /// The name of the role.
        rolname -> diesel::sql_types::Text,
    }
}

static POOL: LazyLock<Pool> = LazyLock::new(|| {
    Pool::from_env(env!("CARGO_TARGET_TMPDIR")).expect("the cluster count is a number")
});

const OWNER: &str = "app_owner";
const READER: &str = "app_reader";

const SCHEMA: &str = "-- connetto:major 1\n\
    CREATE TABLE notes (id UUID PRIMARY KEY, owner UUID NOT NULL, body TEXT);\n\
    CREATE TABLE words (id UUID PRIMARY KEY, word TEXT);";

const POLICIES: &str = "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\n\
    CREATE POLICY notes_p ON notes FOR ALL USING \
      (owner = NULLIF(current_setting('app.user_id', true), '')::uuid);";

const ROLES: &str = "CREATE ROLE app_owner NOLOGIN;\n\
    CREATE ROLE app_reader LOGIN;\n\
    CREATE ROLE anon NOLOGIN;\n\
    CREATE ROLE authenticated NOLOGIN;\n\
    CREATE ROLE bot_installation NOLOGIN;\n\
    CREATE ROLE bot NOLOGIN;\n\
    CREATE ROLE delegated NOLOGIN;\n\
    GRANT anon, authenticated, bot_installation, bot, delegated TO app_reader \
      WITH INHERIT FALSE, SET TRUE;\n\
    GRANT USAGE ON SCHEMA public TO anon, authenticated, bot_installation, bot, delegated;\n\
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public \
      TO anon, authenticated, bot_installation, bot, delegated;";

fn documents() -> Documents<'static> {
    Documents::new(SCHEMA, POLICIES, ROLES, READER)
}

/// What the server of [`documents`] reads its catalog from, `extra` applied
/// last.
fn applied_sql(extra: &str) -> String {
    let cap = cap_policies(SCHEMA, POLICIES).expect("the cap is generated");
    [&with_registry(SCHEMA), ROLES, POLICIES, &cap, extra].join(";\n")
}

/// A leased cluster beside the databases and roles it held at the start.
struct Server {
    lease: Lease,
    held: BTreeSet<String>,
}

impl Server {
    fn lease() -> Self {
        let lease = POOL.lease().expect("a PostgreSQL 18 cluster");
        let held = held(&lease);
        Self { lease, held }
    }

    fn connect(&self) -> impl FnMut(&str) -> ConnectionResult<PgConnection> + '_ {
        |database| PgConnection::establish(&self.lease.url(database))
    }

    fn run(&self, step: ServerStep<'_>) -> Result<StepReport, SchemaError> {
        step.run::<String>(self.connect())
    }

    /// Apply `sql` to the maintenance database, for good.
    fn prepare(&mut self, sql: &str) {
        self.lease
            .admin()
            .expect("an admin connection")
            .batch_execute(sql)
            .expect("the cluster is prepared");
        self.held = held(&self.lease);
    }

    #[track_caller]
    fn assert_left_as_found(&self) {
        assert_eq!(held(&self.lease), self.held);
    }
}

/// The databases and the roles of the leased cluster.
fn held(lease: &Lease) -> BTreeSet<String> {
    let mut connection = lease.admin().expect("an admin connection");
    let databases = pg_database::table
        .select(pg_database::datname)
        .load::<String>(&mut connection)
        .expect("the databases are listed");
    let roles = pg_roles::table
        .select(pg_roles::rolname)
        .load::<String>(&mut connection)
        .expect("the roles are listed");
    databases
        .into_iter()
        .map(|database| format!("database {database}"))
        .chain(roles.into_iter().map(|role| format!("role {role}")))
        .collect()
}

/// The owner of each table of `artifact`'s catalog.
fn owners(artifact: &Artifact) -> Vec<(String, String)> {
    let catalog = artifact.catalog().expect("the catalog assembles");
    let mut owners: Vec<(String, String)> = catalog
        .tables()
        .map(|table| {
            let owner = table.owner(&catalog).expect("the owner is looked up");
            (
                table.table_name().to_owned(),
                owner.expect("every table has an owner").to_owned(),
            )
        })
        .collect();
    owners.sort_unstable();
    owners
}

fn example(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../examples")
        .join(path)
}

#[test]
fn a_read_artifact_holds_the_bundle_the_sql_and_the_owned_catalog() {
    let server = Server::lease();
    let applied = applied_sql("");
    let step = ServerStep::new(documents(), &applied, OWNER, &["public"]);
    let written = server.run(step).expect("the step runs").artifact;
    let artifact =
        Artifact::from_bytes(&written.to_bytes("key"), "key").expect("the artifact is read");

    assert_eq!(artifact.version(), written.version());
    assert_eq!(artifact.major().get(), 1);
    assert_eq!(artifact.server_version() / 10_000, 18);
    assert!(
        artifact
            .extensions()
            .iter()
            .any(|extension| extension.name == "plpgsql" && !extension.version.is_empty()),
        "{:?}",
        artifact.extensions()
    );
    assert_eq!(artifact.schema_sql(), with_registry(SCHEMA));
    assert_eq!(
        artifact.cap_policies(),
        cap_policies(SCHEMA, POLICIES).expect("the cap is generated")
    );
    assert!(artifact.tier_exports().is_empty());
    let signed_in = artifact.bundle().copy(CallerKind::Authenticated);
    assert!(signed_in.tables().iter().any(|table| table == "notes"));

    let owners = owners(&artifact);
    let names: Vec<&str> = owners.iter().map(|(table, _)| table.as_str()).collect();
    assert!(names.contains(&"notes"), "{names:?}");
    assert!(names.contains(&"connetto_bots"), "{names:?}");
    assert!(owners.iter().all(|(_, owner)| owner == OWNER), "{owners:?}");
    server.assert_left_as_found();
}

#[test]
fn the_shared_placement_and_the_tier_leave_the_version_alone() {
    let server = Server::lease();
    let applied = applied_sql("");
    let step = ServerStep::new(documents(), &applied, OWNER, &["public"]);
    let plain = server.run(step).expect("the plain step runs").artifact;

    let directory = tempfile::tempdir().expect("a directory");
    let schema = directory.path().join("schema.sql");
    let source = directory.path().join("tier.sql");
    let history = directory.path().join("history");
    std::fs::write(&schema, SCHEMA).expect("the schema is written");
    std::fs::write(&source, "CREATE TABLE drafts (id BIGINT PRIMARY KEY);")
        .expect("the tier is written");
    export_tier_on_server(
        server.connect(),
        "postgres",
        &schema,
        &source,
        &history,
        false,
    )
    .expect("the tier is exported");
    let tier = TierSource::new(&source, &history);
    let artifact = server
        .run(step.with_shared(&["words"]).with_tier(&tier))
        .expect("the step runs")
        .artifact;

    assert_eq!(artifact.version(), plain.version());
    let bundle = artifact.bundle();
    let copy = bundle.copy(CallerKind::Authenticated);
    assert_eq!(copy.shared_tables(), ["words"]);
    assert!(copy.shared_layout().is_some());
    assert_eq!(
        artifact
            .tier_exports()
            .values()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [bundle.local_tier_ddl().expect("the bundle has a tier")]
    );
    assert_eq!(
        bundle.tier_history().first_with_tier(),
        Some(artifact.major())
    );
    server.assert_left_as_found();
}

#[test]
fn a_refused_statement_is_reported_and_nothing_is_left_behind() {
    let server = Server::lease();
    let applied = applied_sql("CREATE TABLE broken (id missing_type)");
    let step = ServerStep::new(documents(), &applied, OWNER, &["public"]);
    let refusal = server.run(step).expect_err("the type does not exist");
    assert!(
        matches!(&refusal, SchemaError::Server { statement, .. }
            if statement == "CREATE TABLE broken (id missing_type)"),
        "{refusal}"
    );
    server.assert_left_as_found();
}

#[test]
fn a_role_the_cluster_holds_is_refused_and_kept() {
    let mut server = Server::lease();
    server.prepare("CREATE ROLE delegated NOLOGIN");
    let applied = applied_sql("");
    let step = ServerStep::new(documents(), &applied, OWNER, &["public"]);
    let refusal = server.run(step).expect_err("the role exists");
    assert!(
        matches!(&refusal, SchemaError::Server { statement, .. }
            if statement == "CREATE ROLE delegated NOLOGIN"),
        "{refusal}"
    );
    server.assert_left_as_found();
}

#[test]
fn a_document_that_resets_its_role_returns_to_the_owner() {
    let server = Server::lease();
    let applied =
        applied_sql("SET ROLE anon; RESET ROLE; CREATE TABLE after_reset (id INT); SET ROLE anon");
    // PostgreSQL lets a role take only the roles it is a member of.
    // The catalog's SQL creates `anon` too, under other words.
    let roles = format!("{ROLES}\nGRANT anon TO app_owner;")
        .replace("CREATE ROLE anon NOLOGIN", "CREATE ROLE anon");
    let documents = Documents::new(SCHEMA, POLICIES, &roles, READER);
    let step = ServerStep::new(documents, &applied, OWNER, &["public"]);
    let artifact = server.run(step).expect("the step runs").artifact;
    assert!(
        owners(&artifact).contains(&("after_reset".to_owned(), OWNER.to_owned())),
        "{:?}",
        owners(&artifact)
    );
}

#[test]
fn the_template_brings_its_extensions_into_the_artifact() {
    let mut server = Server::lease();
    server.prepare("CREATE DATABASE app_template TEMPLATE template0");
    server.connect()("app_template")
        .expect("the template is reached")
        .batch_execute("CREATE EXTENSION citext")
        .expect("the template takes the extension");
    let applied = applied_sql("CREATE TABLE tags (tag citext)");
    let step =
        ServerStep::new(documents(), &applied, OWNER, &["public"]).with_template("app_template");
    let artifact = server.run(step).expect("the step runs").artifact;
    let names: Vec<&str> = artifact
        .extensions()
        .iter()
        .map(|extension| extension.name.as_str())
        .collect();
    assert_eq!(names, ["citext", "plpgsql"]);
    server.assert_left_as_found();
}

#[test]
fn an_acknowledgement_no_warning_answers_refuses_the_step() {
    let server = Server::lease();
    let applied = applied_sql("");
    let acknowledged =
        Acknowledgements::new().with(WarningPlace::table("notes"), "nothing warns here");
    let step = ServerStep::new(documents(), &applied, OWNER, &["public"])
        .with_acknowledgements(&acknowledged);
    assert!(matches!(
        server.run(step),
        Err(SchemaError::Unacknowledged(_))
    ));
    server.assert_left_as_found();
}

#[test]
fn an_unreachable_server_is_reported_by_its_database() {
    let applied = applied_sql("");
    let step = ServerStep::new(documents(), &applied, OWNER, &["public"]);
    let refusal = step
        .run::<String>(|_| PgConnection::establish("host=/nonexistent dbname=none"))
        .expect_err("no server listens there");
    assert!(
        matches!(&refusal, SchemaError::Connect { database, .. } if database == "postgres"),
        "{refusal}"
    );
}

/// A `connect` for a step that must refuse before it reaches a server.
fn no_server(_: &str) -> ConnectionResult<PgConnection> {
    panic!("the step refuses before it connects")
}

#[test]
fn documents_that_do_not_hold_are_refused_before_a_server_is_reached() {
    let applied = applied_sql("");
    let broken = "not a Postgres document";
    let step = |documents| ServerStep::new(documents, &applied, OWNER, &["public"]);
    let refusal = |step: ServerStep<'_>| {
        step.run::<String>(no_server)
            .expect_err("the step refuses its documents")
    };

    let one_role = KindRoles::default().with_role(CallerKind::Bot, "anon");
    assert!(matches!(
        refusal(step(documents().with_kind_roles(&one_role))),
        SchemaError::Deployment(_)
    ));
    assert!(matches!(
        refusal(step(documents()).with_shared(&["absent"])),
        SchemaError::SharedTableUndeclared { .. }
    ));
    for documents in [
        Documents::new(SCHEMA, broken, ROLES, READER),
        Documents::new(SCHEMA, POLICIES, broken, READER),
    ] {
        assert!(matches!(
            refusal(step(documents)),
            SchemaError::Translate(_)
        ));
    }
    assert!(matches!(
        refusal(ServerStep::new(documents(), broken, OWNER, &["public"])),
        SchemaError::Translate(_)
    ));

    let directory = tempfile::tempdir().expect("a directory");
    let source = directory.path().join("tier.sql");
    let tier = TierSource::new(&source, directory.path());
    assert!(matches!(
        refusal(step(documents()).with_tier(&tier)),
        SchemaError::Io(_)
    ));
    std::fs::write(&source, broken).expect("the tier is written");
    assert!(matches!(
        refusal(step(documents()).with_tier(&tier)),
        SchemaError::Translate(_)
    ));
}

#[test]
fn a_tier_export_is_refused_before_a_server_is_reached() {
    let directory = tempfile::tempdir().expect("a directory");
    let schema = directory.path().join("schema.sql");
    let tier = directory.path().join("tier.sql");
    let refusal = || {
        export_tier_on_server(no_server, OWNER, &schema, &tier, directory.path(), true)
            .expect_err("the export is refused")
    };
    assert!(matches!(refusal(), SchemaError::Io(_)));
    std::fs::write(&schema, "CREATE TABLE notes (id INT);").expect("the schema is written");
    assert!(matches!(refusal(), SchemaError::Major(_)));
    std::fs::write(&schema, SCHEMA).expect("the schema is written");
    assert!(matches!(refusal(), SchemaError::Io(_)));
    std::fs::write(&tier, "not a Postgres document").expect("the tier is written");
    assert!(matches!(refusal(), SchemaError::Translate(_)));
}

/// Whichever connection of a step fails, the step reports it and leaves
/// nothing behind.
#[test]
fn a_connection_lost_at_any_point_leaves_nothing_behind() {
    let server = Server::lease();
    let directory = tempfile::tempdir().expect("a directory");
    let source = directory.path().join("tier.sql");
    let ddl = "CREATE TABLE drafts (id BIGINT PRIMARY KEY);";
    std::fs::write(&source, ddl).expect("the tier is written");
    let tier = TierSource::new(&source, directory.path());
    let applied = applied_sql("");
    let step = ServerStep::new(documents(), &applied, OWNER, &["public"])
        .with_shared(&["words"])
        .with_tier(&tier);
    let mut connect = server.connect();
    let mut reached = 0;
    loop {
        let mut left = reached;
        let outcome = step.run::<String>(|database| {
            if left == 0 {
                return PgConnection::establish("host=/nonexistent dbname=none");
            }
            left -= 1;
            connect(database)
        });
        server.assert_left_as_found();
        match outcome {
            Err(SchemaError::Connect { .. }) => reached += 1,
            // Every connection was given, and the tier has no export yet.
            Err(SchemaError::MissingExport { .. }) => break,
            other => panic!("after {reached} connections: {other:?}"),
        }
    }
    // One for the cluster, two for the catalog, one per translation.
    assert_eq!(reached, 6);
}

#[test]
fn a_session_that_refuses_the_owner_role_is_reported() {
    let server = Server::lease();
    let applied = applied_sql("");
    let step = ServerStep::new(documents(), &applied, OWNER, &["public"]);
    let mut connect = server.connect();
    let refusal = step
        .run::<String>(|database| {
            let mut connection = connect(database)?;
            if database != "postgres" {
                // An aborted transaction refuses whatever follows.
                connection
                    .batch_execute("BEGIN; SELECT 1 / 0")
                    .expect_err("the division fails");
            }
            Ok(connection)
        })
        .expect_err("the session refuses");
    assert!(
        matches!(&refusal, SchemaError::Server { statement, .. }
            if statement.starts_with("SET SESSION AUTHORIZATION")),
        "{refusal}"
    );
    server.assert_left_as_found();
}

#[test]
fn a_catalog_the_owner_may_not_read_is_reported() {
    let mut server = Server::lease();
    let applied = applied_sql("");
    for (template, revoked) in [
        (
            "no_setting",
            "EXECUTE ON FUNCTION current_setting(text) FROM PUBLIC",
        ),
        ("no_extension", "SELECT ON pg_extension FROM PUBLIC"),
        ("no_table", "SELECT ON pg_class FROM PUBLIC"),
    ] {
        server.prepare(&format!("CREATE DATABASE {template} TEMPLATE template0"));
        server.connect()(template)
            .expect("the template is reached")
            .batch_execute(&format!("REVOKE {revoked}"))
            .expect("the read is revoked");
        // Policies read a setting through the function the first case revokes.
        let step =
            ServerStep::new(documents(), &applied, OWNER, &["public"]).with_template(template);
        let refusal = server.run(step).expect_err("the catalog is not readable");
        assert!(
            matches!(refusal, SchemaError::CatalogRead(_)),
            "{template}: {refusal}"
        );
        server.assert_left_as_found();
    }
}

#[test]
fn a_missing_server_template_or_owner_is_reported() {
    let server = Server::lease();
    let applied = applied_sql("");
    let step = ServerStep::new(documents(), &applied, OWNER, &["public"]).with_template("absent");
    assert!(matches!(server.run(step), Err(SchemaError::Server { .. })));
    server.assert_left_as_found();

    let directory = tempfile::tempdir().expect("a directory");
    let schema = directory.path().join("schema.sql");
    let tier = directory.path().join("tier.sql");
    std::fs::write(&schema, SCHEMA).expect("the schema is written");
    std::fs::write(&tier, "CREATE TABLE drafts (id INT);").expect("the tier is written");
    assert!(matches!(
        export_tier_on_server(
            |_| PgConnection::establish("host=/nonexistent dbname=none"),
            "postgres",
            &schema,
            &tier,
            directory.path(),
            true
        ),
        Err(SchemaError::Connect { .. })
    ));
    assert!(matches!(
        export_tier_on_server(
            server.connect(),
            "absent",
            &schema,
            &tier,
            directory.path(),
            true
        ),
        Err(SchemaError::Server { .. })
    ));
    server.assert_left_as_found();
}

/// A role the step cannot drop, since something outside the step came to
/// depend on it, is reported once the step's work is done.
#[test]
fn a_role_that_cannot_be_dropped_is_reported() {
    let server = Server::lease();
    let applied = applied_sql("");
    let step = ServerStep::new(documents(), &applied, OWNER, &["public"]);
    let mut connect = server.connect();
    let mut hold = |schema: &str, role: &str| {
        connect("postgres")?
            .batch_execute(&format!(
                "CREATE SCHEMA IF NOT EXISTS {schema} AUTHORIZATION {role}"
            ))
            .expect("the role is held");
        Ok::<_, diesel::ConnectionError>(())
    };
    let refusal = step
        .run::<String>(|database| {
            if database != "postgres" {
                hold("held_by_owner", OWNER)?;
            }
            server.connect()(database)
        })
        .expect_err("the owner role is held");
    assert!(
        matches!(&refusal, SchemaError::Server { statement, .. }
            if statement == "DROP ROLE \"app_owner\""),
        "{refusal}"
    );

    let directory = tempfile::tempdir().expect("a directory");
    let schema = directory.path().join("schema.sql");
    let tier = directory.path().join("tier.sql");
    std::fs::write(&schema, SCHEMA).expect("the schema is written");
    std::fs::write(
        &tier,
        "CREATE ROLE \"Drafter\"; CREATE TABLE drafts (id INT);",
    )
    .expect("the tier is written");
    let refusal = export_tier_on_server(
        |database| {
            if database != "postgres" {
                hold("held_by_drafter", "\"Drafter\"")?;
            }
            server.connect()(database)
        },
        "postgres",
        &schema,
        &tier,
        directory.path(),
        false,
    )
    .expect_err("the tier's role is held");
    assert!(
        matches!(&refusal, SchemaError::Server { statement, .. }
            if statement == "DROP ROLE \"Drafter\""),
        "{refusal}"
    );
    // The role is still there, so the next export cannot create it.
    let refusal = export_tier_on_server(
        server.connect(),
        "postgres",
        &schema,
        &tier,
        directory.path(),
        false,
    )
    .expect_err("the tier's role exists");
    assert!(
        matches!(&refusal, SchemaError::Server { statement, .. }
            if statement == "CREATE ROLE \"Drafter\""),
        "{refusal}"
    );
}

#[test]
fn a_refused_translation_is_reported_and_nothing_is_left_behind() {
    let server = Server::lease();
    let schema = format!("{SCHEMA}\nCREATE TEMPORARY TABLE scratch (id INT PRIMARY KEY);");
    let refused = Documents::new(&schema, POLICIES, ROLES, READER);
    let applied = applied_sql("");
    let step = ServerStep::new(refused, &applied, OWNER, &["public"]).with_shared(&["scratch"]);
    assert!(matches!(server.run(step), Err(SchemaError::Translate(_))));
    server.assert_left_as_found();

    let undeclared = SCHEMA.replace("-- connetto:major 1", "");
    let undeclared = Documents::new(&undeclared, POLICIES, ROLES, READER);
    let step = ServerStep::new(undeclared, &applied, OWNER, &["public"]);
    assert!(matches!(server.run(step), Err(SchemaError::Major(_))));
    server.assert_left_as_found();

    let directory = tempfile::tempdir().expect("a directory");
    let schema = directory.path().join("schema.sql");
    let source = directory.path().join("tier.sql");
    std::fs::write(&schema, SCHEMA).expect("the schema is written");
    std::fs::write(
        &source,
        "CREATE TABLE drafts (id INT PRIMARY KEY); \
         ALTER TABLE drafts ENABLE ROW LEVEL SECURITY; \
         ALTER TABLE drafts RENAME TO drafts_v2;",
    )
    .expect("the tier is written");
    assert!(matches!(
        export_tier_on_server(
            server.connect(),
            "postgres",
            &schema,
            &source,
            directory.path(),
            false
        ),
        Err(SchemaError::Translate(_))
    ));
    server.assert_left_as_found();
}

#[test]
fn a_history_that_does_not_load_refuses_the_step() {
    let server = Server::lease();
    let schema = SCHEMA.replace("major 1", "major 2");
    let directory = tempfile::tempdir().expect("a directory");
    let schema_path = directory.path().join("schema.sql");
    let source = directory.path().join("tier.sql");
    let history = directory.path().join("history");
    std::fs::write(&schema_path, &schema).expect("the schema is written");
    std::fs::write(&source, "CREATE TABLE drafts (id INT PRIMARY KEY);")
        .expect("the tier is written");
    export_tier_on_server(
        server.connect(),
        "postgres",
        &schema_path,
        &source,
        &history,
        false,
    )
    .expect("the tier is exported");
    std::fs::write(history.join("1.sql"), "not an export").expect("the broken export is written");
    let tier = TierSource::new(&source, &history);
    let documents = Documents::new(&schema, POLICIES, ROLES, READER);
    let applied = applied_sql("");
    let step = ServerStep::new(documents, &applied, OWNER, &["public"]).with_tier(&tier);
    server
        .run(step)
        .expect_err("the first export does not load");
    server.assert_left_as_found();
}

/// What `copy` creates, in order, each table with its columns and their types.
///
/// PostgreSQL stores an expression under its own spelling, so the text of two
/// equal policies may differ.
fn objects(copy: &ReplicaCopy) -> Vec<String> {
    Parser::parse_sql(&SQLiteDialect {}, copy.replica_ddl())
        .expect("the replica parses")
        .iter()
        .map(|statement| match statement {
            Statement::CreateTable(table) => {
                let columns: Vec<String> = table
                    .columns
                    .iter()
                    .map(|column| format!("{} {}", column.name, column.data_type))
                    .collect();
                format!("table {} ({})", table.name, columns.join(", "))
            }
            Statement::CreateView(view) => format!("view {}", view.name),
            Statement::CreateTrigger(trigger) => {
                format!("trigger {} on {:?}", trigger.name, trigger.table_name)
            }
            other => other.to_string(),
        })
        .collect()
}

/// The demo deployment over connetto-schema's core gives the objects the
/// documents give without a server.
#[test]
fn the_demo_deployment_translates_as_it_does_without_a_server() {
    let server = Server::lease();
    let core = connetto_schema_source::schema().expect("connetto-schema's core");
    let documents = Documents::new(
        connetto_demo_deployment::SCHEMA_SQL,
        connetto_demo_deployment::POLICIES_SQL,
        connetto_demo_deployment::ROLES_SQL,
        connetto_demo_deployment::READER_ROLE,
    )
    .with_core(&core);
    let cap = cap_policies(documents.schema(), documents.policies()).expect("the cap");
    let roles = roles_beside(&core, documents.roles()).expect("the roles parse");
    let applied = [
        core.as_str(),
        &with_registry(documents.schema()),
        &roles,
        documents.policies(),
        &cap,
    ]
    .join(";\n");
    let acknowledged = Acknowledgements::new().with_core().with(
        WarningPlace::table("team_notes"),
        "an anonymous caller reads none",
    );
    let schemas = ["public", "authz", "authz_private", "authz_write"];
    let step = ServerStep::new(documents, &applied, "postgres", &schemas)
        .with_acknowledgements(&acknowledged);
    let artifact = server.run(step).expect("the step runs").artifact;
    let local = translate::<String>(documents).expect("the documents translate");
    for kind in CallerKind::ALL {
        let (stepped, plain) = (artifact.bundle().copy(kind), local.copy(kind));
        assert_eq!(objects(stepped), objects(plain), "{kind}");
        assert_eq!(stepped.tables(), plain.tables(), "{kind}");
        assert_eq!(stepped.policy_tables(), plain.policy_tables(), "{kind}");
        assert_eq!(stepped.policy_views(), plain.policy_views(), "{kind}");
        assert_eq!(stepped.helper_tables(), plain.helper_tables(), "{kind}");
    }
    server.assert_left_as_found();
}

#[test]
fn the_committed_tier_exports_are_what_a_server_translates() {
    let server = Server::lease();
    let schema = example("deployment/schema.sql");
    for demo in ["demo-support", "wasm-smoke"] {
        let tier = example(demo).join("frontend.sql");
        let history = example(demo).join("tier_history");
        export_tier_on_server(server.connect(), "postgres", &schema, &tier, &history, true)
            .unwrap_or_else(|refusal| panic!("{demo}: {refusal}"));
    }
    server.assert_left_as_found();
}

#[test]
fn a_stale_tier_export_is_refused_and_a_run_refreshes_it() {
    let server = Server::lease();
    let directory = tempfile::tempdir().expect("a directory");
    let schema = directory.path().join("schema.sql");
    let tier = directory.path().join("tier.sql");
    let history = directory.path().join("history");
    std::fs::write(&schema, SCHEMA).expect("the schema is written");
    std::fs::write(
        &tier,
        "CREATE TABLE drafts (id BIGINT PRIMARY KEY, body TEXT);",
    )
    .expect("the tier is written");
    std::fs::create_dir(&history).expect("the history is created");
    std::fs::write(history.join("1.sql"), "CREATE TABLE drafts (id INTEGER);")
        .expect("the stale export is written");
    let export = |check| {
        export_tier_on_server(
            server.connect(),
            "postgres",
            &schema,
            &tier,
            &history,
            check,
        )
    };
    assert!(matches!(
        export(true),
        Err(SchemaError::StaleExport { major: 1, .. })
    ));
    export(false).expect("the export is written");
    export_tier(&schema, &tier, &history, true)
        .expect("the tier translates alike with and without a server");
    server.assert_left_as_found();
}
