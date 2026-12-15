//! The replica translation of connetto-schema, its core and the connetto layer.

use connetto_core::{CallerKind, auth::UnsetSettings};
use connetto_translate::{Documents, translate};

/// The login the server reads as, holding every caller kind's role.
const READER: &str = "\nCREATE ROLE connetto_reader LOGIN NOINHERIT;\n\
    GRANT anon, authenticated, bot, bot_installation, delegated TO connetto_reader \
    WITH INHERIT FALSE, SET TRUE;\n";

#[test]
fn the_core_and_the_layer_translate_without_their_seed_rows() {
    let schema = format!(
        "-- connetto:major 1\n{}{}",
        connetto_schema_source::slices().expect("core slices"),
        connetto_schema_source::layer_slices().expect("layer slices")
    );
    let roles = connetto_schema_source::bootstrap().expect("core roles")
        + &connetto_schema_source::layer_bootstrap().expect("layer roles")
        + READER;
    let documents = Documents::new(&schema, "", &roles, "connetto_reader")
        .with_unset_settings(UnsetSettings::ALWAYS_BOUND);
    let bundle = translate::<String>(documents).expect("connetto-schema translates");
    for kind in CallerKind::ALL {
        let ddl = bundle.copy(kind).replica_ddl();
        let seeds: Vec<&str> = ddl
            .lines()
            .filter(|line| {
                line.starts_with("INSERT INTO") && !line.starts_with("INSERT INTO pg2sqlite_")
            })
            .collect();
        assert!(
            seeds.is_empty(),
            "the {kind:?} replica seeds rows the server owns: {seeds:#?}"
        );
    }
}

#[test]
fn a_deployment_over_core_holds_the_core_tables_its_policies_read() {
    let core = connetto_schema_source::schema().expect("core");
    let schema = "-- connetto:major 1\n\
        CREATE TABLE notes (id UUID PRIMARY KEY, team_namespace_id UUID NOT NULL, \
        team_id UUID NOT NULL);\n";
    let policies = "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;\n\
        CREATE POLICY notes_read ON notes FOR SELECT TO authenticated USING (EXISTS (\
        SELECT 1 FROM team_members member \
        WHERE member.team_namespace_id = notes.team_namespace_id \
        AND member.team_id = notes.team_id \
        AND member.user_id = current_setting('app.user_id', true)::uuid));\n";
    // The roles a deployment's migration creates, which core creates already.
    let roles = "CREATE ROLE anon NOLOGIN;\nCREATE ROLE authenticated NOLOGIN;\n\
        CREATE ROLE bot_installation NOLOGIN;\nCREATE ROLE bot NOLOGIN;\n\
        CREATE ROLE delegated NOLOGIN;\n\
        GRANT SELECT ON notes TO authenticated;\n"
        .to_owned()
        + READER;
    let documents = Documents::new(schema, policies, &roles, "connetto_reader")
        .with_unset_settings(UnsetSettings::ALWAYS_BOUND)
        .with_core(&core);
    let bundle = translate::<String>(documents).expect("the deployment translates over core");
    let ddl = bundle.copy(CallerKind::Authenticated).replica_ddl();
    for table in ["notes", "team_members"] {
        assert!(ddl.contains(table), "the replica holds {table}");
    }
    assert!(
        !ddl.contains("connetto_writers"),
        "the replica holds no layer table"
    );
}
