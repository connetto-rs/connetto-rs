//! The option set a second translator starts from to build the replica
//! connetto ships.

use connetto_core::DERIVED_WRITE_FUNCTION;
use connetto_core::schema::ACTING_ROLE_FUNCTION;
use connetto_translate::{
    Documents, KindRoles, UnsetSettings, cap_policies, query_options, replica_options, translate,
    with_registry,
};
use pg2sqlite::prelude::{Pg2Sqlite, Pg2SqliteOptions};

const READER: &str = "connetto_reader";

const SCHEMA: &str = "-- connetto:major 1
CREATE TABLE notes (id UUID PRIMARY KEY, owner UUID NOT NULL, body TEXT NOT NULL);
CREATE TABLE note_log (
    id UUID PRIMARY KEY DEFAULT uuidv4(),
    note_id UUID NOT NULL REFERENCES notes (id)
);
CREATE FUNCTION log_note() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO note_log (note_id) VALUES (NEW.id);
    RETURN NEW;
END;
$$;
CREATE TRIGGER notes_log AFTER INSERT ON notes FOR EACH ROW EXECUTE FUNCTION log_note();
INSERT INTO notes (id, owner, body) VALUES (
    '00000000-0000-4000-8000-000000000001',
    '00000000-0000-4000-8000-000000000002',
    'seed'
);
";

const POLICIES: &str = "ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
CREATE POLICY notes_own ON notes TO authenticated
    USING (owner = current_setting('app.user_id', true)::uuid);
";

const ROLES: &str = "CREATE ROLE connetto_reader LOGIN NOINHERIT;
CREATE ROLE anon NOLOGIN;
CREATE ROLE authenticated NOLOGIN;
CREATE ROLE bot_installation NOLOGIN;
CREATE ROLE bot NOLOGIN;
CREATE ROLE delegated NOLOGIN;
GRANT anon, authenticated, bot_installation, bot, delegated TO connetto_reader
    WITH INHERIT FALSE, SET TRUE;
GRANT SELECT, INSERT, UPDATE, DELETE ON notes TO authenticated;
GRANT SELECT, INSERT ON note_log TO authenticated;
";

/// A deployment's own layers over the exported set give the replica the bundle
/// ships, so no option of that replica stays private to connetto.
#[test]
fn a_deployment_over_the_exported_set_builds_the_shipped_replica() {
    let bundle = translate::<String>(
        Documents::new(SCHEMA, POLICIES, ROLES, READER)
            .with_unset_settings(UnsetSettings::ALWAYS_BOUND),
    )
    .expect("the deployment translates");
    let shipped = bundle.replica().replica_ddl();
    for function in [ACTING_ROLE_FUNCTION, DERIVED_WRITE_FUNCTION] {
        assert!(shipped.contains(function), "the replica calls {function}");
    }

    let server =
        query_options::<String>(READER, KindRoles::defaults(), UnsetSettings::ALWAYS_BOUND)
            .expect("the deployment's description holds");
    let layered = server.get_session_variables().iter().cloned().fold(
        replica_options()
            .with_deployment(server.get_deployment().expect("a deployment").clone())
            .with_seed_rows_omitted(),
        Pg2SqliteOptions::with_session_variable,
    );
    let schema = with_registry(SCHEMA);
    let cap = cap_policies(SCHEMA, POLICIES).expect("the cap generates");
    let built = [schema.as_str(), ROLES, POLICIES, &cap]
        .into_iter()
        .try_fold(Pg2Sqlite::default(), Pg2Sqlite::sql)
        .expect("the documents parse")
        .translate(&layered)
        .expect("the documents translate under the exported set")
        .iter()
        .map(|statement| format!("{statement};"))
        .collect::<Vec<_>>()
        .join("\n");
    assert_eq!(built, shipped);
}
