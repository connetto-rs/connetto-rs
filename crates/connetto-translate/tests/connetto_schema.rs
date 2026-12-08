//! The replica translation of connetto-schema, its core and the connetto layer.

use connetto_core::{CallerKind, auth::UnsetSettings, bots::UuidIds};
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
        .with_unset_settings(UnsetSettings::ALWAYS_BOUND.with_uuid_user());
    let bundle = translate::<String, UuidIds>(documents).expect("connetto-schema translates");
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
