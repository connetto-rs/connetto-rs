//! R91 and R118: the person's app side of core's bot registry.
//!
//! Against the in-process client and a local replica holding core's
//! registry columns, `install` writes core's installation rows beside the
//! app's membership row in the app's one `write`, so the one uploaded change
//! carries both, and `store_registration_code` stores only the SHA-256 of a
//! minted code for an app. Against a server serving core, a code expiring
//! past core's hour and the device skew is refused by the server.

use std::time::Duration;

use super::support::captured_tables;
use connetto_client::bots::{Install, RegistrationCode, install, store_registration_code};
use connetto_client::{ClientBuilder, ClientError, ConnettoConnection};
use connetto_core::auth::NamespacedId;
use connetto_schema::{
    app_installations, app_registration_codes, apps, installation_optional_tables, users,
};
use connetto_server::LoopbackTransport;
use connetto_test_harness::Fixture;
use connetto_test_harness::invitations::RegistryServer;
use diesel::prelude::*;
use sha2::{Digest, Sha256};

/// The columns of core's registry tables the client writes and reads, with
/// the app's membership table beside them. A uuid column declares no type,
/// so SQLite stores what diesel writes unconverted.
const DDL: &str = "\
CREATE TABLE membership (installation TEXT PRIMARY KEY, member TEXT NOT NULL); \
CREATE TABLE users (id PRIMARY KEY, owned_namespace_id NOT NULL); \
CREATE TABLE apps (namespace_id NOT NULL, id NOT NULL, organization_namespace_id NOT NULL, organization_id NOT NULL, PRIMARY KEY (namespace_id, id)); \
CREATE TABLE app_registration_codes (namespace_id NOT NULL, id NOT NULL, app_namespace_id NOT NULL, app_id NOT NULL, organization_namespace_id NOT NULL, organization_id NOT NULL, code_hash BLOB NOT NULL, created_by_id NOT NULL, expires_at TEXT NOT NULL, PRIMARY KEY (namespace_id, id)); \
CREATE TABLE app_installations (namespace_id NOT NULL, id NOT NULL, app_namespace_id NOT NULL, app_id NOT NULL, organization_namespace_id NOT NULL, organization_id NOT NULL, accepted_version INTEGER NOT NULL, PRIMARY KEY (namespace_id, id)); \
CREATE TABLE installation_optional_tables (installation_namespace_id NOT NULL, installation_id NOT NULL, organization_namespace_id NOT NULL, organization_id NOT NULL, table_name TEXT NOT NULL, PRIMARY KEY (installation_namespace_id, installation_id, table_name));";

diesel::table! {
    /// The app's membership row, written beside core's in the add.
    membership (installation) {
        /// The installation the membership belongs to.
        installation -> Text,
        /// The member the installation serves.
        member -> Text,
    }
}

/// The in-process client, offline, so a written change stays local.
fn client() -> ConnettoConnection<LoopbackTransport> {
    ClientBuilder::<LoopbackTransport>::new(
        super::support::bundle(DDL),
        super::support::NeverDial::<LoopbackTransport>::default(),
    )
    .open_driven()
    .expect("the builder opens offline")
}

/// The pair `label` names in `namespace`.
fn pair(namespace: &str, label: &str) -> NamespacedId {
    NamespacedId {
        namespace_id: connetto_test_harness::ids::user(namespace),
        id: connetto_test_harness::ids::user(label),
    }
}

/// The installation every offline test writes, accepting `optional_tables`.
///
/// # Errors
///
/// What [`Install::new`] refuses.
fn installation(optional_tables: Vec<String>) -> Result<Install, ClientError> {
    Install::new(
        pair("admin-namespace", "inst-1"),
        pair("admin-namespace", "app-1"),
        pair("admin-namespace", "org-1"),
        1,
        optional_tables,
    )
}

/// Write `add` and the app's membership row for it in one `write`.
fn add(
    client: &mut ConnettoConnection<LoopbackTransport>,
    add: &Install,
) -> Result<(), ClientError> {
    client.write(|connection| {
        install(connection, add)?;
        diesel::insert_into(membership::table)
            .values((
                membership::installation.eq(add.installation().id.to_string()),
                membership::member.eq("admin".to_owned()),
            ))
            .execute(connection)
            .map(drop)
    })
}

/// `install` writes core's rows beside the app's membership row in the app's
/// local transaction, so the one uploaded change carries both.
#[tokio::test]
async fn install_lands_connettos_rows_and_the_membership_row_as_one_change() {
    let mut client = client();
    let written = installation(vec!["resources".to_owned()]).expect("one table, named once");
    add(&mut client, &written).expect("the add transaction commits");
    let seq = client
        .push()
        .await
        .expect("the push records the change")
        .expect("a non-empty changeset records");
    let replica = client.conn();
    let tables = captured_tables(replica, seq);
    for table in [
        "app_installations",
        "installation_optional_tables",
        "membership",
    ] {
        assert!(
            tables.contains(&table.to_owned()),
            "the change names {table}: {tables:?}"
        );
    }
    let installations: Vec<(
        rosetta_uuid::Uuid,
        rosetta_uuid::Uuid,
        rosetta_uuid::Uuid,
        rosetta_uuid::Uuid,
        i64,
    )> = app_installations::table
        .select((
            app_installations::id,
            app_installations::app_namespace_id,
            app_installations::app_id,
            app_installations::organization_id,
            app_installations::accepted_version,
        ))
        .load(replica)
        .expect("the installation loads");
    assert_eq!(
        installations,
        vec![(
            written.installation().id,
            connetto_test_harness::ids::user("admin-namespace"),
            connetto_test_harness::ids::user("app-1"),
            connetto_test_harness::ids::user("org-1"),
            1
        )],
        "one installation of the app in the organization, accepting version one"
    );
    let optional: Vec<(rosetta_uuid::Uuid, String)> = installation_optional_tables::table
        .select((
            installation_optional_tables::installation_id,
            installation_optional_tables::table_name,
        ))
        .load(replica)
        .expect("the optional tables load");
    assert_eq!(
        optional,
        vec![(written.installation().id, "resources".to_owned())],
        "the accepted optional table is recorded"
    );
}

/// A stored code holds only the SHA-256 of its canonical form, in the
/// creator's namespace, naming the creator, the app and the app's
/// organization, and the display form's canonical form hashes to the stored
/// row.
#[tokio::test]
async fn a_minted_code_stores_only_its_hash_and_returns_its_display_form() {
    let mut client = client();
    let creator = connetto_test_harness::ids::user("admin");
    let (app, organization) = (
        pair("admin-namespace", "app-1"),
        pair("admin-namespace", "org-1"),
    );
    diesel::insert_into(users::table)
        .values((
            users::id.eq(creator),
            users::owned_namespace_id.eq(app.namespace_id),
        ))
        .execute(client.conn())
        .expect("seed the creator");
    diesel::insert_into(apps::table)
        .values((
            apps::namespace_id.eq(app.namespace_id),
            apps::id.eq(app.id),
            apps::organization_namespace_id.eq(organization.namespace_id),
            apps::organization_id.eq(organization.id),
        ))
        .execute(client.conn())
        .expect("seed the app");
    let code = RegistrationCode::mint(Duration::from_mins(30)).expect("the code mints");
    client
        .write(|connection| store_registration_code(connection, creator, app, &code))
        .expect("the code stores");
    let expected_hash =
        Sha256::digest(connetto_core::bots::canonical_code(code.as_str()).as_bytes()).to_vec();
    let row: (
        Vec<u8>,
        rosetta_uuid::Uuid,
        rosetta_uuid::Uuid,
        rosetta_uuid::Uuid,
        rosetta_uuid::Uuid,
    ) = app_registration_codes::table
        .select((
            app_registration_codes::code_hash,
            app_registration_codes::namespace_id,
            app_registration_codes::created_by_id,
            app_registration_codes::app_id,
            app_registration_codes::organization_id,
        ))
        .first(client.conn())
        .expect("the code row loads");
    assert_eq!(
        row,
        (
            expected_hash,
            app.namespace_id,
            creator,
            app.id,
            organization.id
        ),
        "the row holds the code's SHA-256 in the creator's namespace, for the app and its organization"
    );
}

/// An installation that names an empty optional table or the same table
/// twice is refused before any write can carry it.
#[test]
fn an_install_naming_an_empty_or_duplicate_optional_table_is_refused() {
    for optional_tables in [
        vec![String::new()],
        vec!["resources".to_owned(), "resources".to_owned()],
    ] {
        let refused =
            installation(optional_tables.clone()).expect_err("the installation is refused");
        assert!(
            matches!(refused, ClientError::InstallRefused(_)),
            "{optional_tables:?} is refused by the installation's own check: {refused:?}"
        );
    }
}

/// A code the client mints expiring past core's hour and the device skew is
/// refused by core's check on the replica, so the server holds no code for
/// the app.
#[tokio::test]
async fn a_code_expiring_past_an_hour_and_the_skew_is_refused_on_the_replica() {
    let fixture = Fixture::acquire().await;
    let mut registry = RegistryServer::start(&fixture).await;
    let too_long =
        Duration::from_secs(3600) + connetto_core::clock::DEVICE_SKEW + Duration::from_secs(60);
    let refused = registry
        .try_mint(too_long)
        .await
        .expect_err("the replica refuses the code");
    assert!(
        matches!(
            &refused,
            ClientError::Db(diesel::result::Error::DatabaseError(_, info))
                if info.message().starts_with("23514")
        ),
        "core's check refuses the code as a check violation: {refused:?}"
    );
    assert_eq!(
        registry.app().codes(fixture.admin()).await,
        0,
        "the server holds no code"
    );
    registry.stop().await;
}
