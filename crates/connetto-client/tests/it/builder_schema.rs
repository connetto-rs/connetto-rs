//! The schema piece of the builder: `SyncSchema::new` installs the `uuidv4()`
//! function a translated column default may call, so a device without a
//! server still mints the id.

use connetto_client::{ClientBuilder, ClientError, SyncSchema, TierStepRefused};
use connetto_core::schema::SchemaBundle;
use connetto_core::test_support::FakeTransport;
use connetto_core::{Major, TierBoundary, TierHistory};
use diesel::SqliteConnection;
use diesel::prelude::*;

/// The replica DDL the bundle carries, whose BLOB key takes a `uuidv4()`
/// default, the shape the translation emits for a Postgres `uuid` primary key.
const DDL: &str = "CREATE TABLE things (id BLOB PRIMARY KEY DEFAULT (uuidv4()), label TEXT);";

diesel::table! {
    /// Synced test table with a minted key.
    things (id) {
        /// The key the `uuidv4()` default mints.
        id -> Binary,
        /// The row's label.
        label -> Nullable<Text>,
    }
}

/// A replica whose DDL defaults a BLOB key with `uuidv4()` mints a distinct
/// 16-byte v4 key on every insert that leaves the key out.
#[test]
fn builder_schema_installs_uuidv4_for_a_default_key() {
    let schema = SyncSchema::new(
        SchemaBundle::new(
            "-- connetto:major 1\nCREATE TABLE things (id UUID PRIMARY KEY, label TEXT);",
            "",
            connetto_core::ReplicaCopy::new(
                DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            None::<&str>,
        )
        .expect("the source declares major 1"),
    );
    let mut conn = ClientBuilder::new(
        schema,
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the replica with the bundle's DDL");
    diesel::insert_into(things::table)
        .values(things::label.eq("first"))
        .execute(conn.conn())
        .expect("insert the first row without naming the key");
    diesel::insert_into(things::table)
        .values(things::label.eq("second"))
        .execute(conn.conn())
        .expect("insert the second row without naming the key");

    let keys: Vec<Vec<u8>> = things::table
        .select(things::id)
        .order(things::label)
        .load(conn.conn())
        .expect("read the minted keys");
    assert_eq!(keys.len(), 2, "both rows took a key from the default");
    for (n, key) in keys.iter().enumerate() {
        assert_eq!(key.len(), 16, "a v4 uuid is sixteen bytes, row {n}");
        assert_eq!(
            key[6] & 0xF0,
            0x40,
            "the default mints a version-4 uuid, row {n}"
        );
        assert_eq!(
            key[8] & 0xC0,
            0x80,
            "the default mints a version-4 uuid, row {n}"
        );
    }
    assert_ne!(keys[0], keys[1], "two inserts mint distinct keys");
}

diesel::table! {
    /// A row-secured table whose policy calls a SQL helper.
    docs (id) {
        /// Row key, public while `public_ids` holds it.
        id -> Integer,
        /// The row's label.
        label -> Nullable<Text>,
    }
}

diesel::table! {
    /// The ids the helper reads.
    public_ids (id) {
        /// A public row's key.
        id -> Integer,
    }
}

/// A replica whose policy calls a SQL helper reading another table runs the
/// helper as the table-valued function the bundle carries, on a connection
/// the builder opened, for both the policy's `WITH CHECK` and its `USING`.
#[test]
fn builder_schema_registers_the_helpers_its_policies_call() {
    let bundle = connetto_test_harness::bundle(connetto_translate::Documents::new(
        "-- connetto:major 1
CREATE TABLE public_ids (id INT PRIMARY KEY);
CREATE TABLE docs (id INT PRIMARY KEY, label TEXT);",
        "CREATE FUNCTION is_public(p_id INT) RETURNS BOOLEAN LANGUAGE sql STABLE
    AS $$ SELECT EXISTS (SELECT 1 FROM public_ids WHERE id = p_id) $$;
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
CREATE POLICY docs_public ON docs USING (is_public(id)) WITH CHECK (is_public(id));",
        connetto_test_harness::FIXTURE_ROLES,
        connetto_test_harness::FIXTURE_READER,
    ));
    assert!(
        !bundle.replica().helper_functions().is_empty(),
        "the translation calls the helper as a table-valued function"
    );
    let mut conn = ClientBuilder::new(
        SyncSchema::new(bundle),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the replica with the bundle's DDL");
    diesel::insert_into(public_ids::table)
        .values(public_ids::id.eq(1))
        .execute(conn.conn())
        .expect("mark row 1 public");
    diesel::insert_into(docs::table)
        .values((docs::id.eq(1), docs::label.eq("public")))
        .execute(conn.conn())
        .expect("the helper admits a public row");
    let refused = diesel::insert_into(docs::table)
        .values((docs::id.eq(2), docs::label.eq("private")))
        .execute(conn.conn())
        .expect_err("the helper refuses a row that is not public");
    assert!(
        matches!(
            pg2sqlite::prelude::guard_refusal(&refused.to_string()),
            Some(pg2sqlite::prelude::GuardRefusal::Policy { .. })
        ),
        "the policy refused the row, not a missing function: {refused}"
    );
    diesel::delete(public_ids::table)
        .execute(conn.conn())
        .expect("take row 1 out of the public ids");
    let visible: Vec<i32> = docs::table
        .select(docs::id)
        .load(conn.conn())
        .expect("read through the policy view");
    assert!(
        visible.is_empty(),
        "the helper hides a row no longer public"
    );
}

/// A build opens the anonymous copy until it acts as a kind, and a policy
/// written `TO authenticated` holds on the signed-in copy only.
#[test]
fn a_build_opens_the_copy_of_the_kind_it_acts_as() {
    use connetto_core::CallerKind;

    let bundle = connetto_test_harness::bundle(connetto_translate::Documents::new(
        "-- connetto:major 1
CREATE TABLE docs (id INT PRIMARY KEY, label TEXT);",
        "ALTER TABLE docs ENABLE ROW LEVEL SECURITY;
CREATE POLICY docs_signed_in ON docs TO authenticated USING (true) WITH CHECK (true);",
        connetto_test_harness::FIXTURE_ROLES,
        connetto_test_harness::FIXTURE_READER,
    ));
    let open = |schema: SyncSchema| {
        ClientBuilder::new(
            schema,
            super::support::NeverDial::<FakeTransport>::default(),
        )
        .open_driven()
        .expect("open the replica with the kind's copy")
    };
    let anonymous = SyncSchema::new(bundle.clone());
    assert_eq!(anonymous.kind(), CallerKind::Anon);
    let mut conn = open(anonymous);
    let refused = diesel::insert_into(docs::table)
        .values((docs::id.eq(1), docs::label.eq("mine")))
        .execute(conn.conn())
        .expect_err("no policy reaches the anonymous copy");
    assert!(
        matches!(
            pg2sqlite::prelude::guard_refusal(&refused.to_string()),
            Some(pg2sqlite::prelude::GuardRefusal::Policy { .. })
        ),
        "the copy's row security refused the row: {refused}"
    );

    let mut conn = open(SyncSchema::new(bundle).acting_as(CallerKind::Authenticated));
    diesel::insert_into(docs::table)
        .values((docs::id.eq(1), docs::label.eq("mine")))
        .execute(conn.conn())
        .expect("the signed-in copy carries the policy that admits the row");
    let visible: Vec<i32> = docs::table
        .select(docs::id)
        .load(conn.conn())
        .expect("read through the policy view");
    assert_eq!(visible, [1]);
}

/// A subscription to a table the kind's copy lacks, while another kind's copy
/// carries it, is refused on the device before anything is recorded or sent,
/// and the kind still subscribes to what its copy carries (R108).
#[tokio::test]
async fn a_kind_is_refused_a_subscription_to_a_table_its_copy_lacks() {
    use connetto_core::CallerKind;

    let roles = format!(
        "{}\nREVOKE ALL ON secrets FROM anon;",
        connetto_test_harness::FIXTURE_ROLES
    );
    let bundle = connetto_test_harness::bundle(connetto_translate::Documents::new(
        "-- connetto:major 1
CREATE TABLE notes (id INT PRIMARY KEY, body TEXT);
CREATE TABLE secrets (id INT PRIMARY KEY, body TEXT);",
        "",
        &roles,
        connetto_test_harness::FIXTURE_READER,
    ));
    let mut conn = ClientBuilder::new(
        SyncSchema::new(bundle),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the anonymous copy");

    let refused = conn
        .subscribe("secrets", "SELECT * FROM Secrets")
        .await
        .expect_err("the anonymous copy lacks secrets");
    assert!(
        matches!(
            &refused,
            ClientError::NotGranted { table, kind: CallerKind::Anon } if table == "secrets"
        ),
        "the refusal names the table and the kind: {refused:?}",
    );
    conn.subscribe("notes", "SELECT * FROM notes")
        .await
        .expect("the anonymous copy carries notes");
}

/// A subscription naming a column the kind may not read is refused on the
/// device, while a wildcard over the same table is declared, since the server
/// serves it as the columns the kind may read.
#[tokio::test]
async fn a_subscription_naming_a_hidden_column_is_refused_and_a_wildcard_is_declared() {
    use connetto_core::CallerKind;

    let roles = format!(
        "{}\nREVOKE SELECT ON docs FROM anon;\nGRANT SELECT (id) ON docs TO anon;",
        connetto_test_harness::FIXTURE_ROLES
    );
    let bundle = connetto_test_harness::bundle(connetto_translate::Documents::new(
        "-- connetto:major 1
CREATE TABLE docs (id INT PRIMARY KEY, label TEXT);",
        "",
        &roles,
        connetto_test_harness::FIXTURE_READER,
    ));
    let mut conn = ClientBuilder::new(
        SyncSchema::new(bundle),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the anonymous replica");

    for hidden in [
        "SELECT id, label FROM docs",
        "SELECT * FROM docs WHERE label = 'x'",
    ] {
        let refused = conn
            .subscribe("hidden", hidden)
            .await
            .expect_err("the anonymous kind may not read the label");
        assert!(
            matches!(
                &refused,
                ClientError::NotGranted { table, kind: CallerKind::Anon } if table == "docs"
            ),
            "{hidden}: {refused:?}",
        );
    }
    for declared in ["SELECT id FROM docs", "SELECT * FROM docs WHERE id = 1"] {
        conn.subscribe("declared", declared)
            .await
            .unwrap_or_else(|err| panic!("{declared}: {err:?}"));
    }
}

/// A wildcard over several tables the kind may read in part is declared, and
/// one naming its table through the schema is refused.
#[tokio::test]
async fn a_wildcard_over_two_partly_readable_tables_is_declared_and_a_qualified_one_refused() {
    use connetto_core::CallerKind;

    let roles = format!(
        "{}\nREVOKE SELECT ON docs, memos FROM anon;\n\
         GRANT SELECT (id) ON docs TO anon;\nGRANT SELECT (id) ON memos TO anon;",
        connetto_test_harness::FIXTURE_ROLES
    );
    let bundle = connetto_test_harness::bundle(connetto_translate::Documents::new(
        "-- connetto:major 1
CREATE TABLE docs (id INT PRIMARY KEY, label TEXT);
CREATE TABLE memos (id INT PRIMARY KEY, body TEXT);",
        "",
        &roles,
        connetto_test_harness::FIXTURE_READER,
    ));
    let mut conn = ClientBuilder::new(
        SyncSchema::new(bundle),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the anonymous replica");

    conn.subscribe(
        "joined",
        "SELECT * FROM docs JOIN memos ON memos.id = docs.id",
    )
    .await
    .expect("each table stands for the columns the kind may read");
    let refused = conn
        .subscribe("qualified", "SELECT * FROM main.docs")
        .await
        .expect_err("a qualified name reaches every column");
    assert!(
        matches!(
            &refused,
            ClientError::NotGranted { table, kind: CallerKind::Anon } if table == "docs"
        ),
        "{refused:?}",
    );
}

/// A write to a table the kind's copy holds read-only is refused with the
/// table and the kind, and the signed-in copy holding the privilege applies
/// it.
#[test]
fn a_write_the_kind_may_not_make_is_refused_with_the_table_and_the_kind() {
    use connetto_core::CallerKind;

    let bundle = docs_read_only_to_anon();
    let open = |schema: SyncSchema| {
        ClientBuilder::new(
            schema,
            super::support::NeverDial::<FakeTransport>::default(),
        )
        .open_driven()
        .expect("open the replica with the kind's copy")
    };
    let insert = |conn: &mut SqliteConnection| {
        diesel::insert_into(docs::table)
            .values((docs::id.eq(1), docs::label.eq("mine")))
            .execute(conn)
    };

    let mut anonymous = open(SyncSchema::new(bundle.clone()));
    let refused = anonymous
        .write(insert)
        .expect_err("the anonymous copy holds docs read-only");
    assert!(
        matches!(
            &refused,
            ClientError::NotGranted { table, kind: CallerKind::Anon } if table == "docs"
        ),
        "the refusal names the table and the kind: {refused:?}",
    );

    let mut signed_in = open(SyncSchema::new(bundle).acting_as(CallerKind::Authenticated));
    signed_in
        .write(insert)
        .expect("the signed-in copy may write docs");
    let written: Vec<i32> = docs::table
        .select(docs::id)
        .load(signed_in.conn())
        .expect("read the written row");
    assert_eq!(written, [1]);
}

/// A write the kind may not make is refused before it reads a row, as
/// PostgreSQL refuses it, so a delete matching no row is refused too.
#[test]
fn a_write_matching_no_row_the_kind_may_not_make_is_refused() {
    use connetto_core::CallerKind;

    let mut anonymous = ClientBuilder::new(
        SyncSchema::new(docs_read_only_to_anon()),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the anonymous copy");

    let refused = anonymous
        .write(|conn| diesel::delete(docs::table.filter(docs::id.eq(1))).execute(conn))
        .expect_err("the anonymous copy holds docs read-only");
    assert!(
        matches!(
            &refused,
            ClientError::NotGranted { table, kind: CallerKind::Anon } if table == "docs"
        ),
        "the refusal names the table and the kind: {refused:?}",
    );
}

/// A subscription reading a view the kind may not is refused on the device,
/// by the role the deployment names for the kind, and a kind holding the
/// grant subscribes to it.
#[tokio::test]
async fn a_kind_is_refused_a_subscription_to_a_view_it_may_not_read() {
    use connetto_core::CallerKind;

    let roles = format!(
        "{}\nCREATE ROLE guest NOLOGIN;\n\
         GRANT guest TO {} WITH INHERIT FALSE, SET TRUE;\n\
         GRANT USAGE ON SCHEMA public TO guest;\n\
         GRANT SELECT ON docs TO guest;",
        connetto_test_harness::FIXTURE_ROLES,
        connetto_test_harness::FIXTURE_READER,
    );
    let kind_roles = connetto_core::KindRoles::default().with_role(CallerKind::Anon, "guest");
    let bundle = connetto_test_harness::bundle(
        connetto_translate::Documents::new(
            "-- connetto:major 1
CREATE TABLE docs (id INT PRIMARY KEY, label TEXT);
CREATE VIEW titles WITH (security_invoker = true) AS SELECT id, label FROM docs;",
            "",
            &roles,
            connetto_test_harness::FIXTURE_READER,
        )
        .with_kind_roles(&kind_roles),
    );
    let open = |schema: SyncSchema| {
        ClientBuilder::new(
            schema,
            super::support::NeverDial::<FakeTransport>::default(),
        )
        .open_driven()
        .expect("open the replica with the kind's copy")
    };

    let mut anonymous = open(SyncSchema::new(bundle.clone()));
    let refused = anonymous
        .subscribe("titles", "SELECT label FROM titles")
        .await
        .expect_err("the anonymous kind may not read titles");
    assert!(
        matches!(
            &refused,
            ClientError::NotGranted { table, kind: CallerKind::Anon } if table == "titles"
        ),
        "the refusal names the view and the kind: {refused:?}",
    );
    anonymous
        .subscribe("docs", "SELECT label FROM docs")
        .await
        .expect("the anonymous kind may read docs");

    open(SyncSchema::new(bundle).acting_as(CallerKind::Authenticated))
        .subscribe("titles", "SELECT label FROM titles")
        .await
        .expect("the signed-in kind may read titles");
}

/// A query SQLite cannot prepare is left to the server to answer, and is not
/// reported as a missing grant.
#[tokio::test]
async fn a_subscription_the_device_cannot_prepare_is_declared() {
    ClientBuilder::new(
        SyncSchema::new(docs_read_only_to_anon()),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .expect("open the anonymous copy")
    .subscribe("docs", "SELECT known_to_the_server(label) FROM docs")
    .await
    .expect("the server answers for the query");
}

/// A replica recording no refusals for the role its bundle names for the
/// kind does not open, since it could refuse the kind nothing.
#[test]
fn a_replica_recording_nothing_for_the_role_does_not_open() {
    let unknown = docs_read_only_to_anon().with_kind_roles(
        connetto_core::KindRoles::default()
            .with_role(connetto_core::CallerKind::Anon, "nobody_translated"),
    );
    let refused = ClientBuilder::new(
        SyncSchema::new(unknown),
        super::support::NeverDial::<FakeTransport>::default(),
    )
    .open_driven()
    .err();
    assert!(refused.is_some(), "the replica opened");
}

super::support::live_spec!(
    Docs,
    (i32, Option<String>),
    connetto_client::LiveQuery<(i32, Option<String>)>,
    docs::table.order(docs::id)
);

/// The rows the server sends land in a table the kind may not write, since
/// the server already judged them.
#[tokio::test]
async fn served_rows_land_in_a_table_the_kind_may_not_write() {
    let (client, script, _pump) =
        super::support::scripted_client_of(SyncSchema::new(docs_read_only_to_anon()), "anonymous")
            .await;
    let mut rows: connetto_client::LiveQuery<(i32, Option<String>)> = client
        .live(Docs, connetto_client::Lifetime::Element)
        .await
        .expect("watch the docs");
    let subscription = super::support::subscription_where(&script, 1, |_| true).await;
    super::support::serve(
        &script,
        &subscription,
        [super::support::team_row("docs", 1, "served")],
    );
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while rows.rows() != [(1, Some("served".to_owned()))] {
            rows.changed().await.expect("the watch is alive");
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the docs stayed {:?}", rows.rows()));
}

/// A schema of one `docs (id, label)` table the anonymous kind may read but
/// not write.
fn docs_read_only_to_anon() -> SchemaBundle {
    let roles = format!(
        "{}\nREVOKE INSERT, UPDATE, DELETE ON docs FROM anon;",
        connetto_test_harness::FIXTURE_ROLES
    );
    connetto_test_harness::bundle(connetto_translate::Documents::new(
        "-- connetto:major 1
CREATE TABLE docs (id INT PRIMARY KEY, label TEXT);",
        "",
        &roles,
        connetto_test_harness::FIXTURE_READER,
    ))
}

fn major(value: u32) -> Major {
    Major::new(value).expect("a test major is from 1 up")
}

/// A data step registered for a boundary this build carries no generated
/// step for is refused at registration, before a device ever opens it.
#[test]
fn a_tier_step_outside_the_boundaries_is_refused() {
    fn schema() -> SyncSchema {
        let bundle = SchemaBundle::new(
            "-- connetto:major 3",
            "",
            connetto_core::ReplicaCopy::new(
                "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)",
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            Some("CREATE TABLE notes (id INTEGER PRIMARY KEY)"),
        )
        .expect("the source declares major 3");
        SyncSchema::new(
            bundle
                .with_tier_history(TierHistory::new(
                    major(2),
                    Some(major(2)),
                    vec![TierBoundary::new(
                        major(2),
                        "ALTER TABLE notes ADD COLUMN pinned INTEGER",
                    )],
                ))
                .expect("the history reaches the build"),
        )
    }
    let step = |_tier: &mut SqliteConnection| -> Result<(), connetto_client::TierStepError> {
        Err("unreachable".into())
    };

    match schema().with_tier_step(major(3), step) {
        Err(TierStepRefused::Outside {
            from,
            oldest,
            build,
        }) => {
            assert_eq!(
                (from, oldest, build),
                (major(3), major(2), major(3)),
                "a step at the build's own major could never run"
            );
        }
        Ok(_) => panic!("a step outside the boundaries registered"),
    }
    let step = |_tier: &mut SqliteConnection| -> Result<(), connetto_client::TierStepError> {
        Err("unreachable".into())
    };
    match schema().with_tier_step(major(1), step) {
        Err(TierStepRefused::Outside {
            from,
            oldest,
            build,
        }) => {
            assert_eq!(
                (from, oldest, build),
                (major(1), major(2), major(3)),
                "a step before the oldest export could never run"
            );
        }
        Ok(_) => panic!("a step outside the boundaries registered"),
    }
}
