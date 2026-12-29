//! A `DEFERRABLE INITIALLY DEFERRED` constraint trigger judges a write at its
//! commit, against the rows as the transaction leaves them, on every path a
//! replica commits a write some caller authored.

use connetto_client::{
    ClientBuilder, ClientError, Colleague, ConnettoConnection, Snapshot, SyncSchema,
};
use connetto_core::{DeferredChecks, SchemaBundle};
use diesel::prelude::*;
use sqlite_diff_rs::{PatchSet, SimpleTable};

use super::support::{NeverDial, Script, translated};

const TABLES: &str = "-- connetto:major 1
CREATE TABLE parents (id INT PRIMARY KEY);
CREATE TABLE children (id INT PRIMARY KEY, parent_id INT NOT NULL);
";

const CHECK: &str = "CREATE FUNCTION check_child() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM children WHERE parent_id = NEW.id) THEN
    RAISE EXCEPTION 'a parent needs a child';
  END IF;
  RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER parents_child_required AFTER INSERT ON parents
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_child();
";

diesel::table! {
    parents (id) {
        id -> Integer,
    }
}

diesel::table! {
    children (id) {
        id -> Integer,
        parent_id -> Integer,
    }
}

fn schema() -> SyncSchema {
    translated(&format!("{TABLES}{CHECK}"))
}

fn parent_with_child(db: &mut SqliteConnection) -> QueryResult<usize> {
    diesel::insert_into(parents::table)
        .values(parents::id.eq(1))
        .execute(db)?;
    diesel::insert_into(children::table)
        .values((children::id.eq(1), children::parent_id.eq(1)))
        .execute(db)
}

fn lone_parent(db: &mut SqliteConnection) -> QueryResult<usize> {
    diesel::insert_into(parents::table)
        .values(parents::id.eq(1))
        .execute(db)
}

fn parent_ids(db: &mut SqliteConnection) -> Vec<i32> {
    parents::table
        .select(parents::id)
        .load(db)
        .expect("read the parents")
}

fn assert_refused_by_the_check(refused: &ClientError) {
    assert!(
        matches!(refused, ClientError::Db(error) if error.to_string().contains("a parent needs a child")),
        "the check's own message refuses the write: {refused}"
    );
}

fn replica() -> ConnettoConnection<Script> {
    ClientBuilder::new(schema(), NeverDial::<Script>::default())
        .open_driven()
        .expect("open the replica")
}

/// The check runs at `conn`'s commit, once the child inserted after its
/// parent exists, so the parent stays.
fn assert_parent_with_child_commits(conn: &mut ConnettoConnection<Script>) {
    conn.write(parent_with_child)
        .expect("the child exists by the commit");
    assert_eq!(parent_ids(conn.conn()), [1]);
}

/// The check refuses a lone parent at `conn`'s commit with its own message,
/// and the write rolls back.
fn assert_lone_parent_rolls_back(conn: &mut ConnettoConnection<Script>) {
    let refused = conn
        .write(lone_parent)
        .expect_err("a parent without a child");
    assert_refused_by_the_check(&refused);
    assert_eq!(parent_ids(conn.conn()), [] as [i32; 0]);
}

#[test]
fn a_write_the_check_admits_at_its_commit_commits() {
    assert_parent_with_child_commits(&mut replica());
}

#[test]
fn a_write_the_check_refuses_at_its_commit_rolls_back() {
    assert_lone_parent_rolls_back(&mut replica());
}

fn lone_child(db: &mut SqliteConnection) -> QueryResult<usize> {
    diesel::insert_into(children::table)
        .values((children::id.eq(1), children::parent_id.eq(1)))
        .execute(db)
}

/// `checks` running statements that fail whenever they run, so a commit
/// shows whether it ran them.
fn failing(checks: &DeferredChecks) -> DeferredChecks {
    DeferredChecks::new(checks.pending(), "DELETE FROM missing;")
}

/// A write queueing no check commits without running the statements, and one
/// queueing a check runs them.
fn assert_only_a_queued_check_runs(conn: &mut ConnettoConnection<Script>) {
    conn.write(lone_child).expect("no check is queued");
    let refused = conn.write(lone_parent).expect_err("a check is queued");
    assert!(
        refused.to_string().contains("missing"),
        "the statements ran: {refused}"
    );
}

#[test]
fn a_write_queueing_no_check_skips_the_statements() {
    let document = format!("{TABLES}{CHECK}");
    let built = connetto_test_harness::bundle(connetto_translate::Documents::new(
        &document,
        "",
        connetto_test_harness::FIXTURE_ROLES,
        connetto_test_harness::FIXTURE_READER,
    ));
    let copy = built.replica().clone();
    let checks = failing(
        copy.deferred_checks()
            .expect("the build declares a deferred check"),
    );
    let bundle = SchemaBundle::new(
        document,
        "",
        copy.with_deferred_checks(Some(checks)),
        None::<&str>,
    )
    .expect("the source declares major 1")
    .with_kind_roles(
        built
            .kind_roles()
            .expect("the build names the kinds' roles")
            .clone(),
    );
    let mut conn = ClientBuilder::new(SyncSchema::new(bundle), NeverDial::<Script>::default())
        .open_driven()
        .expect("open the replica");
    assert_only_a_queued_check_runs(&mut conn);
}

/// An embedder committing its own write to the replica, as the relay hub
/// does, runs the statements the connection hands it last in that
/// transaction.
#[test]
fn an_embedder_commit_runs_the_checks_it_is_handed() {
    let mut conn = replica();
    let commit_checks = conn.commit_checks();
    let refused = conn
        .conn()
        .transaction(|db| {
            lone_parent(db)?;
            commit_checks.run(db)
        })
        .expect_err("a parent without a child");
    assert!(
        refused.to_string().contains("a parent needs a child"),
        "the check's own message refuses the write: {refused}"
    );
    assert_eq!(parent_ids(conn.conn()), [] as [i32; 0]);
}

fn standalone() -> ConnettoConnection<Script> {
    let seed = zstd::encode_all(
        PatchSet::<SimpleTable, String, Vec<u8>>::new()
            .build()
            .as_slice(),
        3,
    )
    .expect("compress the seed");
    let snapshot = Snapshot::new(
        &connetto_test_harness::ids::user("alice"),
        schema().version(),
        seed,
    )
    .expect("the identity serializes");
    ClientBuilder::new(schema(), NeverDial::<Script>::default())
        .standalone(snapshot)
        .open_driven()
        .expect("the standalone replica opens")
}

fn bob() -> Colleague {
    Colleague::person(&connetto_test_harness::ids::user("bob"))
}

#[test]
fn a_colleague_write_the_check_admits_at_its_commit_commits() {
    let mut conn = standalone();
    conn.write_as(&bob(), parent_with_child)
        .expect("the child exists by the commit");
    assert_eq!(parent_ids(conn.conn()), [1]);
}

#[test]
fn a_colleague_write_the_check_refuses_at_its_commit_rolls_back() {
    let mut conn = standalone();
    let refused = conn
        .write_as(&bob(), lone_parent)
        .expect_err("a parent without a child");
    assert_refused_by_the_check(&refused);
    assert_eq!(parent_ids(conn.conn()), [] as [i32; 0]);
}

/// The same check declared in the device-private tier, which commits with the
/// replica's transaction.
mod tier {
    use connetto_client::{ClientBuilder, ClientError, ConnettoConnection, SyncSchema};
    use connetto_core::{DeferredChecks, SchemaBundle};
    use diesel::prelude::*;

    use super::super::support::{NeverDial, Script};
    use super::{
        CHECK, assert_lone_parent_rolls_back, assert_only_a_queued_check_runs,
        assert_parent_with_child_commits, failing,
    };

    diesel::table! {
        items (id) {
            id -> Integer,
        }
    }

    /// A replica declaring a deferred check of its own, so its queue carries
    /// the same name as the tier's.
    const CHECKED: &str = "-- connetto:major 1
CREATE TABLE items (id INT PRIMARY KEY);
CREATE TABLE tags (id INT PRIMARY KEY, item_id INT NOT NULL);
CREATE FUNCTION check_tag() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM tags WHERE item_id = NEW.id) THEN
    RAISE EXCEPTION 'an item needs a tag';
  END IF;
  RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER items_tag_required AFTER INSERT ON items
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION check_tag();
";

    /// A replica declaring no deferred check, so only the tier's statements
    /// drain the queue.
    const UNCHECKED: &str = "-- connetto:major 1
CREATE TABLE items (id INT PRIMARY KEY);
";

    const TIER: &str = "CREATE TABLE parents (id INT PRIMARY KEY);
CREATE TABLE children (id INT PRIMARY KEY, parent_id INT NOT NULL);
CREATE INDEX children_parent ON children (parent_id);
";

    /// The checks pg2sqlite has the tier run before each commit.
    fn checks() -> DeferredChecks {
        use pg2sqlite::prelude::{Pg2Sqlite, Pg2SqliteOptions};

        let script = Pg2Sqlite::default()
            .sql(&format!("{TIER}{CHECK}"))
            .expect("parse the tier")
            .translate_to_sql(&Pg2SqliteOptions::default())
            .expect("translate the tier");
        DeferredChecks::new(
            script.pending_checks.expect("the tier declares a check"),
            script.before_commit.join(";\n"),
        )
    }

    /// `replica` with the tier DDL as a build translates it, through the
    /// export the build reads its tier history from, and `checks`.
    fn schema_running(replica: &str, checks: DeferredChecks) -> SyncSchema {
        SyncSchema::new(bundle(replica).with_local_tier_deferred_checks(Some(checks)))
    }

    fn schema(replica: &str) -> SyncSchema {
        schema_running(replica, checks())
    }

    /// `replica` with the tier DDL as a build translates it.
    fn bundle(replica: &str) -> SchemaBundle {
        let dir = tempfile::tempdir().expect("temp dir");
        let schema = dir.path().join("schema.sql");
        let tier = dir.path().join("tier.sql");
        let tier_sql = format!("{TIER}{CHECK}");
        std::fs::write(&schema, replica).expect("write the schema source");
        std::fs::write(&tier, &tier_sql).expect("write the tier source");
        let tier_ddl = connetto_test_harness::tier_ddl(&schema, &tier, dir.path());
        connetto_test_harness::bundle(connetto_translate::Documents::new(
            replica,
            "",
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ))
        .with_local_tier(tier_ddl)
    }

    fn replica() -> ConnettoConnection<Script> {
        ClientBuilder::new(schema(CHECKED), NeverDial::<Script>::default())
            .open_driven()
            .expect("open the replica and its tier")
    }

    #[test]
    fn a_tier_write_the_check_admits_at_its_commit_commits() {
        assert_parent_with_child_commits(&mut replica());
    }

    #[test]
    fn a_tier_write_the_check_refuses_at_its_commit_rolls_back() {
        assert_lone_parent_rolls_back(&mut replica());
    }

    #[test]
    fn a_tier_write_the_check_refuses_on_a_replica_without_checks_rolls_back() {
        let mut conn = ClientBuilder::new(schema(UNCHECKED), NeverDial::<Script>::default())
            .open_driven()
            .expect("open the replica and its tier");
        assert_lone_parent_rolls_back(&mut conn);
    }

    #[test]
    fn a_tier_write_queueing_no_check_skips_the_statements() {
        let schema = schema_running(CHECKED, failing(&checks()));
        let mut conn = ClientBuilder::new(schema, NeverDial::<Script>::default())
            .open_driven()
            .expect("open the replica and its tier");
        assert_only_a_queued_check_runs(&mut conn);
    }

    /// The replica's queue is asked on its own, so its check runs while the
    /// tier's queue is empty.
    #[test]
    fn a_replica_check_runs_while_the_tier_queues_none() {
        let refused = replica()
            .write(|db| {
                diesel::insert_into(items::table)
                    .values(items::id.eq(1))
                    .execute(db)
            })
            .expect_err("an item without a tag");
        assert!(
            refused.to_string().contains("an item needs a tag"),
            "the replica's own check refuses the write: {refused}"
        );
    }

    /// A pre-commit statement or query the client cannot point at the tier's
    /// own queue refuses the open, rather than reading the replica's.
    #[test]
    fn a_tier_statement_before_commit_outside_the_tier_refuses_the_open() {
        let pending = checks().pending().to_owned();
        for (statement, checks) in ["UPDATE parents SET id = 2;", "DELETE FROM;"]
            .map(|statement| (statement, DeferredChecks::new(pending.as_str(), statement)))
            .into_iter()
            .chain([(
                "SELECT 2",
                DeferredChecks::new("SELECT 2", "DELETE FROM parents;"),
            )])
        {
            let schema = schema_running(UNCHECKED, checks);
            let Err(refused) =
                ClientBuilder::new(schema, NeverDial::<Script>::default()).open_driven()
            else {
                panic!("the open runs {statement} before the tier's commits");
            };
            assert!(
                matches!(&refused, ClientError::Session(detail) if detail.contains(statement.trim_end_matches(';'))),
                "the refusal names {statement}: {refused}"
            );
        }
    }

    /// A relay tab's mirror, which holds both tiers in main.
    fn mirror() -> ConnettoConnection<Script> {
        ClientBuilder::new(
            schema(UNCHECKED).relay_mirror(),
            NeverDial::<Script>::default(),
        )
        .with_client_id("tab")
        .open_driven()
        .expect("open the mirror")
    }

    #[test]
    fn a_mirror_tier_write_the_check_admits_at_its_commit_commits() {
        assert_parent_with_child_commits(&mut mirror());
    }

    #[test]
    fn a_mirror_tier_write_the_check_refuses_at_its_commit_rolls_back() {
        assert_lone_parent_rolls_back(&mut mirror());
    }
}

#[cfg(feature = "peer")]
mod peer {
    use connetto_client::peer::PeerApplyOutcome;

    use super::super::peer_support::{author, captured, manifest, receiver};
    use super::{
        CHECK, TABLES, assert_refused_by_the_check, lone_parent, parent_ids, parent_with_child,
    };

    const AUTHOR_DDL: &str = "CREATE TABLE parents (id INTEGER PRIMARY KEY); \
         CREATE TABLE children (id INTEGER PRIMARY KEY, parent_id INTEGER NOT NULL);";

    /// A peer entry inserting a parent and its child lands whole, the check
    /// running once both rows stand.
    #[tokio::test]
    async fn a_peer_entry_the_check_admits_at_its_commit_lands() {
        let [body] = captured(
            AUTHOR_DDL,
            [&|conn| {
                conn.write(parent_with_child)
                    .expect("the author writes a parent and its child");
            }],
        )
        .await;
        let (mut receiver, _) = receiver(TABLES, CHECK).await;
        let outcome = receiver
            .apply_peer_entry(
                &author("author-a", "peer-anna", Some("*")),
                &manifest(7, &body),
                &body,
            )
            .expect("apply the entry");
        assert!(
            matches!(outcome, PeerApplyOutcome::Applied { .. }),
            "the entry lands: {outcome:?}"
        );
        assert_eq!(parent_ids(receiver.conn()), [1]);
    }

    /// The author's side declares no check, so only the receiver's commit
    /// judges the lone parent.
    #[tokio::test]
    async fn a_peer_entry_the_check_refuses_at_its_commit_lands_nothing() {
        let [body] = captured(
            AUTHOR_DDL,
            [&|conn| {
                conn.write(lone_parent)
                    .expect("the author writes a lone parent");
            }],
        )
        .await;
        let (mut receiver, _) = receiver(TABLES, CHECK).await;
        let refused = receiver
            .apply_peer_entry(
                &author("author-a", "peer-anna", Some("*")),
                &manifest(7, &body),
                &body,
            )
            .expect_err("a parent without a child");
        assert_refused_by_the_check(&refused);
        assert_eq!(parent_ids(receiver.conn()), [] as [i32; 0]);
    }
}
