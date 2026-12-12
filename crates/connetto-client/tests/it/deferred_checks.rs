//! A `DEFERRABLE INITIALLY DEFERRED` constraint trigger judges a write at its
//! commit, against the rows as the transaction leaves them, on every path a
//! replica commits a write some caller authored.

use connetto_client::{
    ClientBuilder, ClientError, Colleague, ConnettoConnection, Snapshot, SyncSchema,
};
use diesel::connection::SimpleConnection;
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

/// The check runs at the commit, once the child inserted after its parent
/// exists.
#[test]
fn a_write_the_check_admits_at_its_commit_commits() {
    let mut conn = replica();
    conn.write(parent_with_child)
        .expect("the child exists by the commit");
    assert_eq!(parent_ids(conn.conn()), [1]);
}

#[test]
fn a_write_the_check_refuses_at_its_commit_rolls_back() {
    let mut conn = replica();
    let refused = conn
        .write(lone_parent)
        .expect_err("a parent without a child");
    assert_refused_by_the_check(&refused);
    assert_eq!(parent_ids(conn.conn()), [] as [i32; 0]);
}

/// An embedder committing its own write to the replica, as the relay hub
/// does, runs the statements the connection hands it last in that
/// transaction.
#[test]
fn an_embedder_commit_runs_the_checks_it_is_handed() {
    let mut conn = replica();
    let before_commit = conn
        .before_commit()
        .expect("the build declares a deferred check");
    let refused = conn
        .conn()
        .transaction(|db| {
            lone_parent(db)?;
            db.batch_execute(&before_commit)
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
    use connetto_client::{ClientBuilder, ConnettoConnection, SyncSchema};

    use super::super::support::{NeverDial, Script};
    use super::{CHECK, assert_refused_by_the_check, lone_parent, parent_ids, parent_with_child};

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

    /// The tier DDL as a build translates it, through the export the build
    /// reads its tier history from, and the statements pg2sqlite has the
    /// tier run before each commit.
    fn schema(replica: &str) -> SyncSchema {
        use pg2sqlite::prelude::{Pg2Sqlite, Pg2SqliteOptions};

        let dir = tempfile::tempdir().expect("temp dir");
        let schema = dir.path().join("schema.sql");
        let tier = dir.path().join("tier.sql");
        let tier_sql = format!("{TIER}{CHECK}");
        std::fs::write(&schema, replica).expect("write the schema source");
        std::fs::write(&tier, &tier_sql).expect("write the tier source");
        let export = connetto_translate::export_tier(&schema, &tier, dir.path(), false)
            .expect("translate the tier");
        let tier_ddl = std::fs::read_to_string(export.path).expect("read the export");
        let before_commit = Pg2Sqlite::default()
            .sql(&tier_sql)
            .expect("parse the tier")
            .translate_to_sql(&Pg2SqliteOptions::default())
            .expect("translate the tier")
            .before_commit
            .into_iter()
            .map(|statement| statement + ";")
            .collect::<String>();
        let bundle = connetto_translate::translate::<String>(connetto_translate::Documents::new(
            replica,
            "",
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ))
        .expect("translate the sources");
        SyncSchema::new(
            bundle
                .with_local_tier(tier_ddl)
                .with_local_tier_before_commit(before_commit),
        )
    }

    fn replica() -> ConnettoConnection<Script> {
        ClientBuilder::new(schema(CHECKED), NeverDial::<Script>::default())
            .open_driven()
            .expect("open the replica and its tier")
    }

    #[test]
    fn a_tier_write_the_check_admits_at_its_commit_commits() {
        let mut conn = replica();
        conn.write(parent_with_child)
            .expect("the child exists by the commit");
        assert_eq!(parent_ids(conn.conn()), [1]);
    }

    #[test]
    fn a_tier_write_the_check_refuses_at_its_commit_rolls_back() {
        let mut conn = replica();
        let refused = conn
            .write(lone_parent)
            .expect_err("a parent without a child");
        assert_refused_by_the_check(&refused);
        assert_eq!(parent_ids(conn.conn()), [] as [i32; 0]);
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
        let mut conn = mirror();
        conn.write(parent_with_child)
            .expect("the child exists by the commit");
        assert_eq!(parent_ids(conn.conn()), [1]);
    }

    #[test]
    fn a_mirror_tier_write_the_check_refuses_at_its_commit_rolls_back() {
        let mut conn = mirror();
        let refused = conn
            .write(lone_parent)
            .expect_err("a parent without a child");
        assert_refused_by_the_check(&refused);
        assert_eq!(parent_ids(conn.conn()), [] as [i32; 0]);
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
