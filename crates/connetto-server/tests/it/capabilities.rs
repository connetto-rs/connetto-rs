//! Docker-gated proof that a share key grants exactly its relations (R4).
//!
//! A capability is a signed token naming a subject and nothing else. What that
//! subject may do is an ordinary row in the application's own table, gated by
//! an ordinary policy, so the whole phase reduces to one question: does the
//! subject reach Postgres, on both paths, and does the policy then decide?
//!
//! The fixture is deliberately shaped so a policy that accidentally matches
//! everything cannot pass. `papers` holds three rows, `alice` owns one and
//! `bob` owns two, and exactly one of bob's is shared. The negative half is
//! bob's other paper, which no caller in these tests may ever see.
//!
//! Both executors are covered, because they can disagree and the divergence is
//! silent: a snapshot runs one policy-filtered `SELECT`, while the change path
//! asks the visibility policy per row in its own transaction. Binding the
//! subject in one and forgetting the other would show a shared row once and
//! then never update it.
//!
//! Needs Docker: the fixture starts its own Postgres.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use connetto_core::SessionId;
use connetto_core::auth::{AuthContext, CapabilitySubject, Principal, Subject, VerifiedSession};
use connetto_server::audit::{AuthEvent, AuthOp};
use connetto_server::capability::MintCapabilityKey;
use connetto_server::{
    AuthConfig, Authorization, CapabilityIssuer, Materializer, PgSnapshotSource, RowSource,
    ShareError, ShareLevel, SnapshotSource, SourceRow, TokenAuthority,
};
use connetto_test_harness::{Fixture, RosterAuth, WITHHELD_ID, pool_for, with_user};
use diesel::prelude::*;
use diesel::sql_query;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl as AsyncRunQueryDsl};
use sqlparser::dialect::PostgreSqlDialect;
use subql::backend::{Postgres as PgValues, Value};
use subql::catalog_helpers;
use subql::testing::TestEvent;
use subql::visibility::{EventRow, RowView, RowWrite, Verdict, VisibilityPolicy, WriteOp};

/// The catalog both the read filter and the snapshot encoder parse. Table DDL
/// only, so it parses cleanly. The policies are installed separately.
const CATALOG_DDL: &str = "\
CREATE TABLE papers (id INT PRIMARY KEY, owner TEXT, body TEXT);\
CREATE TABLE paper_shares (paper_id INT, viewer TEXT, PRIMARY KEY (paper_id, viewer));";

const REPLICA_DDL: &str = "CREATE TABLE papers (id INTEGER PRIMARY KEY, owner TEXT, body TEXT);";

const POLICIES: &str = "\
ALTER TABLE papers ENABLE ROW LEVEL SECURITY;
ALTER TABLE paper_shares ENABLE ROW LEVEL SECURITY;
CREATE POLICY papers_p ON papers USING (
    owner = current_setting('app.user_id', true)
    OR EXISTS (SELECT 1 FROM paper_shares s WHERE s.paper_id = papers.id
        AND s.viewer = ANY(string_to_array(current_setting('app.subjects', true), ','))));
CREATE POLICY shares_read ON paper_shares FOR SELECT USING (
    viewer = ANY(string_to_array(current_setting('app.subjects', true), ',')));
CREATE POLICY shares_insert ON paper_shares FOR INSERT WITH CHECK (
    EXISTS (SELECT 1 FROM papers p WHERE p.id = paper_id));
CREATE POLICY shares_delete ON paper_shares FOR DELETE USING (true);";

fn rules() -> connetto_server::rules::Rules {
    connetto_server::rules::Rules::of::<String, connetto_test_harness::ConnettoDefaults>(
        connetto_translate::Documents::new(
            CATALOG_DDL,
            POLICIES,
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ),
        true,
    )
    .expect("fixture rules")
}

fn authorization(reader: Pool<AsyncPgConnection>) -> Authorization<String> {
    Authorization::new(&rules(), reader).expect("authorization")
}

fn watchers() -> connetto_server::WatcherContext {
    connetto_server::WatcherContext::new(
        rules().catalog_arc().as_ref(),
        connetto_core::KindRoles::defaults().clone(),
        connetto_core::auth::UnsetSettings::ALWAYS_BOUND,
    )
}

diesel::table! {
    /// Row from the papers test fixture.
    papers (id) {
        /// Paper identifier, the primary key.
        id -> Integer,
        /// Person who owns the paper.
        owner -> Text,
        /// Paper content.
        body -> Text,
    }
}

/// The share key the fixture grants over paper 2. Fixed rather than minted so
/// the read assertions do not depend on the minting path.
const SHARED_KEY: &str = "key:shared-with-me";
/// A key the fixture grants nothing to.
const IDLE_KEY: &str = "key:grants-nothing";

/// Create the tables, the rows, the policies and the reader role, then hand
/// back a pool connected as a role that RLS actually applies to.
///
/// The union is one policy: your own rows, plus whatever a share key you hold
/// is granted. `paper_shares` needs its own read policy or the `EXISTS` above
/// finds nothing, and its insert policy is what closes the gap between the
/// resource connetto checked and the row the application writes.
async fn setup(fixture: &Fixture) -> Pool<AsyncPgConnection> {
    let admin = fixture.admin();
    let mut conn = admin.get().await.expect("admin connection");
    let statements = [
        "DROP TABLE IF EXISTS papers, paper_shares CASCADE",
        "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_reader') \
         THEN CREATE ROLE app_reader LOGIN PASSWORD 'app_reader'; END IF; END $$",
        "CREATE TABLE papers (id INT PRIMARY KEY, owner TEXT, body TEXT)",
        "CREATE TABLE paper_shares (paper_id INT, viewer TEXT, PRIMARY KEY (paper_id, viewer))",
        "INSERT INTO papers VALUES (1, 'f7d8be13-2a72-5104-bd02-7a5964737a91', 'a'), (2, '515e93c6-3782-59db-96be-ad5b8cf872a5', 'b'), (3, '515e93c6-3782-59db-96be-ad5b8cf872a5', 'c')",
        "GRANT USAGE ON SCHEMA public TO app_reader",
        "GRANT SELECT ON papers TO app_reader, anon, authenticated, bot_installation, bot, delegated",
        "GRANT SELECT, INSERT, DELETE ON paper_shares \
         TO app_reader, anon, authenticated, bot_installation, bot, delegated",
    ];
    for statement in statements {
        AsyncRunQueryDsl::execute(sql_query(statement), &mut *conn)
            .await
            .expect("setup statement");
    }
    diesel_async::SimpleAsyncConnection::batch_execute(&mut *conn, POLICIES)
        .await
        .expect("install policies");
    grant(&mut conn, 2, SHARED_KEY).await;
    drop(conn);
    fixture
        .setup_roles(connetto_test_harness::FIXTURE_ROLES)
        .await;
    pool_for(&with_user(fixture.admin_url(), "app_reader", "app_reader")).await
}

/// Write one permission row as the admin, which is how the application would,
/// on a connection RLS does not apply to.
async fn grant(conn: &mut AsyncPgConnection, paper: i32, viewer: &str) {
    AsyncRunQueryDsl::execute(
        sql_query(format!(
            "INSERT INTO paper_shares VALUES ({paper}, '{viewer}') ON CONFLICT DO NOTHING"
        )),
        conn,
    )
    .await
    .expect("grant");
}

/// A caller with an identity, capabilities, or both, in the shape a handshake
/// would have produced.
fn caller(user: Option<&str>, keys: &[&str]) -> Principal {
    let handle = SessionId::from_token_hash(user.unwrap_or("anonymous"));
    let mut principal = Principal::unidentified(handle);
    if let Some(user) = user {
        principal
            .accept(Subject::Identity(VerifiedSession {
                context: AuthContext::new(connetto_test_harness::ids::user(user)),
                session_id: handle,
                bot_list: None,
            }))
            .expect("one identity");
    }
    for key in keys {
        principal
            .accept(Subject::Capability(CapabilitySubject::new(*key)))
            .expect("a capability always folds in");
    }
    principal
}

/// The fixture's three rows, complete, so the view handed to the policy is the
/// row rather than only its key.
const PAPERS: [(i32, &str, &str); 3] = [
    (1, "f7d8be13-2a72-5104-bd02-7a5964737a91", "a"),
    (2, "515e93c6-3782-59db-96be-ad5b8cf872a5", "b"),
    (3, "515e93c6-3782-59db-96be-ad5b8cf872a5", "c"),
];

/// Which papers the change path would deliver, asked one row at a time exactly
/// as the fan-out does, through the same row view a replication event carries.
async fn visible_on_change_path(auth: &Authorization<String>, caller: &Principal) -> Vec<i32> {
    let rules = rules();
    let catalog = rules.catalog_arc();
    let table = catalog_helpers::table_id::<PgValues, _>(catalog.as_ref(), "papers")
        .expect("papers is in the catalog");
    let watchers = [watchers().watcher(Arc::new(caller.clone()))];
    let mut verdicts = Vec::new();
    let mut seen = Vec::new();
    for (id, owner, body) in PAPERS {
        let event = TestEvent::<PgValues>::insert(
            table,
            vec![
                Value::Int(i64::from(id)),
                Value::String(owner.to_owned()),
                Value::String(body.to_owned()),
            ],
        )
        .with_pk_columns([0u16]);
        let row =
            EventRow::current(&event, catalog.as_ref()).expect("an insert carries a post-image");
        Verdict::reset(&mut verdicts, watchers.len());
        auth.may_see(&row, &watchers, &mut verdicts)
            .await
            .expect("the visibility question");
        if matches!(verdicts.as_slice(), [Verdict::Allow, ..]) {
            seen.push(id);
        }
    }
    seen
}

/// Which papers a fresh snapshot delivers, read back off a replica the
/// patchset was applied to, so the assertion is on rows a client would hold.
async fn visible_in_snapshot(source: &PgSnapshotSource, caller: &Principal) -> Vec<i32> {
    let page = source
        .snapshot_page(
            "SELECT * FROM papers",
            &[],
            caller,
            &connetto_server::PageSpec {
                after: None,
                max_rows: 1024,
                timeout: std::time::Duration::from_secs(30),
            },
        )
        .await
        .expect("snapshot");
    let mut replica = SqliteConnection::establish(":memory:").expect("open replica");
    diesel::RunQueryDsl::execute(sql_query(REPLICA_DDL), &mut replica).expect("replica ddl");
    let compressed = zstd::encode_all(page.patchset.as_slice(), 3).expect("compress");
    Materializer::builder(CATALOG_DDL)
        .build()
        .expect("applier")
        .apply_diffset(&compressed, &mut replica)
        .expect("apply snapshot");
    diesel::RunQueryDsl::load(
        papers::table.order(papers::id).select(papers::id),
        &mut replica,
    )
    .expect("read replica")
}

#[tokio::test]
async fn a_capability_grants_exactly_its_relations_and_nothing_else() {
    let fixture = Fixture::acquire().await;
    let reader = setup(&fixture).await;
    let auth = authorization(reader.clone());
    let source =
        PgSnapshotSource::from_ddl(reader, &connetto_test_harness::engine_ddl(CATALOG_DDL))
            .expect("build snapshot source");

    // No identity and no key: the deployment's policy shows a stranger nothing.
    let stranger = caller(None, &[]);
    assert_eq!(
        visible_on_change_path(&auth, &stranger).await,
        Vec::<i32>::new()
    );
    assert_eq!(
        visible_in_snapshot(&source, &stranger).await,
        Vec::<i32>::new()
    );

    // No identity, holding the key: exactly the shared paper. Not paper 1,
    // which belongs to somebody else, and not paper 3, which is the same
    // owner's unshared paper and is what catches a policy matching everything.
    let bearer = caller(None, &[SHARED_KEY]);
    assert_eq!(visible_on_change_path(&auth, &bearer).await, vec![2]);
    assert_eq!(visible_in_snapshot(&source, &bearer).await, vec![2]);

    // A key nothing was granted to buys nothing, so holding a key is not
    // itself the permission.
    let idle = caller(None, &[IDLE_KEY]);
    assert_eq!(
        visible_on_change_path(&auth, &idle).await,
        Vec::<i32>::new()
    );
    assert_eq!(visible_in_snapshot(&source, &idle).await, Vec::<i32>::new());
}

#[tokio::test]
async fn a_signed_in_caller_holding_a_key_sees_exactly_the_union() {
    let fixture = Fixture::acquire().await;
    let reader = setup(&fixture).await;
    let auth = authorization(reader.clone());
    let source =
        PgSnapshotSource::from_ddl(reader, &connetto_test_harness::engine_ddl(CATALOG_DDL))
            .expect("build snapshot source");

    // Alice alone sees her own paper.
    let alone = caller(Some("alice"), &[]);
    assert_eq!(visible_on_change_path(&auth, &alone).await, vec![1]);
    assert_eq!(visible_in_snapshot(&source, &alone).await, vec![1]);

    // Alice holding a key over bob's paper 2 sees the union and not one row
    // more. Paper 3 is bob's too and is the whole point of the assertion.
    let both = caller(Some("alice"), &[SHARED_KEY]);
    assert_eq!(visible_on_change_path(&auth, &both).await, vec![1, 2]);
    assert_eq!(visible_in_snapshot(&source, &both).await, vec![1, 2]);

    // Several keys at once, only one of them granted anything.
    let many = caller(Some("alice"), &[IDLE_KEY, SHARED_KEY]);
    assert_eq!(visible_on_change_path(&auth, &many).await, vec![1, 2]);
    assert_eq!(visible_in_snapshot(&source, &many).await, vec![1, 2]);
}

#[tokio::test]
async fn deleting_the_relation_removes_the_access() {
    let fixture = Fixture::acquire().await;
    let reader = setup(&fixture).await;
    let auth = authorization(reader.clone());
    let source = PgSnapshotSource::from_ddl(
        reader.clone(),
        &connetto_test_harness::engine_ddl(CATALOG_DDL),
    )
    .expect("build source");
    let bearer = caller(None, &[SHARED_KEY]);
    assert_eq!(visible_on_change_path(&auth, &bearer).await, vec![2]);

    let admin = fixture.admin();
    let mut conn = admin.get().await.expect("admin connection");
    AsyncRunQueryDsl::execute(
        sql_query(format!(
            "DELETE FROM paper_shares WHERE viewer = '{SHARED_KEY}'"
        )),
        &mut *conn,
    )
    .await
    .expect("withdraw");
    drop(conn);

    // The token is still cryptographically fine and still names the subject.
    // The subject simply has no relations left, on either executor.
    assert_eq!(
        visible_on_change_path(&auth, &bearer).await,
        Vec::<i32>::new()
    );
    assert_eq!(
        visible_in_snapshot(&source, &bearer).await,
        Vec::<i32>::new()
    );
}

#[tokio::test]
async fn a_caller_cannot_mint_a_capability_over_a_resource_it_cannot_read() {
    let fixture = Fixture::acquire().await;
    let reader = setup(&fixture).await;
    let auth = Arc::new(authorization(reader.clone()));
    let ddl = connetto_test_harness::engine_ddl(CATALOG_DDL);
    let rows = Arc::new(PgSnapshotSource::from_ddl(reader, &ddl).expect("build snapshot source"));
    let authority = Arc::new(TokenAuthority::generate(&AuthConfig::default()).expect("keypair"));
    // Every successful mint is recorded, every refusal is not. The refusals
    // below are authorization denials, which go to the log by the split in
    // `08-authorization.md`, so this asserts the half of that split a future
    // change is most likely to break.
    let recorded: Arc<Mutex<Vec<AuthEvent>>> = Arc::default();
    let sink = Arc::clone(&recorded);
    let issuer = CapabilityIssuer::new(
        authority,
        auth,
        rows,
        &AuthConfig::default(),
        Arc::new(move |event| sink.lock().expect("sink").push(event)),
    )
    .with_watchers(watchers());

    let alice_paper = [Value::<PgValues>::Int(1)];
    let bob_paper = [Value::<PgValues>::Int(3)];

    // Alice may share her own paper.
    let minted = issuer
        .issue(
            &caller(Some("alice"), &[]),
            "papers",
            &alice_paper,
            ShareLevel::read(),
            None,
        )
        .await
        .expect("alice may share what she owns");

    // She may not share bob's, and neither may a caller with nothing at all.
    let refused = issuer
        .issue(
            &caller(Some("alice"), &[]),
            "papers",
            &bob_paper,
            ShareLevel::read(),
            None,
        )
        .await
        .expect_err("alice cannot share a paper she cannot read");
    assert!(
        matches!(refused, ShareError::Unauthorized { .. }),
        "expected Unauthorized, got {refused:?}"
    );
    let refused = issuer
        .issue(
            &caller(None, &[]),
            "papers",
            &alice_paper,
            ShareLevel::read(),
            None,
        )
        .await
        .expect_err("a stranger cannot share anything");
    assert!(
        matches!(refused, ShareError::Unauthorized { .. }),
        "expected Unauthorized, got {refused:?}"
    );

    // Holding the key over paper 2 is enough to pass on paper 2 alone, so the
    // check is the same read question every other caller asks.
    let bearer = caller(None, &[SHARED_KEY]);
    let shared_paper = [Value::<PgValues>::Int(2)];
    let reshared = issuer
        .issue(&bearer, "papers", &shared_paper, ShareLevel::read(), None)
        .await
        .expect("a key holder may reshare what the key opens");
    let refused = issuer
        .issue(&bearer, "papers", &bob_paper, ShareLevel::read(), None)
        .await
        .expect_err("the key opens paper 2 only");
    assert!(
        matches!(refused, ShareError::Unauthorized { .. }),
        "expected Unauthorized, got {refused:?}"
    );

    let recorded = recorded.lock().expect("sink");
    assert_eq!(
        recorded.len(),
        2,
        "two mints succeeded and three were refused, so two rows: {recorded:?}"
    );
    for event in recorded.iter() {
        assert_eq!(event.op, AuthOp::CapabilityMinted);
        assert_eq!(
            event.table_name.as_deref(),
            Some("papers"),
            "a mint names the table it shared"
        );
        assert!(event.pk.is_some(), "a mint names the row it shared");
    }
    assert_eq!(
        recorded[0].user_id,
        Some(connetto_test_harness::ids::user("alice")),
        "the mint runs as the caller, so the row names them"
    );
    assert_eq!(
        recorded[1].user_id, None,
        "a key holder with no identity mints without one"
    );
    assert_eq!(
        [recorded[0].subject.clone(), recorded[1].subject.clone()],
        [Some(minted.key.to_string()), Some(reshared.key.to_string())],
        "a mint names the key it minted, which the application's grant names"
    );
}

#[tokio::test]
async fn the_grant_row_itself_is_refused_when_the_sharer_cannot_read_the_paper() {
    // Connetto checks the resource the caller names and hands back a key, and
    // the application then writes the permission row. Nothing in connetto sees
    // that insert, so what stops it naming a different paper is the policy on
    // the sharing table, which is the same policy source as everything else.
    let fixture = Fixture::acquire().await;
    let reader = setup(&fixture).await;
    let mut conn = reader.get().await.expect("reader connection");
    AsyncRunQueryDsl::execute(
        sql_query(
            "SELECT set_config('app.user_id', '515e93c6-3782-59db-96be-ad5b8cf872a5', false)",
        ),
        &mut *conn,
    )
    .await
    .expect("bind bob");

    AsyncRunQueryDsl::execute(
        sql_query("INSERT INTO paper_shares VALUES (3, 'key:bobs-own')"),
        &mut *conn,
    )
    .await
    .expect("bob may grant over the paper he owns");

    let refused = AsyncRunQueryDsl::execute(
        sql_query("INSERT INTO paper_shares VALUES (1, 'key:not-bobs')"),
        &mut *conn,
    )
    .await
    .expect_err("bob cannot grant over alice's paper");
    assert!(
        refused
            .to_string()
            .to_lowercase()
            .contains("row-level security"),
        "expected an RLS refusal, got {refused}"
    );
}

// Everything below needs no database: a token is checked by arithmetic.

#[tokio::test]
async fn an_expired_capability_is_refused() {
    let authority = TokenAuthority::generate(&AuthConfig::default()).expect("keypair");
    let subject = CapabilitySubject::new(<String as MintCapabilityKey>::mint());
    let issued_at = SystemTime::now() - Duration::from_secs(3600);
    let ttl = Duration::from_secs(60);

    let expired = authority
        .mint_capability(&subject, issued_at, ttl)
        .expect("mint");
    authority
        .check_grant::<String>(&connetto_core::messages::Grant::new(expired))
        .expect_err("a capability minted an hour ago with a minute of life is refused");

    let live = authority
        .mint_capability(&subject, SystemTime::now(), ttl)
        .expect("mint");
    let checked = authority
        .check_grant::<String>(&connetto_core::messages::Grant::new(live))
        .expect("a live capability checks out");
    assert_eq!(
        checked.subject,
        Subject::Capability(subject),
        "the check reads back the subject that was signed"
    );
}

/// The catalog of the row sources below, whose rows no array column decodes
/// against.
static NO_TABLES: std::sync::LazyLock<subql::ParserDB> = std::sync::LazyLock::new(|| {
    subql::ParserDB::parse(&PostgreSqlDialect {}, "").expect("the empty catalog parses")
});

/// A row source that always finds the row, so the lifetime assertions need no
/// database.
struct AlwaysFound;

impl RowSource for AlwaysFound {
    type Error = std::convert::Infallible;
    type Catalog = subql::ParserDB;

    fn catalog(&self) -> &subql::ParserDB {
        &NO_TABLES
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn read_row(
        &self,
        _caller: &Principal,
        _table: &str,
        _key: &[Value<PgValues>],
    ) -> Result<Option<SourceRow>, Self::Error> {
        Ok(Some(SourceRow {
            table_id: 0,
            values: Vec::new(),
            key: Vec::new(),
        }))
    }
}

/// A row source that always returns a row whose first column is the fixed
/// integer, so the roster policy can detect the row as withheld.
struct FixedRow(i64);

impl RowSource for FixedRow {
    type Error = std::convert::Infallible;
    type Catalog = subql::ParserDB;

    fn catalog(&self) -> &subql::ParserDB {
        &NO_TABLES
    }

    fn read_row(
        &self,
        _caller: &Principal,
        _table: &str,
        _key: &[Value<PgValues>],
    ) -> impl Future<Output = Result<Option<SourceRow>, Self::Error>> {
        std::future::ready(Ok(Some(SourceRow {
            table_id: 0,
            values: vec![Value::Int(self.0)],
            key: vec![0],
        })))
    }
}

/// A policy that shows the caller its fixture named and refuses one verb, so the
/// mint's two questions can disagree over a fixed row and every share level.
///
/// Since R50 the row-level-security answerer refuses a verb the caller cannot
/// perform too, proven against a real policy in `rls_write_question.rs`. This
/// double stays because it is cheap, needs no Postgres, and covers every level
/// combination, while that suite covers the shipped answerer over a real one.
/// The exemption this comment used to record, that the answerer allowed every
/// write by design and so could not play this part, is gone.
///
/// The read half is the shared stand-in rather than a yes to everybody (R9), so
/// this double cannot pass a test that stopped asking the read question.
struct ReadOnlyPolicy {
    refuses: WriteOp,
    reads: RosterAuth,
}

impl ReadOnlyPolicy {
    /// Refuse `verb` for the one caller this fixture mints as.
    fn refusing(verb: WriteOp) -> Self {
        Self {
            refuses: verb,
            reads: RosterAuth::granting("alice", crate::served_tables(CATALOG_DDL))
                .withholding(WITHHELD_ID),
        }
    }
}

wide_policy_reach!(ReadOnlyPolicy, crate::served_tables(CATALOG_DDL));

impl VisibilityPolicy for ReadOnlyPolicy {
    type Watcher = connetto_server::Watcher<String>;
    type Error = std::convert::Infallible;
    type Backend = PgValues;

    fn may_see<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> impl Future<Output = Result<(), Self::Error>> + Send
    where
        R: RowView<Backend = PgValues> + Sync + ?Sized,
    {
        self.reads.may_see(row, watchers, verdicts)
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn may_write<R>(
        &self,
        write: RowWrite<'_, R>,
        _watcher: &Self::Watcher,
    ) -> Result<Verdict, Self::Error>
    where
        R: RowView<Backend = PgValues> + Sync + ?Sized,
    {
        Ok(if write.op() == self.refuses {
            Verdict::Deny
        } else {
            Verdict::Allow
        })
    }
}

fn issuer_over(policy: ReadOnlyPolicy) -> CapabilityIssuer<ReadOnlyPolicy, AlwaysFound> {
    let config = AuthConfig::default();
    let authority = Arc::new(TokenAuthority::generate(&config).expect("keypair"));
    CapabilityIssuer::new(
        authority,
        Arc::new(policy),
        Arc::new(AlwaysFound),
        &config,
        Arc::new(|_| {}),
    )
}

#[tokio::test]
async fn a_caller_who_may_read_but_not_write_is_refused_a_write_share() {
    let issuer = issuer_over(ReadOnlyPolicy::refusing(WriteOp::Update));
    let caller = caller(Some("alice"), &[]);

    // The read share is unaffected: the write question is never asked.
    let read = issuer
        .issue(&caller, "papers", &[], ShareLevel::read(), None)
        .await
        .expect("reading is allowed, so a read share is minted");
    assert!(
        read.level.is_read_only(),
        "the reply reports what was certified, and nothing was"
    );

    let refused = issuer
        .issue(
            &caller,
            "papers",
            &[],
            ShareLevel::read().with_update(),
            None,
        )
        .await
        .expect_err("updating is denied, so the share is refused");
    assert!(
        matches!(
            refused,
            ShareError::NotWritable {
                op: WriteOp::Update,
                ..
            }
        ),
        "expected NotWritable naming the denied verb, got {refused:?}"
    );

    // Every named verb must allow, so one denial among several refuses the lot,
    // and the refusal names the verb rather than the first one asked.
    let refused = issuer
        .issue(
            &caller,
            "papers",
            &[],
            ShareLevel::read().with_delete().with_update(),
            None,
        )
        .await
        .expect_err("one denied verb refuses the whole share");
    assert!(
        matches!(
            refused,
            ShareError::NotWritable {
                op: WriteOp::Update,
                ..
            }
        ),
        "expected the denied verb, got {refused:?}"
    );
}

#[tokio::test]
async fn a_caller_who_may_do_both_gets_both_and_the_reply_says_which() {
    // Nothing a share can name is refused here, so this is the positive half:
    // a level the policy allows is certified in full. Creating is the refusal
    // precisely because a share cannot name it, so it never reaches the
    // policy.
    let issuer = issuer_over(ReadOnlyPolicy::refusing(WriteOp::Insert));
    let caller = caller(Some("alice"), &[]);
    let level = ShareLevel::read().with_update().with_delete();

    let share = issuer
        .issue(&caller, "papers", &[], level, None)
        .await
        .expect("both verbs are allowed");
    assert_eq!(
        share.level, level,
        "the reply reports exactly the verbs the caller named"
    );
    assert!(!share.level.is_read_only());

    // The same shape of issuer can still say no, which keeps the positive half
    // honest.
    issuer_over(ReadOnlyPolicy::refusing(WriteOp::Delete))
        .issue(
            &caller,
            "papers",
            &[],
            ShareLevel::read().with_delete(),
            None,
        )
        .await
        .expect_err("a refused verb is still refused");
}

#[tokio::test]
async fn a_verb_the_caller_did_not_name_is_never_asked_about() {
    // The read half of the mint is unchanged, which is what makes a read share
    // over a row nobody may write still work. Refusing every verb and asking
    // about none must still mint.
    for refuses in [WriteOp::Insert, WriteOp::Update, WriteOp::Delete] {
        issuer_over(ReadOnlyPolicy::refusing(refuses))
            .issue(
                &caller(Some("alice"), &[]),
                "papers",
                &[],
                ShareLevel::read(),
                None,
            )
            .await
            .expect("a read share asks no write question");
    }
}

#[tokio::test]
async fn a_lifetime_over_the_ceiling_is_refused_rather_than_shortened() {
    let config = AuthConfig::new()
        .with_capability_ttl(Duration::from_secs(60))
        .with_capability_max_ttl(Duration::from_secs(600));
    let authority = Arc::new(TokenAuthority::generate(&config).expect("keypair"));
    let issuer = CapabilityIssuer::new(
        authority,
        Arc::new(
            RosterAuth::granting("alice", crate::served_tables(CATALOG_DDL))
                .withholding(WITHHELD_ID),
        ),
        Arc::new(AlwaysFound),
        &config,
        Arc::new(|_| {}),
    );
    let caller = caller(Some("alice"), &[]);

    let refused = issuer
        .issue(
            &caller,
            "papers",
            &[],
            ShareLevel::read(),
            Some(Duration::from_secs(601)),
        )
        .await
        .expect_err("over the ceiling");
    assert!(
        matches!(refused, ShareError::TtlTooLong { .. }),
        "expected TtlTooLong, got {refused:?}"
    );
    issuer
        .issue(
            &caller,
            "papers",
            &[],
            ShareLevel::read(),
            Some(Duration::from_secs(600)),
        )
        .await
        .expect("exactly the ceiling is allowed");
}

#[tokio::test]
async fn the_withheld_row_cannot_be_minted_into_a_share() {
    // The roster withholds one row from everybody, including a granted caller.
    // When the issuer reads that row and asks the policy, the verdict is never
    // set to Allow, and the mint returns Unauthorized rather than a token.
    let config = AuthConfig::default();
    let authority = Arc::new(TokenAuthority::generate(&config).expect("keypair"));
    let policy =
        RosterAuth::granting("alice", crate::served_tables(CATALOG_DDL)).withholding(WITHHELD_ID);
    let issuer = CapabilityIssuer::new(
        authority,
        Arc::new(policy),
        Arc::new(FixedRow(WITHHELD_ID)),
        &config,
        Arc::new(|_| {}),
    );
    let refused = issuer
        .issue(
            &caller(Some("alice"), &[]),
            "papers",
            &[],
            ShareLevel::read(),
            None,
        )
        .await
        .expect_err("the withheld row is refused to every caller");
    assert!(
        matches!(refused, ShareError::Unauthorized { .. }),
        "expected Unauthorized for the withheld row, got {refused:?}"
    );
}

#[tokio::test]
async fn no_minted_token_carries_a_permission() {
    // Asserted by reading the signed payload rather than the claims struct, so
    // a field added to that struct later fails here.
    let authority = TokenAuthority::generate(&AuthConfig::default()).expect("keypair");
    let key = <String as MintCapabilityKey>::mint();
    let token = authority
        .mint_capability(
            &CapabilitySubject::<String>::new(key.clone()),
            SystemTime::now(),
            Duration::from_secs(60),
        )
        .expect("mint");

    let payload = token.split('.').nth(1).expect("a JWT has three parts");
    let claims: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(&base64url(payload)).expect("the payload is JSON");
    let mut names: Vec<&str> = claims.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["aud", "exp", "iat", "iss", "knd", "sub"],
        "a capability names a subject, an issuer, an audience and a lifetime, \
         and says nothing about what the subject may do"
    );
    assert_eq!(claims["sub"], serde_json::Value::String(key));
    assert_eq!(claims["knd"], serde_json::Value::String("key".to_owned()));
}

/// Decode unpadded base64url, which is what a JWT segment is.
fn base64url(segment: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Vec::with_capacity(segment.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0_u32;
    for byte in segment.bytes() {
        let value = ALPHABET
            .iter()
            .position(|c| *c == byte)
            .expect("a base64url character");
        acc = (acc << 6) | u32::try_from(value).expect("six bits");
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xFF).expect("one byte"));
        }
    }
    out
}
