//! R85: per-viewer re-execution over a Row-Level-Security table, end to end.
//!
//! An aggregate over an RLS table cannot share one fold across viewers, so
//! subql refuses it at registration. connetto answers the refusal by
//! re-registering with per-consumer database reads under the asking viewer's
//! own identity binding, so two viewers subscribing the same statistic each
//! receive their own answer over the rows their policies grant, a change to
//! one viewer's rows moves only that viewer's number, and an unidentified
//! caller keeps the refusal because there is nobody to read as.
//!
//! Needs Docker: the fixture starts its own Postgres. Like every RLS test,
//! the reads must run as a non-superuser role that does not own the table,
//! since a superuser or the owner bypasses RLS silently: the test creates
//! `app_reader` for the connector and does privileged setup as admin.

use std::sync::Arc;
use std::time::Duration;

use connetto_core::messages::{
    AggregateUpdate, ControlMessage, FullResyncReason, SUBSCRIPTION_REFUSED,
};
use connetto_core::test_support::TestGrantChecker;
use connetto_server::{
    AbuseConfig, ManagerBuilder, Materializer, PgReadConnector, PgSnapshotSource, RequestGuard,
    RuntimeWritableCatalog, SessionConfig, SessionManager, ThrottleConfig, TierLimits,
    pg_write_target,
};
use connetto_test_harness::{Client, ConnettoDefaults, Fixture, RosterAuth, pool_for, with_user};
use subql::{CdcSource, PgSqliteEmuSource, SourceItem};

use super::share_key_clock::ExpiryClock;

/// The catalog DDL carries the RLS marker: subql classifies the table from
/// the parsed DDL, and without it the aggregate registers as a shared fold
/// and nothing here fires.
const PG_DDL: &str = "CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT); \
                      ALTER TABLE notes ENABLE ROW LEVEL SECURITY;";
/// The emulated change source runs plain SQLite DDL, no policy machinery.
const EMU_DDL: &str = "CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT);";
const QUERY: &str = "SELECT COUNT(*) FROM notes";

/// A manager whose computed reads run as `app_reader`, subject to RLS.
type Manager = SessionManager<PgSnapshotSource, RosterAuth, ConnettoDefaults, PgReadConnector>;

/// The policy every identity-only case installs.
const OWNER_IS_CALLER: &str = "owner = current_setting('app.user_id', true)";

/// A policy admitting the identity or any packed capability subject, which is
/// chapter 08's union row.
const OWNER_IS_CALLER_OR_SUBJECT: &str = "owner = current_setting('app.user_id', true) OR owner = ANY(string_to_array(current_setting('app.subjects', true), ','))";

/// Provision the RLS table and the reader role, then build the manager whose
/// connector reads as that role.
async fn manager(fixture: &Fixture) -> Arc<Manager> {
    manager_under(fixture, OWNER_IS_CALLER, SessionConfig::new()).await
}

/// [`manager`] whose `notes` policy is `policy`.
async fn manager_under(fixture: &Fixture, policy: &str, session: SessionConfig) -> Arc<Manager> {
    fixture
        .setup(&[
            "DROP TABLE IF EXISTS notes CASCADE",
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_reader') \
             THEN CREATE ROLE app_reader LOGIN PASSWORD 'app_reader'; END IF; END $$",
            "CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT)",
            "ALTER TABLE notes ENABLE ROW LEVEL SECURITY",
            format!("CREATE POLICY notes_p ON notes USING ({policy})").as_str(),
            "GRANT USAGE ON SCHEMA public TO app_reader",
            "GRANT SELECT ON notes TO app_reader",
        ])
        .await;
    let reader = pool_for(&with_user(fixture.admin_url(), "app_reader", "app_reader")).await;
    let guard = Arc::new(RequestGuard::new(
        ThrottleConfig::default()
            .with_identified(TierLimits::identified().with_read_timeout(Duration::from_secs(30))),
        AbuseConfig::default(),
    ));
    let admin = fixture.admin().clone();
    ManagerBuilder::new(
        Materializer::builder(PG_DDL)
            .with_write_catalog(RuntimeWritableCatalog::default())
            .with_read_connector(PgReadConnector::with_session_setup(reader.clone()))
            .build()
            .expect("build materializer"),
        PgSnapshotSource::from_ddl(admin.clone(), PG_DDL).expect("snapshot source"),
        RosterAuth::granting_nobody(crate::served_tables(PG_DDL)),
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(reader),
        pg_write_target::<ConnettoDefaults>(admin, PG_DDL).expect("build write target"),
    )
    .with_guard(guard)
    .with_session(session)
    .build()
}

/// One in-process client on its own session.
fn connect(manager: &Arc<Manager>) -> Client {
    super::loopback_session::connect(|end| Arc::clone(manager).serve(end))
}

/// The next aggregate frame for `sub_id`.
async fn next_aggregate(client: &mut Client, sub_id: &str) -> AggregateUpdate {
    let mut control = client.next_control().await;
    if let ControlMessage::AggregateColumns(columns) = &control {
        assert_eq!(columns.sub_id, sub_id);
        control = client.next_control().await;
    }
    let ControlMessage::AggregateUpdate(update) = control else {
        panic!("expected an aggregate frame for {sub_id}");
    };
    assert_eq!(update.sub_id, sub_id);
    update
}

/// The integer in a scalar aggregate answer.
fn count_of(update: &AggregateUpdate) -> i64 {
    super::reexec::integer(update)
}

/// Run `sql` on the emulated source and dispatch every event it produced.
async fn apply(source: &mut PgSqliteEmuSource, manager: &Arc<Manager>, sql: &str) {
    source.execute_sql(sql).expect("execute dml");
    while let Some(item) = source.next_item().await.expect("poll source") {
        let SourceItem::Event(event) = item else {
            continue;
        };
        manager.dispatch_event(&event).await.expect("dispatch");
    }
}

/// The R85 done-when: two viewers subscribing the same aggregate over an RLS
/// table each receive their own value, and a change to one viewer's rows
/// changes only the affected viewer's result.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_viewers_get_their_own_statistic_over_an_rls_table() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    fixture
        .exec("INSERT INTO notes VALUES (1, 'f7d8be13-2a72-5104-bd02-7a5964737a91'), (2, 'f7d8be13-2a72-5104-bd02-7a5964737a91'), (3, 'f7d8be13-2a72-5104-bd02-7a5964737a91'), (10, '515e93c6-3782-59db-96be-ad5b8cf872a5')")
        .await;

    let mut alice = connect(&manager);
    alice
        .handshake_with(
            "alice",
            &format!("user:{}", connetto_test_harness::ids::user("alice")),
        )
        .await;
    alice.subscribe("mine", QUERY).await;
    let seed = next_aggregate(&mut alice, "mine").await;
    assert_eq!(count_of(&seed), 3, "alice counts only her own rows");

    let mut bob = connect(&manager);
    bob.handshake_with(
        "bob",
        &format!("user:{}", connetto_test_harness::ids::user("bob")),
    )
    .await;
    bob.subscribe("mine", QUERY).await;
    let seed = next_aggregate(&mut bob, "mine").await;
    assert_eq!(count_of(&seed), 1, "bob counts only his own row");

    // A change to alice's rows: her count moves, bob's does not. The
    // re-execution reads the source, so the fixture moves first and the
    // emulated change stream then triggers the per-viewer re-reads.
    fixture
        .exec("INSERT INTO notes VALUES (4, 'f7d8be13-2a72-5104-bd02-7a5964737a91')")
        .await;
    let mut source = PgSqliteEmuSource::open_in_memory(EMU_DDL).expect("open emu source");
    apply(
        &mut source,
        &manager,
        "INSERT INTO notes VALUES (4, 'f7d8be13-2a72-5104-bd02-7a5964737a91')",
    )
    .await;
    let moved = next_aggregate(&mut alice, "mine").await;
    assert_eq!(count_of(&moved), 4, "alice's own statistic moved");

    // Bob's answer, whether or not his re-read emitted a frame, still counts
    // one row: drain everything ahead of a ping fence and assert each frame.
    match bob.barrier(7).await {
        ControlMessage::Pong(pong) => assert_eq!(pong.nonce, 7),
        ControlMessage::AggregateUpdate(update) => {
            assert_eq!(
                count_of(&update),
                1,
                "a change to alice's rows must not move bob's statistic"
            );
            let ControlMessage::Pong(pong) = bob.next_control().await else {
                panic!("one re-read emits at most one frame before the fence");
            };
            assert_eq!(pong.nonce, 7);
        }
        other => panic!("unexpected frame ahead of the fence: {other:?}"),
    }
}

/// The refusal half: a caller whose handshake resolved no identity cannot be
/// read as, so the aggregate over the RLS table keeps its refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unidentified_caller_keeps_the_rls_aggregate_refusal() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;

    let mut anon = connect(&manager);
    anon.handshake_unidentified("anon").await;
    anon.subscribe("mine", QUERY).await;
    let ControlMessage::NonFatalError(refusal) = anon.next_control().await else {
        panic!("an unidentified caller's RLS aggregate must be refused");
    };
    assert_eq!(refusal.detail, SUBSCRIPTION_REFUSED);
}

/// A share key is somebody to read as, so a key-only viewer takes the
/// per-viewer read instead of the refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_only_viewer_gets_its_own_statistic() {
    let fixture = Fixture::acquire().await;
    let manager = manager_under(&fixture, OWNER_IS_CALLER_OR_SUBJECT, SessionConfig::new()).await;
    fixture
        .exec("INSERT INTO notes VALUES (1, 'key:k1'), (2, 'key:k1'), (10, 'f7d8be13-2a72-5104-bd02-7a5964737a91')")
        .await;

    let mut holder = connect(&manager);
    holder.handshake_with("holder-k1", "key:k1").await;
    holder.subscribe("mine", QUERY).await;
    let seed = next_aggregate(&mut holder, "mine").await;

    assert_eq!(
        count_of(&seed),
        2,
        "the key holder counts the rows its subject grants, and no others"
    );
}

/// A held key reaching its expiry replaces the viewer's statistic with the one
/// the remaining keys answer, behind a notice that drops the old one (R95).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_key_replaces_the_statistic_it_answered() {
    let fixture = Fixture::acquire().await;
    let clock = ExpiryClock::new();
    let manager = manager_under(&fixture, OWNER_IS_CALLER_OR_SUBJECT, clock.session_config()).await;
    fixture
        .exec("INSERT INTO notes VALUES (1, 'key:k1'), (2, 'key:k1'), (3, 'key:k2')")
        .await;
    let mut holder = connect(&manager);
    holder
        .handshake_presenting("holder", &[&clock.grant("key:k1"), "key:k2"], None)
        .await;
    holder.subscribe("mine", QUERY).await;
    assert_eq!(count_of(&next_aggregate(&mut holder, "mine").await), 3);
    clock.advance(Duration::from_secs(1));

    let ControlMessage::FullResyncRequired(notice) = holder.next_control().await else {
        panic!("expected the old statistic to be dropped first");
    };
    assert_eq!(notice.sub_id, "mine");
    assert_eq!(notice.reason, FullResyncReason::AuthorizationChange);
    assert_eq!(count_of(&next_aggregate(&mut holder, "mine").await), 1);
}

/// Swapping a viewer's share keys replaces its statistic with the one the new
/// keys answer, and the swap is answered after the replacement (R95).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_swap_replaces_the_statistic_the_old_keys_answered() {
    let fixture = Fixture::acquire().await;
    let manager = manager_under(&fixture, OWNER_IS_CALLER_OR_SUBJECT, SessionConfig::new()).await;
    fixture
        .exec("INSERT INTO notes VALUES (1, 'key:k1'), (2, 'key:k1'), (3, 'key:k2')")
        .await;
    let mut holder = connect(&manager);
    holder.handshake_with("holder", "key:k1").await;
    holder.subscribe("mine", QUERY).await;
    assert_eq!(count_of(&next_aggregate(&mut holder, "mine").await), 2);

    holder.replace_share_keys("swap", &["key:k2"]).await;

    let ControlMessage::FullResyncRequired(notice) = holder.next_control().await else {
        panic!("expected the old statistic to be dropped first");
    };
    assert_eq!(notice.sub_id, "mine");
    assert_eq!(notice.reason, FullResyncReason::AuthorizationChange);
    assert_eq!(count_of(&next_aggregate(&mut holder, "mine").await), 1);
    let ControlMessage::ShareKeysReplaced(answer) = holder.next_control().await else {
        panic!("expected the swap answered after the replacement");
    };
    assert_eq!(answer.request_id, "swap");
}
/// A grouped statistic over an RLS table still answers as its row objects,
/// which a keyed handle takes its group keys from.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grouped_statistic_over_an_rls_table_keeps_its_rows() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    fixture
        .exec("INSERT INTO notes VALUES (1, 'f7d8be13-2a72-5104-bd02-7a5964737a91'), (2, 'f7d8be13-2a72-5104-bd02-7a5964737a91'), (10, '515e93c6-3782-59db-96be-ad5b8cf872a5')")
        .await;

    let mut alice = connect(&manager);
    alice
        .handshake_with(
            "alice",
            &format!("user:{}", connetto_test_harness::ids::user("alice")),
        )
        .await;
    alice
        .subscribe(
            "by-owner",
            "SELECT owner, COUNT(*) FROM notes GROUP BY owner",
        )
        .await;
    let seed = next_aggregate(&mut alice, "by-owner").await;

    assert_eq!(
        seed.change,
        connetto_core::messages::AggregateChange::Replace {
            rows: vec![vec![
                connetto_core::messages::SqliteValue::Text(
                    connetto_test_harness::ids::user("alice").to_string()
                ),
                connetto_core::messages::SqliteValue::Integer(2),
            ]],
        },
    );
}
