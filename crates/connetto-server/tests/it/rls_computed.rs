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

use connetto_core::auth::ShareLinkKey;
use connetto_core::messages::{
    AggregateUpdate, ControlMessage, FullResyncReason, SUBSCRIPTION_REFUSED, SubscriptionShape,
    SubscriptionSpec,
};
use connetto_core::test_support::TestGrantChecker;
use connetto_schema::authz_role::Role;
use connetto_server::{
    AbuseConfig, ManagerBuilder, Materializer, PgReadConnector, PgSnapshotSource, RequestGuard,
    RuntimeWritableCatalog, SessionConfig, SessionManager, ThrottleConfig, TierLimits,
    pg_write_target,
};
use connetto_test_harness::fanout::{SHARE_KEY_A, SHARE_KEY_B, paper_resource};
use connetto_test_harness::share_links::ShareFixture;
use connetto_test_harness::{Client, ConnettoDefaults, Fixture, RosterAuth, pool_for, with_user};
use diesel::ExpressionMethods;
use diesel_async::RunQueryDsl;

use super::share_key_clock::ExpiryClock;

/// The catalog DDL carries the RLS marker: subql classifies the table from
/// the parsed DDL, and without it the aggregate registers as a shared fold
/// and nothing here fires.
const PG_DDL: &str = "CREATE TABLE notes (id INT PRIMARY KEY, owner TEXT); \
                      ALTER TABLE notes ENABLE ROW LEVEL SECURITY;";
const QUERY: &str = "SELECT COUNT(*) FROM notes";

/// A manager whose computed reads run as `app_reader`, subject to RLS.
type Manager = SessionManager<PgSnapshotSource, RosterAuth, ConnettoDefaults, PgReadConnector>;

/// The policy every identity-only case installs.
const OWNER_IS_CALLER: &str = "owner = current_setting('app.user_id', true)";

const OWNER_IS_CALLER_OR_SUBJECT: &str = "owner = current_setting('app.user_id', true) OR EXISTS (SELECT 1 FROM authz.residual_reader_resources reached WHERE reached.namespace_id = 'a18f0000-0000-4000-8000-000000000000'::uuid AND reached.id::text = notes.owner)";

diesel::table! {
    notes (id) {
        id -> Integer,
        owner -> Nullable<Text>,
    }
}

async fn shared_notes(fixture: &Fixture) {
    let shares = ShareFixture::new(connetto_test_harness::ids::user("share-owner"));
    shares.seed(fixture.admin()).await;
    for (number, token) in [(1, SHARE_KEY_A), (2, SHARE_KEY_B)] {
        let key: ShareLinkKey = serde_json::from_str(token).expect("share link");
        shares.link(fixture.admin(), key).await;
        shares
            .resource(fixture.admin(), paper_resource(number))
            .await;
        shares
            .grant(fixture.admin(), paper_resource(number), key, Role::Reader)
            .await;
    }
    let mut connection = fixture.admin().get().await.expect("admin connection");
    diesel::insert_into(notes::table)
        .values(&[
            (
                notes::id.eq(1),
                notes::owner.eq(paper_resource(1).to_string()),
            ),
            (
                notes::id.eq(2),
                notes::owner.eq(paper_resource(1).to_string()),
            ),
            (
                notes::id.eq(3),
                notes::owner.eq(paper_resource(2).to_string()),
            ),
        ])
        .execute(&mut connection)
        .await
        .expect("seed shared notes");
}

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
            "GRANT SELECT ON notes TO app_reader, anon, authenticated",
            "GRANT anon, authenticated TO app_reader",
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
        Materializer::builder(connetto_test_harness::catalog(PG_DDL))
            .with_write_catalog(RuntimeWritableCatalog::default())
            .with_read_connector(PgReadConnector::with_session_setup(reader.clone()))
            .build()
            .expect("build materializer"),
        PgSnapshotSource::new(admin.clone(), connetto_test_harness::catalog(PG_DDL))
            .expect("snapshot source")
            .with_kind_roles(connetto_core::KindRoles::defaults().clone()),
        RosterAuth::granting_nobody(crate::served_tables(PG_DDL)),
        Arc::new(TestGrantChecker),
        PgReadConnector::with_session_setup(reader),
        pg_write_target::<ConnettoDefaults>(admin, connetto_test_harness::catalog(PG_DDL))
            .with_kind_roles(connetto_core::KindRoles::defaults().clone()),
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

/// The refusal half: a caller whose handshake resolved no identity cannot be
/// read as, so the aggregate over the RLS table keeps its refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unidentified_caller_keeps_the_rls_aggregate_refusal() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;

    let mut anon = connect(&manager);
    anon.handshake_unidentified("anon").await;
    anon.subscribe_spec(
        "mine",
        SubscriptionSpec::new(QUERY).with_shape(SubscriptionShape::Scalar),
    )
    .await;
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
    shared_notes(&fixture).await;

    let mut holder = connect(&manager);
    holder.handshake_with("holder-k1", SHARE_KEY_A).await;
    holder
        .subscribe_spec(
            "mine",
            SubscriptionSpec::new(QUERY).with_shape(SubscriptionShape::Scalar),
        )
        .await;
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
    shared_notes(&fixture).await;
    let mut holder = connect(&manager);
    holder
        .handshake_presenting("holder", &[&clock.grant(SHARE_KEY_A), SHARE_KEY_B], None)
        .await;
    holder
        .subscribe_spec(
            "mine",
            SubscriptionSpec::new(QUERY).with_shape(SubscriptionShape::Scalar),
        )
        .await;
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
    shared_notes(&fixture).await;
    let mut holder = connect(&manager);
    holder.handshake_with("holder", SHARE_KEY_A).await;
    holder
        .subscribe_spec(
            "mine",
            SubscriptionSpec::new(QUERY).with_shape(SubscriptionShape::Scalar),
        )
        .await;
    assert_eq!(count_of(&next_aggregate(&mut holder, "mine").await), 2);

    holder.replace_share_keys("swap", &[SHARE_KEY_B]).await;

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
        .subscribe_spec(
            "by-owner",
            SubscriptionSpec::new("SELECT owner, COUNT(*) FROM notes GROUP BY owner")
                .with_shape(SubscriptionShape::Groups),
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
