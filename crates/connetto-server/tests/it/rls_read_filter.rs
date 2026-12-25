//! Needs Docker: the fixture starts its own Postgres.
//!
//! The shipped policy answers per user whether a changed row is visible. Rules
//! the row settles are answered from the row, and rules reading another table
//! are asked of PostgreSQL with the row's cells bound, each as its own type.

use std::sync::Arc;

use connetto_core::SessionId;
use connetto_core::auth::{AuthContext, Principal, Subject, UnsetSettings, VerifiedSession};
use connetto_server::rules::Rules;
use connetto_server::{Authorization, ValuesRow, WatcherContext};
use connetto_test_harness::{ConnettoDefaults, FIXTURE_READER, FIXTURE_ROLES, Fixture};
use diesel::ExpressionMethods as _;
use diesel_async::RunQueryDsl;
use sql_values::postgres::{PgDate, PgTime, PgTimestamp, PgTimestampTz, PgUuid};
use subql::backend::{Postgres, Value};
use subql::catalog_helpers;
use subql::visibility::{Verdict, VisibilityPolicy};

const CATALOG_DDL: &str = "\
CREATE TABLE docs (id INT PRIMARY KEY, owner TEXT, body TEXT);\
CREATE TABLE shares (doc_id INT, viewer TEXT, PRIMARY KEY (doc_id, viewer));\
CREATE TABLE assets (id UUID PRIMARY KEY, label TEXT);\
CREATE TABLE asset_viewers (asset_id UUID, viewer TEXT, PRIMARY KEY (asset_id, viewer));\
CREATE TABLE events (occurred_at TIMESTAMP PRIMARY KEY, label TEXT);\
CREATE TABLE event_viewers (occurred_at TIMESTAMP, viewer TEXT, PRIMARY KEY (occurred_at, viewer));\
CREATE TABLE instants (at TIMESTAMPTZ PRIMARY KEY, label TEXT);\
CREATE TABLE instant_viewers (at TIMESTAMPTZ, viewer TEXT, PRIMARY KEY (at, viewer));\
CREATE TABLE days (day DATE PRIMARY KEY, label TEXT);\
CREATE TABLE day_viewers (day DATE, viewer TEXT, PRIMARY KEY (day, viewer));\
CREATE TABLE slots (at TIME PRIMARY KEY, label TEXT);\
CREATE TABLE slot_viewers (at TIME, viewer TEXT, PRIMARY KEY (at, viewer));";

const POLICIES: &str = "\
ALTER TABLE docs ENABLE ROW LEVEL SECURITY;\
ALTER TABLE shares ENABLE ROW LEVEL SECURITY;\
ALTER TABLE assets ENABLE ROW LEVEL SECURITY;\
ALTER TABLE events ENABLE ROW LEVEL SECURITY;\
ALTER TABLE instants ENABLE ROW LEVEL SECURITY;\
ALTER TABLE days ENABLE ROW LEVEL SECURITY;\
ALTER TABLE slots ENABLE ROW LEVEL SECURITY;\
CREATE POLICY docs_p ON docs USING (owner = current_setting('app.user_id', true));\
CREATE POLICY shares_p ON shares USING (viewer = current_setting('app.user_id', true));\
CREATE POLICY assets_p ON assets USING (EXISTS (SELECT 1 FROM asset_viewers v \
 WHERE v.asset_id = assets.id AND v.viewer = current_setting('app.user_id', true)));\
CREATE POLICY events_p ON events USING (EXISTS (SELECT 1 FROM event_viewers v \
 WHERE v.occurred_at = events.occurred_at AND v.viewer = current_setting('app.user_id', true)));\
CREATE POLICY instants_p ON instants USING (EXISTS (SELECT 1 FROM instant_viewers v \
 WHERE v.at = instants.at AND v.viewer = current_setting('app.user_id', true)));\
CREATE POLICY days_p ON days USING (EXISTS (SELECT 1 FROM day_viewers v \
 WHERE v.day = days.day AND v.viewer = current_setting('app.user_id', true)));\
CREATE POLICY slots_p ON slots USING (EXISTS (SELECT 1 FROM slot_viewers v \
 WHERE v.at = slots.at AND v.viewer = current_setting('app.user_id', true)));";

diesel::table! {
    asset_viewers (asset_id, viewer) {
        asset_id -> diesel::sql_types::Uuid,
        viewer -> diesel::sql_types::Text,
    }
}

diesel::table! {
    event_viewers (occurred_at, viewer) {
        occurred_at -> diesel::sql_types::Timestamp,
        viewer -> diesel::sql_types::Text,
    }
}

diesel::table! {
    instant_viewers (at, viewer) {
        at -> diesel::sql_types::Timestamptz,
        viewer -> diesel::sql_types::Text,
    }
}

diesel::table! {
    day_viewers (day, viewer) {
        day -> diesel::sql_types::Date,
        viewer -> diesel::sql_types::Text,
    }
}

diesel::table! {
    slot_viewers (at, viewer) {
        at -> diesel::sql_types::Time,
        viewer -> diesel::sql_types::Text,
    }
}

/// The shipped policy over the catalog, with the context that states each caller to it.
struct Judge {
    rules: Rules,
    auth: Authorization<String>,
    watchers: WatcherContext,
}

impl Judge {
    async fn new(fixture: &Fixture) -> Self {
        fixture.setup(&[CATALOG_DDL, POLICIES]).await;
        fixture.setup_roles(FIXTURE_ROLES).await;
        let rules = connetto_test_harness::document_rules::<ConnettoDefaults>(
            connetto_translate::Documents::new(
                CATALOG_DDL,
                POLICIES,
                FIXTURE_ROLES,
                FIXTURE_READER,
            ),
        )
        .expect("fixture rules");
        let watchers = WatcherContext::new(
            rules.catalog_arc().as_ref(),
            connetto_core::KindRoles::defaults().clone(),
            UnsetSettings::ALWAYS_BOUND,
        );
        let auth =
            Authorization::new(&rules, fixture.admin().clone()).expect("fixture authorization");
        Self {
            rules,
            auth,
            watchers,
        }
    }

    /// Whether `user` may read the row `cells` of `table`, asked as the change path asks.
    async fn visible(&self, user: &str, table: &str, cells: &[Value<Postgres>]) -> bool {
        let mut principal: Principal = Principal::unidentified(SessionId::from_token_hash(user));
        let _ = principal.accept(Subject::Identity(VerifiedSession {
            context: AuthContext::new(connetto_test_harness::ids::user(user)),
            session_id: SessionId::from_token_hash(user),
            bot_list: None,
        }));
        let catalog: Arc<subql::PgDieselDatabase> = self.rules.catalog_arc();
        let table_id = catalog_helpers::table_id::<Postgres>(catalog.as_ref(), table)
            .expect("the table is in the catalog");
        let row = ValuesRow::new(catalog.as_ref(), table_id, cells);
        let watchers = [self.watchers.watcher(Arc::new(principal))];
        let mut verdicts = Vec::new();
        Verdict::reset(&mut verdicts, watchers.len());
        self.auth
            .may_see(&row, &watchers, &mut verdicts)
            .await
            .expect("the visibility question");
        matches!(verdicts.as_slice(), [Verdict::Allow, ..])
    }
}

fn text(value: &str) -> Value<Postgres> {
    Value::String(value.to_owned())
}

/// The text the fixture user `name`'s rows carry in a user column.
fn user_text(name: &str) -> String {
    connetto_test_harness::ids::user(name).to_string()
}

/// [`user_text`] as a row cell.
fn user_cell(name: &str) -> Value<Postgres> {
    Value::String(user_text(name))
}

#[tokio::test]
async fn rls_read_filter_enforces_visibility_per_user() {
    let alice_asset = uuid::Uuid::from_u128(0x0A11_CE00);
    let bob_asset = uuid::Uuid::from_u128(0x00B0_B000);
    let occurred_at = chrono::NaiveDate::from_ymd_opt(2024, 1, 1)
        .expect("date")
        .and_hms_opt(12, 0, 0)
        .expect("time");

    let fixture = Fixture::acquire().await;
    let judge = Judge::new(&fixture).await;
    let mut connection = fixture.admin().get().await.expect("admin connection");
    diesel::insert_into(asset_viewers::table)
        .values(&vec![
            (
                asset_viewers::asset_id.eq(alice_asset),
                asset_viewers::viewer.eq(user_text("alice")),
            ),
            (
                asset_viewers::asset_id.eq(bob_asset),
                asset_viewers::viewer.eq(user_text("bob")),
            ),
        ])
        .execute(&mut *connection)
        .await
        .expect("seed the asset viewers");
    diesel::insert_into(event_viewers::table)
        .values((
            event_viewers::occurred_at.eq(occurred_at),
            event_viewers::viewer.eq(user_text("alice")),
        ))
        .execute(&mut *connection)
        .await
        .expect("seed the event viewers");
    drop(connection);

    let alice_doc = [Value::Int(1), user_cell("alice"), text("a")];
    let bob_doc = [Value::Int(2), user_cell("bob"), text("b")];
    assert!(judge.visible("alice", "docs", &alice_doc).await);
    assert!(!judge.visible("alice", "docs", &bob_doc).await);
    assert!(judge.visible("bob", "docs", &bob_doc).await);
    assert!(!judge.visible("bob", "docs", &alice_doc).await);

    let alice_share = [Value::Int(1), user_cell("alice")];
    let bob_share = [Value::Int(1), user_cell("bob")];
    assert!(judge.visible("alice", "shares", &alice_share).await);
    assert!(!judge.visible("bob", "shares", &alice_share).await);
    assert!(judge.visible("bob", "shares", &bob_share).await);

    let alice_asset_row = [
        Value::Uuid(PgUuid::from(alice_asset.into_bytes())),
        text("a"),
    ];
    let bob_asset_row = [Value::Uuid(PgUuid::from(bob_asset.into_bytes())), text("b")];
    assert!(judge.visible("alice", "assets", &alice_asset_row).await);
    assert!(!judge.visible("bob", "assets", &alice_asset_row).await);
    assert!(judge.visible("bob", "assets", &bob_asset_row).await);

    let event_at = PgDate::from_ymd(2024, 1, 1)
        .zip(PgTime::from_hms_micro(12, 0, 0, 0))
        .and_then(|(day, noon)| PgTimestamp::new(day, noon))
        .expect("timestamp");
    let event = [Value::Timestamp(event_at), text("e")];
    assert!(judge.visible("alice", "events", &event).await);
    assert!(!judge.visible("bob", "events", &event).await);
}

/// A typed date, time and timestamptz cell each bind as their own type and
/// match only the row whose value they equal.
#[tokio::test]
async fn a_date_or_time_key_binds_as_its_own_type() {
    let fixture = Fixture::acquire().await;
    let judge = Judge::new(&fixture).await;
    let day = chrono::NaiveDate::from_ymd_opt(2024, 1, 1).expect("date");
    let noon = chrono::NaiveTime::from_hms_opt(12, 0, 0).expect("time");
    let instant = day.and_time(noon).and_utc();
    let mut connection = fixture.admin().get().await.expect("admin connection");
    diesel::insert_into(instant_viewers::table)
        .values((
            instant_viewers::at.eq(instant),
            instant_viewers::viewer.eq(user_text("alice")),
        ))
        .execute(&mut *connection)
        .await
        .expect("seed the instant viewers");
    diesel::insert_into(day_viewers::table)
        .values((
            day_viewers::day.eq(day),
            day_viewers::viewer.eq(user_text("alice")),
        ))
        .execute(&mut *connection)
        .await
        .expect("seed the day viewers");
    diesel::insert_into(slot_viewers::table)
        .values((
            slot_viewers::at.eq(noon),
            slot_viewers::viewer.eq(user_text("alice")),
        ))
        .execute(&mut *connection)
        .await
        .expect("seed the slot viewers");
    drop(connection);

    let pg_day = PgDate::from_ymd(2024, 1, 1).expect("date");
    let pg_noon = PgTime::from_hms_micro(12, 0, 0, 0).expect("time");
    let pg_instant = PgTimestamp::new(pg_day, pg_noon)
        .and_then(|at| PgTimestampTz::from_pg_micros(at.pg_micros()))
        .expect("timestamptz");
    let second = 1_000_000;
    for (table, key, other) in [
        (
            "instants",
            Value::TimestampTz(pg_instant),
            Value::TimestampTz(
                PgTimestampTz::from_pg_micros(pg_instant.pg_micros() + second)
                    .expect("a second later"),
            ),
        ),
        (
            "days",
            Value::Date(pg_day),
            Value::Date(PgDate::from_pg_days(pg_day.pg_days() + 1).expect("the next day")),
        ),
        (
            "slots",
            Value::Time(pg_noon),
            Value::Time(PgTime::from_micros(pg_noon.micros() + second).expect("a second later")),
        ),
    ] {
        assert!(
            judge
                .visible("alice", table, &[key.clone(), text("x")])
                .await,
            "{table}: alice sees her row"
        );
        assert!(
            !judge.visible("bob", table, &[key, text("x")]).await,
            "{table}: bob does not"
        );
        assert!(
            !judge.visible("alice", table, &[other, text("x")]).await,
            "{table}: a different value matches no viewer row"
        );
    }
}
