//! Caller-bound write policy decisions.

use std::sync::Arc;

use connetto_core::SessionId;
use connetto_core::auth::{AuthContext, Principal, Subject, UnsetSettings, VerifiedSession};
use connetto_server::rules::Rules;
use connetto_server::{Authorization, WatcherContext};
use connetto_test_harness::{FIXTURE_READER, FIXTURE_ROLES, Fixture};
use diesel::ExpressionMethods as _;
use diesel_async::RunQueryDsl;
use subql::backend::{Pg18, Postgres, Value};
use subql::catalog_helpers;
use subql::testing::TestEvent;
use subql::visibility::{EventRow, RowWrite, VisibilityPolicy, WriteOp};

const CATALOG_DDL: &str = "\
CREATE TABLE journals (id INT PRIMARY KEY, owner TEXT, body TEXT);\
CREATE TABLE ledgers (id INT PRIMARY KEY, owner TEXT, body TEXT);";

const POLICIES: &str = "\
ALTER TABLE journals ENABLE ROW LEVEL SECURITY;\
ALTER TABLE ledgers ENABLE ROW LEVEL SECURITY;\
CREATE POLICY journals_read ON journals FOR SELECT USING (true);\
CREATE POLICY journals_update ON journals FOR UPDATE \
 USING (owner = current_setting('app.user_id', true));\
CREATE POLICY journals_delete ON journals FOR DELETE \
 USING (owner = current_setting('app.user_id', true));\
CREATE POLICY ledgers_all ON ledgers \
 USING (owner = current_setting('app.user_id', true));";

diesel::table! {
    journals (id) {
        id -> diesel::sql_types::Integer,
        owner -> diesel::sql_types::Nullable<diesel::sql_types::Text>,
        body -> diesel::sql_types::Nullable<diesel::sql_types::Text>,
    }
}

diesel::table! {
    ledgers (id) {
        id -> diesel::sql_types::Integer,
        owner -> diesel::sql_types::Nullable<diesel::sql_types::Text>,
        body -> diesel::sql_types::Nullable<diesel::sql_types::Text>,
    }
}

fn caller(identity: &str) -> Principal {
    let mut principal = Principal::unidentified(SessionId::from_token_hash(identity));
    principal
        .accept(Subject::Identity(VerifiedSession {
            context: Some(AuthContext::new(connetto_test_harness::ids::user(identity))),
            acting_app: None,
            session_id: SessionId::from_token_hash(identity),
            bot_list: None,
            verified_email: None,
        }))
        .expect("one identity");
    principal
}

async fn setup(fixture: &Fixture) -> Rules {
    fixture.setup(&[CATALOG_DDL, POLICIES]).await;
    fixture.setup_roles(FIXTURE_ROLES).await;
    let mut connection = fixture.admin().get().await.expect("admin connection");
    diesel::insert_into(journals::table)
        .values((
            journals::id.eq(1),
            journals::owner.eq(connetto_test_harness::ids::user("alice").to_string()),
            journals::body.eq("a"),
        ))
        .execute(&mut *connection)
        .await
        .expect("seed journal");
    diesel::insert_into(ledgers::table)
        .values((
            ledgers::id.eq(1),
            ledgers::owner.eq(connetto_test_harness::ids::user("alice").to_string()),
            ledgers::body.eq("a"),
        ))
        .execute(&mut *connection)
        .await
        .expect("seed ledger");
    connetto_test_harness::document_rules(connetto_translate::Documents::new(
        CATALOG_DDL,
        POLICIES,
        FIXTURE_ROLES,
        FIXTURE_READER,
    ))
    .expect("fixture rules")
}

async fn allowed(
    fixture: &Fixture,
    rules: &Rules,
    table: &str,
    identity: &str,
    operation: WriteOp,
) -> bool {
    let authorization = Authorization::new(rules, fixture.admin().clone()).expect("authorization");
    let catalog = rules.catalog_arc();
    let watchers = WatcherContext::new(
        catalog.as_ref(),
        connetto_core::KindRoles::defaults().clone(),
        UnsetSettings::ALWAYS_BOUND,
    );
    let watcher = watchers.watcher(Arc::new(caller(identity)));
    let table = catalog_helpers::table_id::<Postgres>(catalog.as_ref(), table).expect("table");
    let event = TestEvent::<Pg18>::insert(
        table,
        vec![
            Value::Int(1),
            Value::String(connetto_test_harness::ids::user("alice").to_string()),
            Value::String("a".to_owned()),
        ],
    )
    .with_pk_columns([0u16]);
    let row = EventRow::current(&event, catalog.as_ref()).expect("row");
    let write = match operation {
        WriteOp::Update => RowWrite::UpdateUsing {
            old: &row,
            read: &[0],
        },
        WriteOp::Delete => RowWrite::Delete {
            old: &row,
            read: &[0],
        },
        WriteOp::Insert => panic!("the fixture checks existing rows"),
    };
    authorization
        .may_write(write, &watcher)
        .await
        .expect("write decision")
        .allowed()
}

#[tokio::test]
async fn a_reader_may_not_update_another_users_row() {
    let fixture = Fixture::acquire().await;
    let rules = setup(&fixture).await;
    assert!(!allowed(&fixture, &rules, "journals", "bob", WriteOp::Update).await);
    assert!(allowed(&fixture, &rules, "journals", "alice", WriteOp::Update).await);
}

#[tokio::test]
async fn a_command_specific_delete_rule_answers_the_delete_verb() {
    let fixture = Fixture::acquire().await;
    let rules = setup(&fixture).await;
    assert!(allowed(&fixture, &rules, "journals", "alice", WriteOp::Delete).await);
    assert!(!allowed(&fixture, &rules, "journals", "bob", WriteOp::Delete).await);
}

#[tokio::test]
async fn one_rule_for_every_command_answers_the_delete_verb() {
    let fixture = Fixture::acquire().await;
    let rules = setup(&fixture).await;
    assert!(allowed(&fixture, &rules, "ledgers", "alice", WriteOp::Delete).await);
    assert!(allowed(&fixture, &rules, "ledgers", "alice", WriteOp::Update).await);
    assert!(!allowed(&fixture, &rules, "ledgers", "bob", WriteOp::Delete).await);
}
