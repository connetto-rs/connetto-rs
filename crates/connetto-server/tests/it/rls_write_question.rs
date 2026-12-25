//! Needs Docker: the fixture starts its own Postgres.
//!
//! The shipped policy answers the write question the minting path asks (R50).
//!
//! A share must not hand on a verb the sharer does not hold itself, and the
//! minting path is the one caller that asks with no database write behind it, so
//! its answer is the only gate there is. An update is judged as a locking read,
//! which PostgreSQL filters by the update rules' `USING`, and a delete is judged
//! by the delete rules.

use std::sync::Arc;

use connetto_core::SessionId;
use connetto_core::auth::{AuthContext, Principal, Subject, UnsetSettings, VerifiedSession};
use connetto_server::{
    AuthConfig, Authorization, CapabilityIssuer, PgSnapshotSource, ShareError, ShareLevel,
    TokenAuthority, WatcherContext,
};
use connetto_test_harness::{ConnettoDefaults, FIXTURE_READER, FIXTURE_ROLES, Fixture, engine_ddl};
use diesel::ExpressionMethods as _;
use diesel_async::RunQueryDsl;
use subql::backend::{Postgres as PgValues, Value};
use subql::visibility::WriteOp;

const CATALOG_DDL: &str = "\
CREATE TABLE journals (id INT PRIMARY KEY, owner TEXT, body TEXT);\
CREATE TABLE ledgers (id INT PRIMARY KEY, owner TEXT, body TEXT);";

/// `journals` writes a rule per command, so everybody may read it and only the
/// owner may change or delete it. `ledgers` writes one rule for every command.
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
    let mut principal: Principal = Principal::unidentified(SessionId::from_token_hash(identity));
    let _ = principal.accept(Subject::Identity(VerifiedSession {
        context: AuthContext::new(connetto_test_harness::ids::user(identity)),
        session_id: SessionId::from_token_hash(identity),
        bot_list: None,
    }));
    principal
}

type Issuer = CapabilityIssuer<Authorization<String>, PgSnapshotSource>;

/// Both tables with alice's row 1 in each, and an issuer judging on them.
async fn issuer(fixture: &Fixture) -> Issuer {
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
        .expect("seed the journal");
    diesel::insert_into(ledgers::table)
        .values((
            ledgers::id.eq(1),
            ledgers::owner.eq(connetto_test_harness::ids::user("alice").to_string()),
            ledgers::body.eq("a"),
        ))
        .execute(&mut *connection)
        .await
        .expect("seed the ledger");
    drop(connection);
    let rules = connetto_test_harness::document_rules::<ConnettoDefaults>(
        connetto_translate::Documents::new(CATALOG_DDL, POLICIES, FIXTURE_ROLES, FIXTURE_READER),
    )
    .expect("fixture rules");
    let watchers = WatcherContext::new(
        rules.catalog_arc().as_ref(),
        connetto_core::KindRoles::defaults().clone(),
        UnsetSettings::ALWAYS_BOUND,
    );
    let auth = Arc::new(
        Authorization::new(&rules, fixture.admin().clone()).expect("fixture authorization"),
    );
    let rows = Arc::new(
        PgSnapshotSource::new(
            fixture.admin().clone(),
            connetto_test_harness::catalog(&engine_ddl(CATALOG_DDL)),
        )
        .expect("build snapshot source"),
    );
    let authority = Arc::new(TokenAuthority::generate(&AuthConfig::default()).expect("keypair"));
    CapabilityIssuer::new(
        authority,
        auth,
        rows,
        &AuthConfig::default(),
        Arc::new(|_| {}),
    )
    .with_watchers(watchers)
}

/// A caller who may read a row but not change it may not certify a change.
#[tokio::test]
async fn a_reader_may_not_mint_a_change_it_cannot_perform() {
    let fixture = Fixture::acquire().await;
    let issuer = issuer(&fixture).await;
    let row = [Value::<PgValues>::Int(1)];

    // Bob may read journal 1, so the read question says yes and the change question must say no.
    issuer
        .issue(&caller("bob"), "journals", &row, ShareLevel::read(), None)
        .await
        .expect("bob may read the row, so a read-level share is his to give");

    let refused = issuer
        .issue(
            &caller("bob"),
            "journals",
            &row,
            ShareLevel::read().with_update(),
            None,
        )
        .await
        .expect_err("bob may not change the row, so he may not hand that on");
    assert!(
        matches!(
            &refused,
            ShareError::NotWritable { op, .. } if *op == WriteOp::Update
        ),
        "the refusal names the verb the policy denied, got {refused:?}"
    );

    issuer
        .issue(
            &caller("alice"),
            "journals",
            &row,
            ShareLevel::read().with_update(),
            None,
        )
        .await
        .expect("alice owns the row, so she may certify a change to it");
}

/// A delete rule written for its own command answers the delete verb as
/// PostgreSQL applies it.
#[tokio::test]
async fn a_command_specific_delete_rule_answers_the_delete_verb() {
    let fixture = Fixture::acquire().await;
    let issuer = issuer(&fixture).await;
    let row = [Value::<PgValues>::Int(1)];

    issuer
        .issue(
            &caller("alice"),
            "journals",
            &row,
            ShareLevel::read().with_delete(),
            None,
        )
        .await
        .expect("the delete rule admits the owner, so the delete verb is hers to give");

    let refused = issuer
        .issue(
            &caller("bob"),
            "journals",
            &row,
            ShareLevel::read().with_delete(),
            None,
        )
        .await
        .expect_err("the delete rule admits only the owner");
    assert!(
        matches!(
            &refused,
            ShareError::NotWritable { op, .. } if *op == WriteOp::Delete
        ),
        "the refusal names the delete verb, got {refused:?}"
    );
}

/// One rule covering every command answers the delete verb from the database.
#[tokio::test]
async fn one_rule_for_every_command_answers_the_delete_verb() {
    let fixture = Fixture::acquire().await;
    let issuer = issuer(&fixture).await;
    let row = [Value::<PgValues>::Int(1)];

    issuer
        .issue(
            &caller("alice"),
            "ledgers",
            &row,
            ShareLevel::read().with_delete().with_update(),
            None,
        )
        .await
        .expect("alice owns the ledger row, so both verbs are hers to give");

    let refused = issuer
        .issue(
            &caller("bob"),
            "ledgers",
            &row,
            ShareLevel::read().with_delete(),
            None,
        )
        .await
        .expect_err("bob cannot even read the ledger row");
    assert!(
        matches!(&refused, ShareError::Unauthorized { .. }),
        "the read question refuses first, got {refused:?}"
    );
}
