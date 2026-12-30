//! A native replica subscribes the tables its views read through their
//! policies, so a policy-gated read answers once those rows arrive.

use std::time::Duration;

use connetto_client::{LiveQuery, SyncSchema};
use diesel::prelude::*;

use super::support::{
    MEMBERS, TEAM_NOTES, TEAM_NOTES_THROUGH_HELPER, scripted_client_of, serve_team,
    subscription_of, subscription_where, team, translated,
};

/// The bound on the watch reaching its answer.
const BOUND: Duration = Duration::from_secs(10);

/// Watch the notes of a native replica of `schema`, serve them and then the
/// `members` rows their policy reads, and await the one note of team `a`.
async fn notes_answer_once_members_arrive(schema: SyncSchema) {
    let (client, script, _pump) = scripted_client_of(schema, "native").await;
    let mut rows: LiveQuery<(i64, String)> = client
        .live(Notes, connetto_client::Lifetime::Element)
        .await
        .expect("watch the notes");
    let members = subscription_of(&script, MEMBERS, 1).await;
    let notes = subscription_where(&script, 1, |query| query != MEMBERS).await;
    serve_team(&script, &notes, &members);
    tokio::time::timeout(BOUND, async {
        while rows.rows() != [(1_i64, "a".to_owned())] {
            rows.changed().await.expect("the watch is alive");
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the notes stayed {:?}", rows.rows()));
}

#[tokio::test]
async fn a_row_watch_answers_once_the_table_its_policy_reads_arrives() {
    notes_answer_once_members_arrive(translated(TEAM_NOTES)).await;
}

#[tokio::test]
async fn a_row_watch_answers_once_the_table_its_policy_helper_reads_arrives() {
    notes_answer_once_members_arrive(translated(TEAM_NOTES_THROUGH_HELPER)).await;
}

/// [`TEAM_NOTES_THROUGH_HELPER`] with a helper taking the note's team as its
/// argument.
const TEAM_NOTES_THROUGH_ARGUMENT: &str = "-- connetto:major 1
CREATE ROLE helper_owner NOLOGIN BYPASSRLS;

CREATE TABLE members (
    id BIGINT PRIMARY KEY,
    team_id TEXT NOT NULL
);

ALTER TABLE members ENABLE ROW LEVEL SECURITY;

CREATE POLICY members_select ON members FOR SELECT USING (true);

CREATE POLICY members_insert ON members FOR INSERT WITH CHECK (true);

CREATE TABLE notes (
    id BIGINT PRIMARY KEY,
    team_id TEXT NOT NULL
);

ALTER TABLE notes ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION has_member(team TEXT) RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $$
  SELECT EXISTS (SELECT 1 FROM public.members m WHERE m.team_id = team)
$$;

ALTER FUNCTION has_member(TEXT) OWNER TO helper_owner;

GRANT SELECT ON members TO helper_owner;

CREATE POLICY notes_select ON notes
    FOR SELECT
    USING (has_member(team_id));
";

#[tokio::test]
async fn a_row_watch_answers_once_the_table_its_policy_helper_with_an_argument_reads_arrives() {
    let bundle = translated(TEAM_NOTES_THROUGH_ARGUMENT);
    assert!(
        bundle.replica_ddl().contains("has_member"),
        "the policy calls the helper rather than holding its body"
    );
    notes_answer_once_members_arrive(bundle).await;
}

/// [`TEAM_NOTES_THROUGH_ARGUMENT`] with policies of `bot` alone consulting
/// `blocks`, a table only `bot` may read, through a helper called directly
/// and through a definer helper calling it.
const TEAM_NOTES_WITH_A_BOT_ONLY_BLOCK: &str = "-- connetto:major 1
CREATE ROLE helper_owner NOLOGIN BYPASSRLS;

CREATE TABLE members (
    id BIGINT PRIMARY KEY,
    team_id TEXT NOT NULL
);

ALTER TABLE members ENABLE ROW LEVEL SECURITY;

CREATE POLICY members_select ON members FOR SELECT USING (true);

CREATE POLICY members_insert ON members FOR INSERT WITH CHECK (true);

CREATE TABLE blocks (
    team_id TEXT PRIMARY KEY
);

CREATE TABLE notes (
    id BIGINT PRIMARY KEY,
    team_id TEXT NOT NULL
);

ALTER TABLE notes ENABLE ROW LEVEL SECURITY;

CREATE FUNCTION unblocked() RETURNS BOOLEAN
LANGUAGE sql STABLE SET search_path = '' AS $$
  SELECT NOT EXISTS (
    SELECT 1 FROM public.blocks b WHERE b.team_id = current_setting('app.user_id', true)
  )
$$;

ALTER FUNCTION unblocked() OWNER TO helper_owner;

CREATE FUNCTION bot_allowed() RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $$
  SELECT public.unblocked()
$$;

ALTER FUNCTION bot_allowed() OWNER TO helper_owner;

REVOKE EXECUTE ON FUNCTION unblocked(), bot_allowed() FROM PUBLIC;

GRANT EXECUTE ON FUNCTION unblocked(), bot_allowed() TO bot;

CREATE FUNCTION has_member(team TEXT) RETURNS BOOLEAN
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = '' AS $$
  SELECT EXISTS (SELECT 1 FROM public.members m WHERE m.team_id = team)
$$;

ALTER FUNCTION has_member(TEXT) OWNER TO helper_owner;

GRANT SELECT ON members, blocks TO helper_owner;

GRANT SELECT ON blocks TO bot;

CREATE POLICY notes_select ON notes
    FOR SELECT
    USING (has_member(team_id));

CREATE POLICY notes_bot_block ON notes AS RESTRICTIVE
    FOR SELECT
    TO bot
    USING ((SELECT bot_allowed()));

CREATE POLICY notes_bot_unblocked ON notes AS RESTRICTIVE
    FOR SELECT
    TO bot
    USING ((SELECT unblocked()));
";

#[tokio::test]
async fn a_row_watch_answers_when_a_policy_of_another_kind_reads_a_table_this_kind_may_not() {
    let schema = SyncSchema::new(connetto_test_harness::bundle(
        connetto_translate::Documents::new(
            TEAM_NOTES_WITH_A_BOT_ONLY_BLOCK,
            "REVOKE ALL ON blocks FROM anon, authenticated, bot_installation, delegated;",
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ),
    ));
    notes_answer_once_members_arrive(schema).await;
}

super::support::live_spec!(
    Notes,
    (i64, String),
    LiveQuery<(i64, String)>,
    team::notes::table.order(team::notes::id)
);
