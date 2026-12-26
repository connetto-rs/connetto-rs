//! A native replica subscribes the tables its views read through their
//! policies, so a policy-gated read answers once those rows arrive.

use std::time::Duration;

use connetto_client::LiveQuery;
use diesel::prelude::*;

use super::support::{
    MEMBERS, TEAM_NOTES, TEAM_NOTES_THROUGH_HELPER, scripted_client_of, serve_team,
    subscription_of, subscription_where, team, translated,
};

/// The bound on the watch reaching its answer.
const BOUND: Duration = Duration::from_secs(10);

/// Watch the notes of a native replica of `document`, serve them and then the
/// `members` rows their policy reads, and await the one note of team `a`.
async fn notes_answer_once_members_arrive(document: &str) {
    let (client, script, _pump) = scripted_client_of(translated(document), "native").await;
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
    notes_answer_once_members_arrive(TEAM_NOTES).await;
}

#[tokio::test]
async fn a_row_watch_answers_once_the_table_its_policy_helper_reads_arrives() {
    notes_answer_once_members_arrive(TEAM_NOTES_THROUGH_HELPER).await;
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
    notes_answer_once_members_arrive(TEAM_NOTES_THROUGH_ARGUMENT).await;
}

super::support::live_spec!(
    Notes,
    (i64, String),
    LiveQuery<(i64, String)>,
    team::notes::table.order(team::notes::id)
);
