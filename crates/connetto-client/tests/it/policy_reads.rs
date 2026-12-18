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

super::support::live_spec!(
    Notes,
    (i64, String),
    LiveQuery<(i64, String)>,
    team::notes::table.order(team::notes::id)
);
