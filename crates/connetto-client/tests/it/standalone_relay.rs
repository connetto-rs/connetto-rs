//! A relay tab whose hub states that no server exists answers its computed
//! watches from its own mirror and refuses what a standalone replica refuses
//! (R121).

use std::time::Duration;

use connetto_client::{
    ClientError, ClientEvent, ConnettoClient, Grant, LiveQuery, LiveValue, StandaloneRefusal,
    SyncStatus,
};
use connetto_core::auth::CapabilitySubject;
use connetto_core::messages::{
    ControlMessage, FullResyncReason, FullResyncRequired, TabResetAnswer, TabResetOutcome,
};
use connetto_core::traits::IncomingFrame;
use diesel::prelude::*;
use sqlite_diff_rs::{Insert, SimpleTable, Value};

use super::support::{
    MEMBERS, Script, TEAM_NOTES, relay_tab as tab, relay_tab_of, serve, serve_team,
    subscription_of, subscription_where, team, translated,
};

diesel::table! {
    notes (id) {
        id -> Integer,
        owner -> Text,
    }
}

/// The whole-table subscription of `notes`.
const NOTES: &str = r#"SELECT * FROM "notes""#;

/// The bound on every awaited event, failing a broken run instead of hanging.
const BOUND: Duration = Duration::from_secs(10);

/// State that the hub has no server and await the tab's own status event,
/// returning the tab's events from that point on.
async fn hub_states_standalone(
    client: &ConnettoClient<Script>,
    script: &Script,
) -> tokio::sync::broadcast::Receiver<ClientEvent> {
    let mut events = client.events();
    script.say(IncomingFrame::Control(ControlMessage::SyncStatus(
        SyncStatus::Standalone,
    )));
    until_event(
        &mut events,
        &ClientEvent::SyncStatus(SyncStatus::Standalone),
    )
    .await;
    events
}

/// Await `expected` among the tab's events.
async fn until_event(
    events: &mut tokio::sync::broadcast::Receiver<ClientEvent>,
    expected: &ClientEvent,
) {
    tokio::time::timeout(BOUND, async {
        while events.recv().await.expect("the tab is alive") != *expected {}
    })
    .await
    .unwrap_or_else(|_| panic!("the tab emitted no {expected:?} in time"));
}

/// Serve subscription `sub_id` a snapshot of one `notes` row per id.
fn serve_notes(script: &Script, sub_id: &str, ids: &[i64]) {
    let table = SimpleTable::new("notes", &[("id", ""), ("owner", "")], &[0]);
    serve(
        script,
        sub_id,
        ids.iter().map(|id| {
            Insert::<_, String, Vec<u8>>::from(table.clone())
                .set(0, Value::Integer(*id))
                .expect("set id")
                .set(1, Value::Text("tab".to_owned()))
                .expect("set owner")
        }),
    );
}

/// Await `count` answering `expected`.
async fn settle(count: &mut LiveValue<i64>, expected: i64) {
    tokio::time::timeout(BOUND, async {
        while count.value() != Some(expected) {
            count.changed().await.expect("the watch is alive");
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the count stayed {:?}, not {expected}", count.value()));
}

#[tokio::test]
async fn a_tab_of_a_standalone_hub_refuses_a_share_key_change() {
    let (client, script, _pump) = tab().await;
    hub_states_standalone(&client, &script).await;
    let refused = client
        .add_share_key(
            &Grant::new("h.e.s".to_owned()),
            &CapabilitySubject::new(connetto_core::test_support::share_link("e")),
        )
        .await;
    assert!(
        matches!(
            refused,
            Err(ClientError::Standalone(StandaloneRefusal::ShareKeys))
        ),
        "expected the share-key refusal, got {refused:?}"
    );
    assert!(
        script
            .sent(|message| matches!(message, ControlMessage::TabShareKeyChange(_)).then_some(()))
            .is_empty(),
        "a tab of a standalone hub asks its worker nothing"
    );
}

#[tokio::test]
async fn a_watch_opened_before_the_hub_states_standalone_moves_to_the_mirror() {
    let (client, script, _pump) = tab().await;
    let mut count = client
        .live(NoteCount, connetto_client::Lifetime::Element)
        .await
        .expect("watch the note count");
    let computed = subscription_where(&script, 1, |_| true).await;
    let mut events = hub_states_standalone(&client, &script).await;
    let rows = subscription_of(&script, NOTES, 1).await;
    until_event(
        &mut events,
        &ClientEvent::WatchReleased { sub_id: computed },
    )
    .await;
    serve_notes(&script, &rows, &[1, 2]);
    settle(&mut count, 2).await;
}

#[tokio::test]
async fn a_watch_opened_after_the_hub_states_standalone_reads_the_mirror() {
    let (client, script, _pump) = tab().await;
    hub_states_standalone(&client, &script).await;
    let mut count = client
        .live(NoteCount, connetto_client::Lifetime::Element)
        .await
        .expect("watch the note count");
    let rows = subscription_of(&script, NOTES, 1).await;
    serve_notes(&script, &rows, &[1, 2, 3]);
    settle(&mut count, 3).await;
}

#[tokio::test]
async fn a_count_on_a_standalone_tab_mirrors_the_table_its_policy_reads() {
    let (client, script, _pump) = relay_tab_of(translated(TEAM_NOTES)).await;
    hub_states_standalone(&client, &script).await;
    let mut count = client
        .live(TeamNoteCount, connetto_client::Lifetime::Element)
        .await
        .expect("watch the note count");
    let members = subscription_of(&script, MEMBERS, 1).await;
    let notes = subscription_of(&script, NOTES, 1).await;
    serve_team(&script, &notes, &members);
    settle(&mut count, 1).await;
}

#[tokio::test]
async fn a_count_moving_to_the_mirror_mirrors_the_table_its_policy_reads() {
    let (client, script, _pump) = relay_tab_of(translated(TEAM_NOTES)).await;
    let mut count = client
        .live(TeamNoteCount, connetto_client::Lifetime::Element)
        .await
        .expect("watch the note count");
    hub_states_standalone(&client, &script).await;
    let members = subscription_of(&script, MEMBERS, 1).await;
    let notes = subscription_of(&script, NOTES, 1).await;
    serve_team(&script, &notes, &members);
    settle(&mut count, 1).await;
}

#[tokio::test]
async fn a_row_watch_on_a_tab_mirrors_the_table_its_policy_reads() {
    let (client, script, _pump) = relay_tab_of(translated(TEAM_NOTES)).await;
    let mut rows: LiveQuery<(i64, String)> = client
        .live(TeamNotes, connetto_client::Lifetime::Element)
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

/// The `count`th reset the tab asked its worker for.
async fn reset_request(script: &Script, count: usize) -> String {
    tokio::time::timeout(
        BOUND,
        script.until_sent(count, |message| match message {
            ControlMessage::TabReset(reset) => Some(reset.request_id.clone()),
            _ => None,
        }),
    )
    .await
    .expect("the tab asked for the reset in time")
}

/// Ask for a reset through the tab, answer it with `outcome` and return what
/// the call answered.
async fn reset_answered(outcome: TabResetOutcome) -> Result<(), ClientError> {
    let (client, script, _pump) = tab().await;
    hub_states_standalone(&client, &script).await;
    let reset = tokio::spawn({
        let client = client.clone();
        async move { client.reset_to_snapshot().await }
    });
    let request_id = reset_request(&script, 1).await;
    script.say(IncomingFrame::Control(ControlMessage::TabResetAnswer(
        TabResetAnswer {
            request_id,
            outcome,
        },
    )));
    tokio::time::timeout(BOUND, reset)
        .await
        .expect("the reset answered in time")
        .expect("the reset task ran")
}

#[tokio::test]
async fn a_tab_of_a_standalone_hub_resets_through_its_worker() {
    reset_answered(TabResetOutcome::Reset)
        .await
        .expect("the worker reset the replica");
}

#[tokio::test]
async fn a_reset_the_worker_refuses_surfaces_as_the_native_error() {
    let refused = reset_answered(TabResetOutcome::Refused("no seed".to_owned())).await;
    assert!(
        matches!(&refused, Err(ClientError::Session(detail)) if detail == "no seed"),
        "expected the replica's refusal, got {refused:?}"
    );
    let refused = reset_answered(TabResetOutcome::NotStandalone).await;
    assert!(
        matches!(
            refused,
            Err(ClientError::Standalone(StandaloneRefusal::NotStandalone))
        ),
        "expected the standalone refusal, got {refused:?}"
    );
}

#[tokio::test]
async fn a_tab_of_a_hub_with_a_server_refuses_a_reset_before_asking() {
    let (client, script, _pump) = tab().await;
    let refused = client.reset_to_snapshot().await;
    assert!(
        matches!(
            refused,
            Err(ClientError::Standalone(StandaloneRefusal::NotStandalone))
        ),
        "expected the standalone refusal, got {refused:?}"
    );
    assert!(
        script
            .sent(|message| matches!(message, ControlMessage::TabReset(_)).then_some(()))
            .is_empty(),
        "a tab of a hub with a server asks its worker nothing"
    );
}

#[tokio::test]
async fn a_snapshot_reset_replaces_the_rows_a_tab_holds() {
    let (client, script, _pump) = tab().await;
    hub_states_standalone(&client, &script).await;
    let mut count = client
        .live(NoteCount, connetto_client::Lifetime::Element)
        .await
        .expect("watch the note count");
    let rows = subscription_of(&script, NOTES, 1).await;
    serve_notes(&script, &rows, &[1, 2, 3]);
    settle(&mut count, 3).await;
    script.say(IncomingFrame::Control(ControlMessage::FullResyncRequired(
        FullResyncRequired {
            sub_id: rows.clone(),
            reason: FullResyncReason::SnapshotReset,
        },
    )));
    serve_notes(&script, &rows, &[1]);
    settle(&mut count, 1).await;
}

#[tokio::test]
async fn a_count_reading_no_table_answers_on_a_standalone_tab_and_mirrors_nothing() {
    let (client, script, _pump) = tab().await;
    hub_states_standalone(&client, &script).await;
    let mut constant = client
        .live(ConstantCount, connetto_client::Lifetime::Element)
        .await
        .expect("watch a count over no table");
    settle(&mut constant, 1).await;
    let _count: LiveValue<i64> = client
        .live(NoteCount, connetto_client::Lifetime::Element)
        .await
        .expect("watch the note count");
    let rows = subscription_of(&script, NOTES, 1).await;
    assert_eq!(subscription_where(&script, 1, |_| true).await, rows);
}

super::support::live_spec!(
    NoteCount,
    i64,
    connetto_client::LiveValue<i64>,
    connetto_client::Scalar::new(notes::table.count())
);

super::support::live_spec!(
    TeamNoteCount,
    i64,
    connetto_client::LiveValue<i64>,
    connetto_client::Scalar::new(team::notes::table.count())
);

super::support::live_spec!(
    ConstantCount,
    i64,
    connetto_client::LiveValue<i64>,
    connetto_client::Scalar::new(diesel::select(
        diesel::dsl::sql::<diesel::sql_types::BigInt>("count(*)")
    ))
);

super::support::live_spec!(
    TeamNotes,
    (i64, String),
    connetto_client::LiveQuery<(i64, String)>,
    team::notes::table.order(team::notes::id)
);
