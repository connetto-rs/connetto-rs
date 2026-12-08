//! A relay tab whose hub states that no server exists answers its computed
//! watches from its own mirror and refuses what a standalone replica refuses
//! (R121).

use std::time::Duration;

use connetto_client::{
    ClientError, ClientEvent, ConnettoClient, Grant, LiveValue, StandaloneRefusal, SyncStatus,
};
use connetto_core::Cursor;
use connetto_core::auth::CapabilitySubject;
use connetto_core::messages::{
    BulkMessage, ControlMessage, SnapshotBegin, SnapshotEnd, SnapshotPatch,
};
use connetto_core::traits::IncomingFrame;
use diesel::prelude::*;
use sqlite_diff_rs::{DiffOps, Insert, PatchSet, SimpleTable, Value};

use super::support::{Script, relay_tab as tab};

diesel::table! {
    notes (id) {
        id -> Integer,
        owner -> Text,
    }
}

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

/// The `count`th whole-table subscription of `notes` the tab sent.
async fn notes_subscription(script: &Script, count: usize) -> String {
    tokio::time::timeout(
        BOUND,
        script.until_sent(count, |message| match message {
            ControlMessage::Subscribe(subscribe)
                if subscribe.spec.query == r#"SELECT * FROM "notes""# =>
            {
                Some(subscribe.sub_id.clone())
            }
            _ => None,
        }),
    )
    .await
    .expect("the tab subscribed the rows of notes in time")
}

/// Serve subscription `sub_id` a snapshot of one `notes` row per id.
fn serve_notes(script: &Script, sub_id: &str, ids: &[i64]) {
    let table = SimpleTable::new("notes", &[("id", ""), ("owner", "")], &[0]);
    let patchset = ids
        .iter()
        .fold(
            PatchSet::<SimpleTable, String, Vec<u8>>::new(),
            |set, id| {
                set.insert(
                    Insert::<_, String, Vec<u8>>::from(table.clone())
                        .set(0, Value::Integer(*id))
                        .expect("set id")
                        .set(1, Value::Text("tab".to_owned()))
                        .expect("set owner"),
                )
            },
        )
        .build();
    script.say(IncomingFrame::Control(ControlMessage::SnapshotBegin(
        SnapshotBegin {
            sub_id: sub_id.to_owned(),
        },
    )));
    script.say(IncomingFrame::Bulk(BulkMessage::SnapshotPatch(
        SnapshotPatch {
            sub_id: sub_id.to_owned(),
            patchset_zstd: zstd::encode_all(patchset.as_slice(), 3).expect("compress"),
        },
    )));
    script.say(IncomingFrame::Control(ControlMessage::SnapshotEnd(
        SnapshotEnd {
            sub_id: sub_id.to_owned(),
            cursor: Cursor::new(vec![1]),
        },
    )));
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
            &CapabilitySubject::<String>::new("e".to_owned()),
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
        .watch_value(notes::table.count())
        .await
        .expect("watch the note count");
    let computed = tokio::time::timeout(
        BOUND,
        script.until_sent(1, |message| match message {
            ControlMessage::Subscribe(subscribe) => Some(subscribe.sub_id.clone()),
            _ => None,
        }),
    )
    .await
    .expect("the tab subscribed the count in time");
    let mut events = hub_states_standalone(&client, &script).await;
    let rows = notes_subscription(&script, 1).await;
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
        .watch_value(notes::table.count())
        .await
        .expect("watch the note count");
    let rows = notes_subscription(&script, 1).await;
    serve_notes(&script, &rows, &[1, 2, 3]);
    settle(&mut count, 3).await;
}
