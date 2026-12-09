//! Authorization failure pauses delivery while the independent snapshot pool remains available.

use std::sync::atomic::Ordering;
use std::time::Duration;

use connetto_core::messages::{ControlMessage, MutationRejectReason, PauseCause};
use connetto_core::traits::IncomingFrame;
use connetto_test_harness::fanout::outage_fixture;
use connetto_test_harness::{Fixture, insert_changeset};
use sqlite_diff_rs::Value as RowValue;

/// How long the withheld row's first refused authorization may take to be announced.
const PAUSE: Duration = Duration::from_secs(30);

/// How long a withheld row may take to arrive once the service is back.
const RECOVERY: Duration = Duration::from_secs(30);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_outage_stalls_delivery_loudly_and_recovers_without_a_reconnect() {
    let fixture = Fixture::acquire().await;
    let (server, reachable) = outage_fixture(&fixture).await;

    let mut watcher = server.connect();
    watcher
        .handshake_with(
            "outage-watcher",
            "user:dee102a9-da71-54c2-af18-1aa62e7ce2b1#watch",
        )
        .await;
    watcher
        .subscribe("items", "SELECT * FROM items WHERE id > 0")
        .await;
    watcher.expect_snapshot("items").await;

    // The service goes away, then a row is written. Nothing about the row is
    // in doubt: its owner is the watcher, so a reachable service would deliver
    // it immediately.
    reachable.store(false, Ordering::Release);
    fixture
        .exec("INSERT INTO items (id, owner, label) VALUES (7, 'dee102a9-da71-54c2-af18-1aa62e7ce2b1', 'withheld')")
        .await;

    // The ingest loop holds the event until an attempt succeeds, so the pause ends the window a delivery could slip into.
    let deadline = tokio::time::Instant::now() + PAUSE;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        let frame = tokio::time::timeout(remaining, watcher.recv())
            .await
            .expect(
                "an outage a client cannot distinguish from nothing happening leaves it \
                 waiting forever without telling anybody",
            );
        match frame {
            Some(IncomingFrame::Control(ControlMessage::DeliveryPaused { cause })) => {
                assert_eq!(
                    cause,
                    PauseCause::DatabaseUnreachable,
                    "the pause has to name why, or an operator cannot tell an \
                     authorization outage from a stalled change stream"
                );
                break;
            }
            Some(IncomingFrame::Bulk(_)) => {
                panic!("a row must not be delivered while whether the caller may see it is unknown")
            }
            Some(IncomingFrame::Control(_)) => {}
            None => panic!("the session closed, which is not what failing closed means"),
        }
    }

    // The injected failure leaves the independent snapshot pool available.
    let mut fresh = server.connect();
    fresh
        .handshake_with(
            "outage-fresh",
            "user:dee102a9-da71-54c2-af18-1aa62e7ce2b1#fresh",
        )
        .await;
    fresh
        .subscribe("items", "SELECT * FROM items WHERE id > 0")
        .await;
    let snapshot = fresh.expect_snapshot("items").await;
    assert!(
        !snapshot.is_empty(),
        "the independent snapshot pool remains available"
    );

    // The service comes back and the row the outage withheld arrives on
    // the connection that was open the whole time.
    reachable.store(true, Ordering::Release);
    let mut resumed = false;
    let mut delivered = false;
    let deadline = tokio::time::Instant::now() + RECOVERY;
    // Both, in either order. The resume is broadcast by the ingest loop and the
    // patch travels the session's own outbound queue, so which lands first is
    // not something this promises and not something to assert.
    while !(resumed && delivered) {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !remaining.is_zero(),
            "after the service came back: row delivered {delivered}, resume told {resumed}"
        );
        match tokio::time::timeout(remaining, watcher.recv()).await {
            Ok(Some(IncomingFrame::Bulk(_))) => delivered = true,
            Ok(Some(IncomingFrame::Control(ControlMessage::DeliveryResumed))) => resumed = true,
            Ok(Some(IncomingFrame::Control(_))) => {}
            Ok(None) => panic!("the session closed instead of resuming"),
            Err(elapsed) => panic!(
                "after the service came back, waited {elapsed}: row delivered \
                 {delivered}, resume told {resumed}"
            ),
        }
    }
}

/// A write the server cannot judge is refused as cannot-determine, never as
/// unauthorized.
///
/// Its own test rather than a fifth act in the one above, because it needs no
/// live patch and the run reads better without it.
///
/// **The two reasons are not interchangeable and that is the whole point.** A
/// client told it lacks permission stops retrying and may throw the write away,
/// so collapsing an outage into a refusal turns something transient into
/// permanent loss.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_the_server_cannot_judge_is_not_called_unauthorized() {
    let fixture = Fixture::acquire().await;
    let (server, reachable) = outage_fixture(&fixture).await;

    let mut watcher = server.connect();
    watcher
        .handshake_with(
            "outage-writer",
            "user:dee102a9-da71-54c2-af18-1aa62e7ce2b1#write",
        )
        .await;
    reachable.store(false, Ordering::Release);

    // Part 3: a write the server cannot judge is refused as cannot-determine.
    // Collapsing this into unauthorized is the data-loss bug the variant exists
    // to prevent: a client told it lacks permission stops retrying and may
    // throw the write away, so a transient outage becomes permanent loss.
    watcher
        .upload(
            1,
            insert_changeset(
                "items",
                &["id", "owner", "label"],
                &[0],
                vec![
                    RowValue::Integer(9),
                    RowValue::Text(connetto_test_harness::ids::user("fanout-owner").to_string()),
                    RowValue::Text("refused".to_owned()),
                ],
            ),
        )
        .await;
    let reject = loop {
        match watcher.recv().await {
            Some(IncomingFrame::Control(ControlMessage::MutationReject(reject))) => break reject,
            Some(IncomingFrame::Control(_)) => {}
            other => panic!("expected a mutation reject, got {other:?}"),
        }
    };
    assert_eq!(
        reject.reason,
        MutationRejectReason::Indeterminate,
        "the server could not tell whether the caller may write, and saying \
         unauthorized instead would tell the client to stop trying"
    );
    assert_ne!(
        reject.reason,
        MutationRejectReason::Unauthorized,
        "a refusal and a failure to reach an answer are different things to a \
         client, and only one of them is safe to act on"
    );
}
