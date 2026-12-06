//! A cross-table policy costs one authorization transaction per event.

use connetto_test_harness::Fixture;
use connetto_test_harness::fanout::{PolicyShape, fanout_run};

/// The small run's subscriber count.
const SMALL: u64 = 10;
/// The large run's subscriber count, an order of magnitude above [`SMALL`].
const LARGE: u64 = 100;
/// Rows written per run, one CDC event each.
const EVENTS: u64 = 5;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_the_row_does_not_settle_costs_one_transaction_per_event() {
    let fixture = Fixture::acquire_exclusive().await;
    let small = fanout_run(&fixture, SMALL, EVENTS, PolicyShape::CrossTable).await;
    let large = fanout_run(&fixture, LARGE, EVENTS, PolicyShape::CrossTable).await;

    assert_eq!(
        small.counters.authorization_calls, EVENTS,
        "one transaction per event at {SMALL} watchers"
    );
    assert_eq!(
        large.counters.authorization_calls, EVENTS,
        "one transaction per event at {LARGE} watchers"
    );
}
