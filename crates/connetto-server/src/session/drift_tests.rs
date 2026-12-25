use connetto_test_harness::Fixture;
use subql::backend::Postgres;
use subql::drift::DriftSignal;

use super::SessionError;
use super::rebootstrap_tests::manager;
use crate::rules::BootRules;

/// Changes lost past recovery stop the stream, and the error names the table
/// for whoever has to act on it.
#[tokio::test]
async fn lost_changes_stop_the_stream_naming_their_table() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    let table = subql::catalog_helpers::table_id::<Postgres>(&manager.catalog, "notes")
        .expect("a served table");
    let stopped = manager
        .handle_drift(DriftSignal::ChangesLost { table })
        .await;
    assert!(
        matches!(&stopped, Err(SessionError::DriftUnserved(reason)) if reason == "lost changes of notes"),
        "{stopped:?}"
    );
}

/// Rules a boot cannot plan refuse the tables they changed and leave the
/// process serving.
#[tokio::test]
async fn a_boot_refuses_the_tables_whose_rules_it_cannot_plan() {
    let fixture = Fixture::acquire().await;
    let manager = manager(&fixture).await;
    assert!(!manager.refused.holds("notes"));
    manager
        .settle_boot_rules(BootRules::Unplannable {
            changed: vec!["notes".to_owned()],
            database: std::sync::Arc::clone(&manager.catalog),
        })
        .await
        .expect("the boot settles");
    assert!(manager.refused.holds("notes"));
}
