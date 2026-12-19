use super::*;

/// Retention advancing between a walk's pages resyncs the member whose start fell behind it, while a later cursor in the same wave still catches up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retention_advancing_between_pages_resyncs_only_the_falling_member() {
    let fixture = acquire_fixture().await;
    tokio::time::timeout(Duration::from_secs(90), async {
        let (manager, script, mut events, (mut source, table)) = scripted_for(
            &fixture,
            SessionConfig::default().with_initial_credits(2_000),
            &["leader", "early", "late"],
        )
        .await;
        for identifier in 4..=1_050 {
            let identifier = identifier.to_string();
            events.extend(
                drive(
                    &mut source,
                    &manager,
                    [table.insert(&[
                        ("id", &identifier),
                        ("price", "1"),
                        ("quantity", &identifier),
                        ("status", "page"),
                    ])],
                )
                .await,
            );
        }
        // Prune past the next page's start after the first page's retention check.
        let through = events[1000].checkpoint().expect("a checkpoint");
        let (leader_arrived, leader_release) = hold_page(&script);
        let (first_arrived, first_release) = hold_page(&script);
        let (second_arrived, second_release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        script.lock().expect("script").holds.push_back((
            Arc::clone(&second_arrived),
            Arc::clone(&second_release),
            Some(through),
        ));
        arm(&script, &[], true);
        let mut leader = wave_client(&manager, &script, "leader", cursor_of(&events[1048])).await;
        leader.subscribe(QUERY).await;
        page_arrived(&leader_arrived).await;
        let mut early = wave_client(&manager, &script, "early", cursor_of(&events[0])).await;
        early.subscribe(QUERY).await;
        let mut late = wave_client(&manager, &script, "late", cursor_of(&events[1039])).await;
        late.subscribe(QUERY).await;
        leader_release.notify_one();
        expect_patches(&mut leader.transport, &events[1049..]).await;
        page_arrived(&first_arrived).await;
        first_release.notify_one();
        page_arrived(&second_arrived).await;
        second_release.notify_one();
        expect_patches_before_truncate(&mut early.transport, &events[1..=1000]).await;
        let ControlMessage::FullResyncRequired(resync) = next_control(&mut early.transport).await
        else {
            panic!("expected the resync once retention passed the walked page");
        };
        assert_eq!(resync.reason, FullResyncReason::CursorOutsideRetention);
        assert_eq!(resync.sub_id, "orders");
        let ControlMessage::SnapshotBegin(begin) = next_control(&mut early.transport).await else {
            panic!("the resync re-snapshots before any rows");
        };
        assert_eq!(begin.sub_id, "orders");
        let BulkMessage::SnapshotPatch(patch) = next_bulk(&mut early.transport).await else {
            panic!("the resync snapshot carries the rows");
        };
        assert_eq!(patch.sub_id, "orders");
        let ControlMessage::SnapshotEnd(end) = next_control(&mut early.transport).await else {
            panic!("the resync snapshot ends");
        };
        assert_eq!(end.sub_id, "orders");
        expect_idle(&mut early.transport).await;
        expect_patches(&mut late.transport, &events[1040..=1049]).await;
        early.close().await;
        late.close().await;
        leader.close().await;
    })
    .await
    .expect("the mid-walk retention finished before the deadline");
}
