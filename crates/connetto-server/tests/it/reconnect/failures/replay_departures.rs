//! Replay departures and visibility withdrawals.

use core::convert::Infallible;

use sqlite_diff_rs::{ParsedDiffSet, PatchsetOp, Value as WireValue};
use subql::backend::Value as PgValue;

use super::*;

/// Refuses rows with `quantity >= 50` to `strict`.
struct QuantityCeiling;

wide_policy_reach!(QuantityCeiling, crate::served_tables(PG_DDL));

impl VisibilityPolicy for QuantityCeiling {
    type Watcher = connetto_server::Watcher<String>;
    type Error = Infallible;
    type Version = Pg18;

    fn may_see<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> impl Future<Output = Result<(), Infallible>>
    where
        R: RowView<Version = Pg18> + Sync + ?Sized,
    {
        let PgValue::Int(quantity) = row.value_at(2).expect("quantity column") else {
            panic!("quantity must be an integer");
        };
        for (watcher, verdict) in watchers.iter().zip(verdicts.iter_mut()) {
            let user = watcher
                .principal
                .identity()
                .map(|identity| identity.user_id);
            let granted = user.is_some_and(|user| {
                ["leader", "strict", "open"]
                    .into_iter()
                    .any(|name| user == connetto_test_harness::ids::user(name))
            });
            let denied = user == Some(connetto_test_harness::ids::user("strict")) && quantity >= 50;
            *verdict = if granted && !denied {
                Verdict::Allow
            } else {
                Verdict::Deny
            };
        }
        std::future::ready(Ok(()))
    }

    fn may_write<R>(
        &self,
        _write: RowWrite<'_, R>,
        _watcher: &Self::Watcher,
    ) -> impl Future<Output = Result<Verdict, Infallible>>
    where
        R: RowView<Version = Pg18> + Sync + ?Sized,
    {
        std::future::ready(Ok(Verdict::Deny))
    }
}

/// A frame of one delete of `orders` row `id`, `indirect` when `marked`.
pub(in crate::reconnect) fn single_delete_of(frame: &[u8], id: i64, marked: bool) {
    let raw = zstd::decode_all(frame).expect("the frame decompresses");
    let ParsedDiffSet::Patchset(set) = ParsedDiffSet::parse(&raw).expect("the frame parses") else {
        panic!("the frame is a patchset");
    };
    let mut ops = set.iter();
    let Some(PatchsetOp::Delete {
        table,
        pk,
        indirect,
    }) = ops.next()
    else {
        panic!("the frame is a single delete of the row");
    };
    assert!(ops.next().is_none(), "the notice has exactly one operation");
    assert_eq!(indirect, marked);
    assert_eq!(table.name(), "orders");
    assert_eq!(pk.to_vec(), [WireValue::Integer(id)]);
}

async fn update_frame(
    client: &mut WaveClient,
    id: i64,
    insert: &PgChangeEvent,
    update: &PgChangeEvent,
    applier: &Materializer,
    replica: &mut SqliteConnection,
) -> Vec<u8> {
    let BulkMessage::LivePatch(first) = next_bulk(&mut client.transport).await else {
        panic!("expected the row insert");
    };
    assert_eq!(first.sub_id, "orders");
    assert_eq!(first.cursor, cursor_of(insert));
    applier
        .apply_diffset(&first.patchset_zstd, replica)
        .expect("apply the row insert");
    assert_eq!(orders(replica), vec![order(id, 10.0, 30, "row")]);

    let BulkMessage::LivePatch(second) = next_bulk(&mut client.transport).await else {
        panic!("expected the row update frame");
    };
    assert_eq!(second.sub_id, "orders");
    assert_eq!(second.cursor, cursor_of(update));
    second.patchset_zstd
}

/// `client` receives row 5's insert and then a marked notice taking the row off its replica.
async fn expect_departure(
    client: &mut WaveClient,
    insert: &PgChangeEvent,
    update: &PgChangeEvent,
    applier: &Materializer,
) {
    let mut replica = client_replica();
    let notice = update_frame(client, 5, insert, update, applier, &mut replica).await;
    single_delete_of(&notice, 5, true);
    applier
        .apply_diffset(&notice, &mut replica)
        .expect("apply the departure");
    assert!(
        orders(&mut replica).is_empty(),
        "the client no longer holds the row"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_replay_departure_is_one_marked_notice_for_every_window_left() {
    let fixture = acquire_fixture().await;
    tokio::time::timeout(
        Duration::from_secs(90),
        Box::pin(async {
            let (manager, script, mut events, (mut source, table)) = scripted_for(
                &fixture,
                SessionConfig::default(),
                &["leader", "left", "also", "keeper"],
            )
            .await;
            let before = [
                ("id", "5"),
                ("price", "10"),
                ("quantity", "30"),
                ("status", "row"),
            ];
            let after = [
                ("id", "5"),
                ("price", "10"),
                ("quantity", "60"),
                ("status", "row"),
            ];
            events.extend(drive(&mut source, &manager, [table.insert(&before)]).await);
            events.extend(drive(&mut source, &manager, [table.update(&before, &after)]).await);
            let (insert5, update5) = (&events[3], &events[4]);

            let applier = Materializer::builder(connetto_test_harness::catalog(PG_DDL))
                .build()
                .expect("build the applier");
            let resume = cursor_of(&events[2]);

            arm(&script, &[], true);
            let (arrived, release) = hold_page(&script);
            let mut leader = wave_client(&manager, &script, "leader", cursor_of(&events[3])).await;
            leader.subscribe(QUERY).await;
            page_arrived(&arrived).await;
            let mut left = wave_client(&manager, &script, "left", resume.clone()).await;
            left.subscribe("SELECT * FROM orders WHERE quantity < 50")
                .await;
            let mut also = wave_client(&manager, &script, "also", resume.clone()).await;
            also.subscribe("SELECT * FROM orders WHERE quantity <= 40")
                .await;
            let mut keeper = wave_client(&manager, &script, "keeper", resume).await;
            keeper
                .subscribe("SELECT * FROM orders WHERE price > 0")
                .await;
            release.notify_one();
            expect_patches(&mut leader.transport, &events[4..]).await;

            expect_departure(&mut left, insert5, update5, &applier).await;
            expect_departure(&mut also, insert5, update5, &applier).await;

            let mut replica_keeper = client_replica();
            let plain = update_frame(
                &mut keeper,
                5,
                insert5,
                update5,
                &applier,
                &mut replica_keeper,
            )
            .await;
            applier
                .apply_diffset(&plain, &mut replica_keeper)
                .expect("apply the update");
            assert_eq!(orders(&mut replica_keeper), vec![order(5, 10.0, 60, "row")]);

            expect_catchup_end(&mut left.transport, "orders").await;
            expect_idle(&mut left.transport).await;
            expect_catchup_end(&mut also.transport, "orders").await;
            expect_idle(&mut also.transport).await;
            expect_catchup_end(&mut keeper.transport, "orders").await;
            expect_idle(&mut keeper.transport).await;
            left.close().await;
            also.close().await;
            keeper.close().await;
            leader.close().await;
        }),
    )
    .await
    .expect("the departure replay finished before the deadline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replayed_update_crossing_the_policy_ceiling_withdraws_unmarked() {
    let fixture = acquire_fixture().await;
    tokio::time::timeout(
        Duration::from_secs(90),
        Box::pin(async {
            let (manager, script, mut events, (mut source, table)) =
                scripted_with_auth(&fixture, SessionConfig::default(), QuantityCeiling, PG_DDL)
                    .await;
            events.extend(
                drive(
                    &mut source,
                    &manager,
                    [table.insert(&[
                        ("id", "6"),
                        ("price", "10"),
                        ("quantity", "30"),
                        ("status", "row"),
                    ])],
                )
                .await,
            );
            events.extend(
                drive(
                    &mut source,
                    &manager,
                    [table.update(
                        &[
                            ("id", "6"),
                            ("price", "10"),
                            ("quantity", "30"),
                            ("status", "row"),
                        ],
                        &[
                            ("id", "6"),
                            ("price", "10"),
                            ("quantity", "60"),
                            ("status", "row"),
                        ],
                    )],
                )
                .await,
            );
            let (insert6, update6) = (&events[3], &events[4]);

            let applier = Materializer::builder(connetto_test_harness::catalog(PG_DDL))
                .build()
                .expect("build the applier");
            let resume = cursor_of(&events[2]);

            arm(&script, &[], true);
            let (arrived, release) = hold_page(&script);
            let mut leader = wave_client(&manager, &script, "leader", cursor_of(&events[3])).await;
            leader.subscribe(QUERY).await;
            page_arrived(&arrived).await;
            let mut strict = wave_client(&manager, &script, "strict", resume.clone()).await;
            strict
                .subscribe("SELECT * FROM orders WHERE price > 0")
                .await;
            let mut open = wave_client(&manager, &script, "open", resume).await;
            open.subscribe("SELECT * FROM orders WHERE price > 0").await;
            release.notify_one();
            expect_patches(&mut leader.transport, &events[4..]).await;

            let mut replica_strict = client_replica();
            let withdrawal = update_frame(
                &mut strict,
                6,
                insert6,
                update6,
                &applier,
                &mut replica_strict,
            )
            .await;
            single_delete_of(&withdrawal, 6, false);
            applier
                .apply_diffset(&withdrawal, &mut replica_strict)
                .expect("apply the withdrawal");
            assert!(
                orders(&mut replica_strict).is_empty(),
                "strict no longer holds the row"
            );

            let mut replica_open = client_replica();
            let plain =
                update_frame(&mut open, 6, insert6, update6, &applier, &mut replica_open).await;
            applier
                .apply_diffset(&plain, &mut replica_open)
                .expect("apply the update");
            assert_eq!(orders(&mut replica_open), vec![order(6, 10.0, 60, "row")]);

            expect_catchup_end(&mut strict.transport, "orders").await;
            expect_idle(&mut strict.transport).await;
            expect_catchup_end(&mut open.transport, "orders").await;
            expect_idle(&mut open.transport).await;
            strict.close().await;
            open.close().await;
            leader.close().await;
        }),
    )
    .await
    .expect("the withdrawal replay finished before the deadline");
}
