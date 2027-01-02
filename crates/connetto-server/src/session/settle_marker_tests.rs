use super::tests::SessionPolicy;
use super::*;
use crate::defaults::ConnettoDefaults;
use crate::write_target::PendingWrite;
use crate::{ManagerBuilder, PgSnapshotSource, pg_write_target};
use connetto_core::loopback;
use connetto_core::messages::SettlementKind;
use connetto_core::test_support::TestGrantChecker;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;

async fn manager() -> Arc<SessionManager<PgSnapshotSource, SessionPolicy, ConnettoDefaults>> {
    const DDL: &str = "CREATE TABLE orders (id INT PRIMARY KEY, quantity INT);";
    let pool = Pool::builder()
        .max_size(1)
        .build(AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            "postgres://nobody@127.0.0.1:9/none",
        ))
        .await
        .expect("pool");
    let materializer = Materializer::builder(connetto_test_harness::catalog(DDL))
        .build()
        .expect("materializer");
    let policy = SessionPolicy::new(materializer.catalog().as_ref(), None);
    ManagerBuilder::new(
        materializer,
        PgSnapshotSource::new(pool.clone(), connetto_test_harness::catalog(DDL))
            .expect("snapshot source"),
        policy,
        Arc::new(TestGrantChecker),
        NoConnector,
        pg_write_target::<ConnettoDefaults>(pool, connetto_test_harness::catalog(DDL)),
    )
    .build()
}

/// The registration every queued patch here is issued for.
const OWNER: RowOwner = (1, 1);

fn patch(label: &str) -> LivePatch {
    LivePatch::new(label.to_owned(), Cursor::new(Vec::new()), vec![1])
}

async fn receive(client: &mut connetto_core::transport::LoopbackTransport) -> IncomingFrame {
    tokio::time::timeout(Duration::from_secs(5), client.recv())
        .await
        .expect("frame deadline")
        .expect("receive")
        .expect("frame")
}

#[tokio::test]
async fn settling_precedes_the_first_patch_and_ends_after_the_last_for_each_bound_session() {
    let manager = manager().await;
    let mut receivers = Vec::new();
    let mut senders = Vec::new();
    for connection_num in [1, 2] {
        let session_id = SessionId::from_token_hash(&format!("session-{connection_num}"));
        let (outbound, receiver) = outbound_channel(4096);
        senders.push(outbound.clone());
        manager.sessions.lock().await.insert(
            session_id,
            LiveSession {
                connection_num,
                tx: outbound,
                user: None,
                links: BTreeSet::new(),
            },
        );
        manager
            .writer_sessions
            .lock()
            .await
            .entry(17)
            .or_default()
            .insert(
                session_id,
                WriterSession {
                    connection_num,
                    writer: connetto_core::messages::WriterRef::Number(17),
                },
            );
        receivers.push(receiver);
    }
    manager
        .pending_writes
        .lock()
        .insert(23, PendingWrite::new(vec![(17, 9)]));
    for outbound in &senders {
        manager
            .queue_live(PgXid(23), outbound, patch("first"), OWNER)
            .await;
        manager
            .queue_live(PgXid(23), outbound, patch("second"), OWNER)
            .await;
    }
    manager.settle_commit(PgXid(23)).await;
    for mut receiver in receivers {
        let Outbound::Live {
            marker: Some(marker),
            ..
        } = receiver.try_recv().expect("marker")
        else {
            panic!("expected settling marker");
        };
        assert_eq!(
            marker.writer,
            connetto_core::messages::WriterRef::Number(17)
        );
        assert_eq!(marker.through_seq, 9);
        assert_eq!(marker.kind, SettlementKind::Ahead);
        assert!(matches!(
            receiver.try_recv(),
            Ok(Outbound::Live { marker: None, .. })
        ));
        let Ok(Outbound::WritesSettled(end)) = receiver.try_recv() else {
            panic!("expected the end after the last patch");
        };
        assert_eq!(end.kind, SettlementKind::End);
        assert_eq!(end.through_seq, 9);
        assert!(receiver.try_recv().is_err());
    }
    assert!(manager.pending_writes.lock().is_empty());
}

#[tokio::test]
async fn a_patchless_commit_settles_after_earlier_credit_blocked_patches() {
    let manager = manager().await;
    let session_id = SessionId::from_token_hash("patchless");
    let (outbound, mut receiver) = outbound_channel(4096);
    manager.sessions.lock().await.insert(
        session_id,
        LiveSession {
            connection_num: 1,
            tx: outbound.clone(),
            user: None,
            links: BTreeSet::new(),
        },
    );
    manager
        .writer_sessions
        .lock()
        .await
        .entry(17)
        .or_default()
        .insert(
            session_id,
            WriterSession {
                connection_num: 1,
                writer: connetto_core::messages::WriterRef::Device([3; 32]),
            },
        );
    manager
        .pending_writes
        .lock()
        .insert(23, PendingWrite::new(vec![(17, 9)]));
    manager
        .queue_live(PgXid(22), &outbound, patch("earlier"), OWNER)
        .await;
    manager.settle_commit(PgXid(23)).await;
    let Outbound::Live {
        patch: earlier,
        marker: None,
        ..
    } = receiver.try_recv().expect("earlier patch")
    else {
        panic!("expected earlier patch");
    };
    let Outbound::WritesSettled(marker) = receiver.try_recv().expect("marker") else {
        panic!("expected settling marker");
    };
    assert_eq!(marker.kind, SettlementKind::End);
    assert_eq!(
        marker.writer,
        connetto_core::messages::WriterRef::Device([3; 32])
    );
    assert_eq!(marker.through_seq, 9);
    assert_eq!(
        outbound.queue.queued.load(Ordering::Acquire),
        budgeted_bytes(&earlier) + settled_bytes(&marker),
    );
    let mut pending = VecDeque::from([
        Deliverable::Budgeted(earlier),
        Deliverable::WritesSettled(marker),
    ]);
    let (mut server, mut client) = loopback();
    let mut credits = 0;
    flush(&mut server, &mut credits, &mut pending, &outbound.queue)
        .await
        .expect("blocked flush");
    assert_eq!(pending.len(), 2);
    credits = 1;
    flush(&mut server, &mut credits, &mut pending, &outbound.queue)
        .await
        .expect("flush");
    assert!(matches!(
        receive(&mut client).await,
        IncomingFrame::Bulk(BulkMessage::LivePatch(_))
    ));
    assert!(matches!(
        receive(&mut client).await,
        IncomingFrame::Control(ControlMessage::WritesSettled(_))
    ));
    assert_eq!(credits, 0);
    assert!(pending.is_empty());
    assert_eq!(outbound.queue.queued.load(Ordering::Acquire), 0);
}

/// A change whose owners the store cannot name is told to nobody, and the connection stays open.
#[tokio::test]
async fn a_change_whose_owners_cannot_be_read_is_told_to_nobody() {
    let manager = manager().await;
    let (outbound, mut receiver) = outbound_channel(4096);
    manager.sessions.lock().await.insert(
        SessionId::from_token_hash("attached"),
        LiveSession {
            connection_num: 1,
            tx: outbound.clone(),
            user: None,
            links: BTreeSet::new(),
        },
    );
    let unreachable = Pool::builder()
        .max_size(1)
        .connection_timeout(Duration::from_millis(50))
        .build(AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            "postgres://nobody@127.0.0.1:9/none",
        ))
        .await
        .expect("pool");
    waking::tell_changed(
        &crate::durable::PgDurableStore::new(unreachable, 1),
        &manager.sessions,
        [(7, PgCommitPosition::at_commit(subql::PgLsn(700), PgXid(9)))].into(),
    )
    .await;
    assert!(matches!(
        receiver.try_recv(),
        Err(tokio::sync::mpsc::error::TryRecvError::Empty)
    ));
}

/// A waking query's change waits behind the rows the client's credits hold back, and leaves the send budget once sent.
#[tokio::test]
async fn a_waking_change_follows_credit_blocked_rows() {
    let (outbound, mut receiver) = outbound_channel(4096);
    assert!(outbound.send(Outbound::Live {
        patch: patch("rows"),
        marker: None,
        owner: OWNER,
    }));
    let change = connetto_core::messages::DurableChanged {
        instance: 7,
        through: connetto_core::messages::DurableBoundary::new(700, 9),
    };
    assert!(outbound.send(Outbound::DurableChanged(change)));
    let mut pending = VecDeque::new();
    while let Ok(queued) = receiver.try_recv() {
        pending.push_back(match queued {
            Outbound::Live { patch, .. } => Deliverable::Budgeted(patch),
            Outbound::DurableChanged(change) => Deliverable::DurableChanged(change),
            _ => panic!("rows and a change were queued"),
        });
    }
    let (mut server, mut client) = loopback();
    let mut credits = 0;
    flush(&mut server, &mut credits, &mut pending, &outbound.queue)
        .await
        .expect("blocked flush");
    assert_eq!(pending.len(), 2);
    credits = 1;
    flush(&mut server, &mut credits, &mut pending, &outbound.queue)
        .await
        .expect("flush");
    assert!(matches!(
        receive(&mut client).await,
        IncomingFrame::Bulk(BulkMessage::LivePatch(_))
    ));
    let IncomingFrame::Control(ControlMessage::DurableChanged(told)) = receive(&mut client).await
    else {
        panic!("expected the change behind its rows");
    };
    assert_eq!(told, change);
    assert_eq!(outbound.queue.queued.load(Ordering::Acquire), 0);
}
