//! Waking calls through a session served over loopback by a manager that hosts the durable engine or none (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use std::sync::Arc;
use std::time::Duration;

use connetto_core::PROTOCOL_VERSION;
use connetto_core::messages::{
    ControlMessage, DurableAlert, DurableCause, DurableDeclare, DurableEnd, DurableList,
    DurableListed, DurableOutcome, DurableRefusal, DurableRetired, DurableState, Grant, Handshake,
    HandshakeAck, SubscriptionSpec,
};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_server::authn::AuthError;
use connetto_server::authn::provider::BoxFuture;
use connetto_server::durable::{DurableHost, DurableOwners};
use connetto_server::{LoopbackTransport, Oplog as _, SessionError, SessionId, loopback};
use connetto_test_harness::Fixture;
use tokio::task::JoinHandle;

use super::durable_boot::{SLOT, SYSTEM};
use super::durable_register::{FeedManager, feed_with, items_of, unhosted};
use super::durable_store::{commit, major_of};

/// How long a session waits at most for a frame it was promised.
const BOUND: Duration = Duration::from_secs(30);

/// Owners whose every session is live.
struct Anyone;

impl DurableOwners for Anyone {
    fn live(&self, _owner: SessionId) -> BoxFuture<'_, Result<bool, AuthError>> {
        Box::pin(async { Ok(true) })
    }
}

/// A session of `manager` served over loopback, signed in as the alice the roster grants, with the task serving it.
async fn attach(
    manager: &Arc<FeedManager>,
) -> (
    LoopbackTransport,
    HandshakeAck,
    JoinHandle<Result<(), SessionError>>,
) {
    let (server_transport, mut client) = loopback();
    let server = tokio::spawn(Arc::clone(manager).serve(server_transport));
    client
        .send_control(ControlMessage::Handshake(
            Handshake::new(PROTOCOL_VERSION, "durable-wire").with_grant(Grant::new(format!(
                "user:{}",
                connetto_test_harness::ids::user("alice")
            ))),
        ))
        .await
        .expect("handshake");
    loop {
        if let ControlMessage::HandshakeAck(acknowledgement) = next_control(&mut client).await {
            return (client, acknowledgement, server);
        }
    }
}

/// The next control frame `client` receives, within [`BOUND`].
async fn next_control(client: &mut LoopbackTransport) -> ControlMessage {
    tokio::time::timeout(BOUND, async {
        loop {
            match client.recv().await.expect("the transport is open") {
                Some(IncomingFrame::Control(control)) => return control,
                Some(_) => {}
                None => panic!("the session closed"),
            }
        }
    })
    .await
    .expect("a control frame within the bound")
}

/// The answer to the declaration or end `request_id`.
async fn answered(client: &mut LoopbackTransport, request_id: &str) -> DurableOutcome {
    loop {
        if let ControlMessage::DurableAnswer(answer) = next_control(client).await
            && answer.request_id == request_id
        {
            return answer.outcome;
        }
    }
}

/// Declare `query` as `costs`.
async fn declare(client: &mut LoopbackTransport, request_id: &str, query: &str) -> DurableOutcome {
    client
        .send_control(ControlMessage::DurableDeclare(DurableDeclare {
            request_id: request_id.to_owned(),
            name: "costs".to_owned(),
            spec: SubscriptionSpec::new(query),
            observed: None,
            alert: DurableAlert::App,
        }))
        .await
        .expect("declare");
    answered(client, request_id).await
}

/// What became of each of `names`.
async fn list(
    client: &mut LoopbackTransport,
    request_id: &str,
    names: &[&str],
) -> Vec<DurableState> {
    client
        .send_control(ControlMessage::DurableList(DurableList {
            request_id: request_id.to_owned(),
            declarations: names
                .iter()
                .map(|name| DurableListed {
                    name: (*name).to_owned(),
                    binds: Vec::new(),
                })
                .collect(),
        }))
        .await
        .expect("list");
    loop {
        if let ControlMessage::DurableListAnswer(answer) = next_control(client).await
            && answer.request_id == request_id
        {
            return answer.states;
        }
    }
}

/// A manager hosting no durable engine offers none, refuses a declaration and an end as unhosted, and lists every declaration as unknown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_manager_without_an_engine_refuses_waking_calls() {
    let fixture = Fixture::acquire().await;
    let log = "r101_wire_unhosted";
    let (manager, _oplog, _store) = unhosted(&fixture, log).await;
    let (mut client, acknowledgement, server) = attach(&manager).await;
    assert!(
        !acknowledgement.durable,
        "the ack offers no waking declarations"
    );

    assert_eq!(
        declare(
            &mut client,
            "d1",
            &format!("SELECT id, cost FROM {log}_items")
        )
        .await,
        DurableOutcome::Refused(DurableRefusal::Unhosted)
    );
    client
        .send_control(ControlMessage::DurableRelease(DurableEnd {
            request_id: "e1".to_owned(),
            name: "costs".to_owned(),
            binds: Vec::new(),
            observed: 1,
        }))
        .await
        .expect("release");
    assert_eq!(
        answered(&mut client, "e1").await,
        DurableOutcome::Refused(DurableRefusal::Unhosted)
    );
    assert_eq!(
        list(&mut client, "l1", &["costs", "other"]).await,
        vec![DurableState::Unknown, DurableState::Unknown]
    );
    server.abort();
}

/// Declare a waking query in `log`, then settle the engine again for the cluster `system`, past a commit row it never folded when `gap`, answering the instance, what its attached owner was told and what the owner then lists.
async fn resettled(log: &str, system: u64, gap: bool) -> (u64, DurableRetired, Vec<DurableState>) {
    let fixture = Fixture::acquire().await;
    let (manager, ingest, oplog, _retries) = feed_with(&fixture, log, |store| {
        DurableHost::new(store, SLOT, Arc::new(Anyone))
    })
    .await;
    let (mut client, _acknowledgement, server) = attach(&manager).await;
    let DurableOutcome::Declared { instance } = declare(
        &mut client,
        "d1",
        &format!("SELECT id, cost FROM {log}_items"),
    )
    .await
    else {
        panic!("the declaration is admitted");
    };

    if gap {
        oplog
            .record_commit(commit(1 << 40, 1))
            .await
            .expect("record a commit the engine never folded");
    }
    manager.settle_durable(system).await.expect("settle");
    let told = loop {
        if let ControlMessage::DurableRetired(retired) = next_control(&mut client).await {
            break retired;
        }
    };
    let listed = list(&mut client, "l1", &["costs"]).await;
    ingest.abort();
    server.abort();
    (instance, told, listed)
}

/// An engine settled again under another cluster retires the attached owner's instance, and the owner is told so as it happens and finds the cause when it lists the declaration.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retirement_reaches_the_attached_owner() {
    let (instance, told, listed) = resettled("r101_wire_retired", SYSTEM + 1, false).await;
    assert_eq!(
        told,
        DurableRetired {
            instance,
            cause: DurableCause::Context
        }
    );
    assert_eq!(listed, vec![DurableState::Retired(DurableCause::Context)]);
}

/// An engine settled again past commits it never folded retires the attached owner's instance with the feed gap as its cause.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_feed_gap_reaches_the_attached_owner() {
    let (instance, told, listed) = resettled("r101_wire_gap", SYSTEM, true).await;
    assert_eq!(
        told,
        DurableRetired {
            instance,
            cause: DurableCause::FeedGap
        }
    );
    assert_eq!(listed, vec![DurableState::Retired(DurableCause::FeedGap)]);
}

/// A retirement the store failed to record completes when the table's refusal is handled again, and the attached owner is told once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_retirement_the_store_failed_completes_when_the_refusal_is_handled_again() {
    let fixture = Fixture::acquire().await;
    let log = "r101_wire_refused";
    let major = major_of(log);
    let (manager, ingest, _oplog, _retries) = feed_with(&fixture, log, |store| {
        DurableHost::new(store, SLOT, Arc::new(Anyone))
    })
    .await;
    let (mut client, _acknowledgement, server) = attach(&manager).await;
    let DurableOutcome::Declared { instance } = declare(
        &mut client,
        "d1",
        &format!("SELECT id, cost FROM {log}_items"),
    )
    .await
    else {
        panic!("the declaration is admitted");
    };

    fixture
        .setup(&[
            &format!("DROP TRIGGER IF EXISTS {log}_kept ON connetto_durable_retirements"),
            &format!(
                "CREATE OR REPLACE FUNCTION {log}_kept() RETURNS trigger LANGUAGE plpgsql \
                 AS $$ BEGIN RAISE EXCEPTION 'the retirement is refused'; END $$"
            ),
            &format!(
                "CREATE TRIGGER {log}_kept BEFORE INSERT ON connetto_durable_retirements \
                 FOR EACH ROW WHEN (NEW.major = {major}) EXECUTE FUNCTION {log}_kept()"
            ),
        ])
        .await;
    let failed = manager.refuse_table(items_of(log), Vec::new()).await;
    fixture
        .setup(&[
            &format!("DROP TRIGGER {log}_kept ON connetto_durable_retirements"),
            &format!("DROP FUNCTION {log}_kept()"),
        ])
        .await;
    assert!(
        failed.is_err(),
        "the refusal fails while its retirement cannot be stored"
    );
    manager
        .refuse_table(items_of(log), Vec::new())
        .await
        .expect("refuse again");

    client
        .send_control(ControlMessage::DurableList(DurableList {
            request_id: "l1".to_owned(),
            declarations: vec![DurableListed {
                name: "costs".to_owned(),
                binds: Vec::new(),
            }],
        }))
        .await
        .expect("list");
    let mut told = Vec::new();
    let states = loop {
        match next_control(&mut client).await {
            ControlMessage::DurableRetired(retired) => told.push(retired),
            ControlMessage::DurableListAnswer(answer) if answer.request_id == "l1" => {
                break answer.states;
            }
            _ => {}
        }
    };
    assert_eq!(
        told,
        vec![DurableRetired {
            instance,
            cause: DurableCause::TableRefused
        }]
    );
    assert_eq!(
        states,
        vec![DurableState::Retired(DurableCause::TableRefused)]
    );
    ingest.abort();
    server.abort();
}
