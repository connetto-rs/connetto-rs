//! Waking calls through a session served over loopback by a manager that hosts no durable engine (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use std::sync::Arc;
use std::time::Duration;

use connetto_core::PROTOCOL_VERSION;
use connetto_core::messages::{
    ControlMessage, DurableAlert, DurableDeclare, DurableEnd, DurableList, DurableListed,
    DurableOutcome, DurableRefusal, DurableState, Grant, Handshake, HandshakeAck, SubscriptionSpec,
};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_server::{LoopbackTransport, SessionError, loopback};
use connetto_test_harness::Fixture;
use tokio::task::JoinHandle;

use super::durable_register::{FeedManager, unhosted};

/// How long a session waits at most for a frame it was promised.
const BOUND: Duration = Duration::from_secs(30);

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
