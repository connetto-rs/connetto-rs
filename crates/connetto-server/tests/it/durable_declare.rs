//! Waking declarations through the wire against real Postgres, admitted under the caller's read rule (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use core::time::Duration;

use connetto_core::messages::{
    ControlMessage, DurableAcknowledge, DurableAlert, DurableCause, DurableDeclare, DurableEnd,
    DurableList, DurableListed, DurableOutcome, DurableRefusal, DurableState, Grant, Handshake,
    HandshakeAck, SqliteValue, SubscriptionSpec,
};
use connetto_core::traits::Transport;
use connetto_server::durable::{PgDurableStore, Retirement};
use connetto_server::{ServerBuilder, ServerParts, WebSocketTransport};
use connetto_test_harness::server_fixture::{
    OWNED_PG_DDL, OWNED_POLICIES, PG_SERIAL, exec, mint_tokens, reset_fixture, served_major,
};
use connetto_test_harness::{Fixture, OPLOG_TABLE, provision_cap_policies};
use diesel::ExpressionMethods as _;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl as _};
use tokio::net::{TcpListener, TcpStream};

use super::lifecycle::{admin_pool, builder_over, builder_over_owned, next_control, wait_ready};

diesel::table! {
    owned (id) {
        id -> Integer,
        owner -> Nullable<rosetta_uuid::sql_types::Uuid>,
        body -> Nullable<Text>,
    }
}

/// How long a fold takes at most to show in a listed declaration.
const BOUND: Duration = Duration::from_secs(30);

type Client = WebSocketTransport<TcpStream>;

struct Served {
    pool: Pool<AsyncPgConnection>,
    base: String,
    address: String,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Served {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Serve `builder` on `listener`, once the fixture behind it is ready.
async fn serve(
    pool: Pool<AsyncPgConnection>,
    listener: TcpListener,
    builder: ServerBuilder,
    keep: impl Send + 'static,
) -> Served {
    let port = listener.local_addr().expect("address").port();
    let ServerParts {
        router,
        change_stream,
        ..
    } = Box::pin(builder.build()).await.expect("build");
    let stream = tokio::spawn(async move {
        let _ = change_stream.await;
    });
    let http = tokio::spawn(async move {
        let _keep = keep;
        let _ = axum::serve(listener, router).await;
    });
    let base = format!("http://127.0.0.1:{port}");
    wait_ready(&base).await;
    Served {
        pool,
        base,
        address: format!("127.0.0.1:{port}"),
        tasks: vec![stream, http],
    }
}

/// The `orders` fixture served with each session held to `limit` live waking queries.
async fn served_orders(fixture: &Fixture, limit: u64) -> Served {
    let pool = admin_pool(fixture).await;
    reset_fixture(&pool, fixture).await;
    fixture.provision_auth_tables().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    let (builder, provider, keys) = builder_over(fixture, port).await;
    serve(
        pool,
        listener,
        builder.durable_instance_limit(limit),
        (provider, keys),
    )
    .await
}

/// The `owned` fixture, whose rows only their owner reads.
async fn served_owned(fixture: &Fixture) -> Served {
    let pool = admin_pool(fixture).await;
    for statement in [
        "DROP TABLE IF EXISTS owned CASCADE",
        "DROP TABLE IF EXISTS _connetto_settled",
        "DROP TABLE IF EXISTS _connetto_writers",
        OWNED_PG_DDL,
        "ALTER TABLE owned ENABLE ROW LEVEL SECURITY",
        "CREATE POLICY owned_p ON owned USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid)",
        "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'app_reader') \
         THEN CREATE ROLE app_reader LOGIN PASSWORD 'app_reader'; END IF; END $$",
        "GRANT USAGE ON SCHEMA public TO app_reader",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON owned TO app_reader",
        "GRANT SELECT ON auth_events TO app_reader",
    ] {
        exec(&pool, statement).await;
    }
    connetto_test_harness::provision_writers(&pool).await;
    exec(
        &pool,
        "GRANT SELECT, INSERT, UPDATE, DELETE ON _connetto_writers, _connetto_settled, \
         _connetto_session_writers TO app_reader",
    )
    .await;
    provision_cap_policies(&pool, OWNED_PG_DDL, OWNED_POLICIES).await;
    fixture.start_replication(&["owned"]).await;
    fixture.provision_auth_tables().await;
    fixture
        .setup_roles(connetto_test_harness::FIXTURE_ROLES)
        .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    let (builder, provider, keys) = builder_over_owned(fixture, port).await;
    serve(pool, listener, builder, (provider, keys)).await
}

/// Attach to `served` presenting `grant`, resuming with `resume` when given.
async fn attach(served: &Served, grant: &str, resume: Option<String>) -> (Client, HandshakeAck) {
    let socket = TcpStream::connect(&served.address).await.expect("connect");
    let mut client = WebSocketTransport::connect(&format!("ws://{}/sync", served.address), socket)
        .await
        .expect("websocket");
    let mut handshake = Handshake::new(connetto_core::PROTOCOL_VERSION, "durable-test")
        .with_major(served_major())
        .with_grant(Grant::new(grant));
    handshake.resume_token = resume;
    client
        .send_control(ControlMessage::Handshake(handshake))
        .await
        .expect("handshake");
    loop {
        if let ControlMessage::HandshakeAck(acknowledgement) = next_control(&mut client).await {
            return (client, acknowledgement);
        }
    }
}

/// The answer to the declaration or end `request_id`.
async fn answered(client: &mut Client, request_id: &str) -> DurableOutcome {
    loop {
        if let ControlMessage::DurableAnswer(answer) = next_control(client).await
            && answer.request_id == request_id
        {
            return answer.outcome;
        }
    }
}

/// Declare `query` with `binds` as `name`, having observed `observed`, and answer the outcome.
async fn declare(
    client: &mut Client,
    request_id: &str,
    name: &str,
    query: &str,
    observed: Option<u64>,
) -> DurableOutcome {
    client
        .send_control(ControlMessage::DurableDeclare(DurableDeclare {
            request_id: request_id.to_owned(),
            name: name.to_owned(),
            spec: SubscriptionSpec::new(query).with_binds(binds()),
            observed,
            alert: DurableAlert::App,
        }))
        .await
        .expect("declare");
    answered(client, request_id).await
}

/// The instance `outcome` admitted.
fn admitted(outcome: DurableOutcome) -> u64 {
    match outcome {
        DurableOutcome::Declared { instance } => instance,
        other => panic!("the declaration was answered {other:?}"),
    }
}

/// The key every declaration here is made with.
fn binds() -> Vec<SqliteValue> {
    vec![SqliteValue::Integer(0)]
}

/// End `name` as `frame` makes it, having observed `observed`.
async fn end(
    client: &mut Client,
    request_id: &str,
    name: &str,
    observed: u64,
    frame: fn(DurableEnd) -> ControlMessage,
) -> DurableOutcome {
    client
        .send_control(frame(DurableEnd {
            request_id: request_id.to_owned(),
            name: name.to_owned(),
            binds: binds(),
            observed,
        }))
        .await
        .expect("end");
    answered(client, request_id).await
}

/// What became of each of `names`.
async fn list(client: &mut Client, request_id: &str, names: &[&str]) -> Vec<DurableState> {
    client
        .send_control(ControlMessage::DurableList(DurableList {
            request_id: request_id.to_owned(),
            declarations: names
                .iter()
                .map(|name| DurableListed {
                    name: (*name).to_owned(),
                    binds: binds(),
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

/// The one state of `name`, listed until `done` holds for it, bounded.
async fn listed_until(
    client: &mut Client,
    name: &str,
    done: impl Fn(&DurableState) -> bool,
) -> DurableState {
    let deadline = tokio::time::Instant::now() + BOUND;
    for round in 0_u32.. {
        let state = list(client, &format!("poll-{round}"), &[name])
            .await
            .remove(0);
        if done(&state) || tokio::time::Instant::now() >= deadline {
            return state;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    unreachable!("the rounds outlast the deadline")
}

/// Declaring the same query again answers the live instance, another query replaces it, and an end applies only to the instance the client observed.
#[tokio::test]
async fn declarations_follow_their_revision() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, 64).await;
    let (grant, _account, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut client, acknowledgement) = attach(&served, &grant, None).await;
    assert!(
        acknowledgement.durable,
        "the ack offers waking declarations"
    );

    let query = "SELECT id, quantity FROM orders WHERE quantity > ?";
    let first = admitted(declare(&mut client, "d1", "orders", query, None).await);
    assert_eq!(
        declare(&mut client, "d2", "orders", query, None).await,
        DurableOutcome::Declared { instance: first },
        "a lost answer is answered again with no admission"
    );
    let second = admitted(
        declare(
            &mut client,
            "d3",
            "orders",
            "SELECT id, price FROM orders WHERE quantity > ?",
            Some(first),
        )
        .await,
    );
    assert_ne!(second, first, "a replacement is a new revision");
    let stored = PgDurableStore::new(served.pool.clone(), OPLOG_TABLE)
        .instances()
        .await
        .expect("instances");
    let replaced = stored
        .iter()
        .find(|stored| stored.instance == first)
        .expect("the first instance is stored");
    assert_eq!(replaced.retired, Some(Retirement::Replaced));

    assert_eq!(
        end(
            &mut client,
            "e1",
            "orders",
            first,
            ControlMessage::DurableRelease
        )
        .await,
        DurableOutcome::Conflict { current: second },
        "a release of a replaced revision leaves the replacement"
    );
    assert_eq!(
        end(
            &mut client,
            "e2",
            "orders",
            second,
            ControlMessage::DurableKeep
        )
        .await,
        DurableOutcome::Ended
    );
    assert_eq!(
        list(&mut client, "l1", &["orders", "never"]).await,
        vec![
            DurableState::Retired(DurableCause::Kept),
            DurableState::Unknown
        ]
    );
    assert_eq!(
        end(
            &mut client,
            "e3",
            "orders",
            second,
            ControlMessage::DurableRelease
        )
        .await,
        DurableOutcome::Ended,
        "with none live, an end has nothing left to do"
    );
    assert_eq!(
        declare(
            &mut client,
            "d4",
            "nowhere",
            "SELECT * FROM nowhere WHERE id > ?",
            None
        )
        .await,
        DurableOutcome::Refused(DurableRefusal::Unsupported)
    );
}

/// A session holding its limit is refused a new declaration, and may still replace one it holds.
#[tokio::test]
async fn the_instance_limit_refuses_only_new_declarations() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, 1).await;
    let (grant, _account, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut client, _) = attach(&served, &grant, None).await;

    let instance = admitted(
        declare(
            &mut client,
            "d1",
            "orders",
            "SELECT id, quantity FROM orders WHERE quantity > ?",
            None,
        )
        .await,
    );
    assert_eq!(
        declare(
            &mut client,
            "d2",
            "other",
            "SELECT id, quantity FROM orders WHERE quantity > ?",
            None
        )
        .await,
        DurableOutcome::Refused(DurableRefusal::Limit)
    );
    assert!(matches!(
        declare(
            &mut client,
            "d3",
            "orders",
            "SELECT id, price FROM orders WHERE quantity > ?",
            Some(instance)
        )
        .await,
        DurableOutcome::Declared { instance: replacement } if replacement != instance
    ));
}

/// A change only its owner may read leaves unread evidence on the owner's instance alone, which a reattached owner lists and then acknowledges.
#[tokio::test]
async fn only_a_readable_change_leaves_unread_evidence() {
    let _keyring = connetto_test_harness::isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let (owner_grant, owner, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (other_grant, _other, _refresh) = mint_tokens(&served.base, "paris").await;
    let (mut reader, acknowledgement) = attach(&served, &owner_grant, None).await;
    let (mut bystander, _) = attach(&served, &other_grant, None).await;
    let query = "SELECT id, body FROM owned WHERE id > ?";
    let instance = admitted(declare(&mut reader, "d1", "owned", query, None).await);
    let unrelated = admitted(declare(&mut bystander, "d1", "owned", query, None).await);

    let mut conn = served.pool.get().await.expect("admin connection");
    diesel::insert_into(owned::table)
        .values((
            owned::id.eq(2),
            owned::owner.eq(Some(owner)),
            owned::body.eq(Some("visible")),
        ))
        .execute(&mut conn)
        .await
        .expect("insert");
    drop(conn);

    drop(reader);
    let (mut reader, _) = attach(&served, &owner_grant, Some(acknowledgement.resume_token)).await;
    let DurableState::Live {
        instance: live,
        unread: Some(through),
    } = listed_until(&mut reader, "owned", |state| {
        matches!(
            state,
            DurableState::Live {
                unread: Some(_),
                ..
            }
        )
    })
    .await
    else {
        panic!("the owner's instance holds the change as unread");
    };
    assert_eq!(live, instance);
    assert_eq!(
        list(&mut bystander, "l1", &["owned"]).await,
        vec![DurableState::Live {
            instance: unrelated,
            unread: None
        }],
        "the fold that left the owner's evidence left none on an instance that cannot read the row"
    );

    reader
        .send_control(ControlMessage::DurableAcknowledge(DurableAcknowledge {
            instance,
            through,
        }))
        .await
        .expect("acknowledge");
    assert_eq!(
        listed_until(&mut reader, "owned", |state| {
            matches!(state, DurableState::Live { unread: None, .. })
        })
        .await,
        DurableState::Live {
            instance,
            unread: None
        },
        "the acknowledgement clears the evidence it covers"
    );
}
