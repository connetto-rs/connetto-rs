//! Waking declarations through the wire against real Postgres, admitted under the caller's read rule (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use core::time::Duration;

use connetto_core::messages::{
    ControlMessage, DurableAcknowledge, DurableAlert, DurableCause, DurableDeclare, DurableEnd,
    DurableList, DurableListed, DurableOutcome, DurableRefusal, DurableRetired, DurableState,
    Grant, Handshake, HandshakeAck, SqliteValue, SubscriptionSpec,
};
use connetto_core::traits::Transport;
use connetto_schema::login_sessions;
use connetto_server::durable::{PgDurableStore, Retirement};
use connetto_server::{ServerBuilder, ServerParts, ThrottleConfig, TierLimits, WebSocketTransport};
use connetto_test_harness::server_fixture::{
    OWNED_PG_DDL, OWNED_POLICIES, PG_SERIAL, exec, mint_tokens, reset_fixture, served_major,
};
use connetto_test_harness::{Fixture, provision_cap_policies};
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl as _, SimpleAsyncConnection as _};
use tokio::net::{TcpListener, TcpStream};

use super::lifecycle::{admin_pool, builder_over, builder_over_schema, next_control, wait_ready};

diesel::table! {
    owned (id) {
        id -> Integer,
        owner -> Nullable<rosetta_uuid::sql_types::Uuid>,
        body -> Nullable<Text>,
    }
}

/// How long a fold takes at most to show in a listed declaration.
pub(super) const BOUND: Duration = Duration::from_secs(30);

pub(super) type Client = WebSocketTransport<TcpStream>;

pub(super) struct Served {
    pub(super) pool: Pool<AsyncPgConnection>,
    pub(super) base: String,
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
pub(super) async fn serve(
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

/// The `orders` fixture served by the builder `configure` makes of the plain one.
async fn served_orders(
    fixture: &Fixture,
    configure: impl FnOnce(ServerBuilder) -> ServerBuilder,
) -> Served {
    let pool = admin_pool(fixture).await;
    reset_fixture(&pool, fixture).await;
    fixture.provision_auth_tables().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    let (builder, provider, keys) = builder_over(fixture, port).await;
    serve(pool, listener, configure(builder), (provider, keys)).await
}

/// The `owned` fixture, whose rows only their owner reads.
pub(super) async fn served_owned(fixture: &Fixture) -> Served {
    served_schema(fixture, OWNED_PG_DDL, OWNED_POLICIES, &[]).await
}

/// The schema `ddl`, creating `owned` and the tables `beside`, each published and readable by the reader, served under the policies `policies`.
pub(super) async fn served_schema(
    fixture: &Fixture,
    ddl: &str,
    policies: &str,
    beside: &[&str],
) -> Served {
    served_schema_with(fixture, ddl, policies, beside, |builder| builder).await
}

/// [`served_schema`] with its server builder passed through `configure`.
pub(super) async fn served_schema_with(
    fixture: &Fixture,
    ddl: &str,
    policies: &str,
    beside: &[&str],
    configure: impl FnOnce(ServerBuilder) -> ServerBuilder,
) -> Served {
    let pool = admin_pool(fixture).await;
    for table in beside {
        exec(&pool, &format!("DROP TABLE IF EXISTS {table} CASCADE")).await;
    }
    exec(&pool, "DROP TABLE IF EXISTS owned CASCADE").await;
    pool.get()
        .await
        .expect("admin connection")
        .batch_execute(ddl)
        .await
        .expect("the schema document runs");
    for statement in [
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
    for table in beside {
        exec(&pool, &format!("GRANT SELECT ON {table} TO app_reader")).await;
    }
    exec(&pool, "GRANT connetto_sync_service, account_service, enrolment_service, account_auditor, abuse_service, identity_writer TO app_reader").await;
    provision_cap_policies(&pool, ddl, policies).await;
    let published: Vec<&str> = core::iter::once("owned")
        .chain(beside.iter().copied())
        .collect();
    fixture.start_replication(&published).await;
    fixture.provision_auth_tables().await;
    fixture
        .setup_roles(connetto_test_harness::FIXTURE_ROLES)
        .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    let (builder, provider, keys) = builder_over_schema(fixture, port, ddl, policies).await;
    serve(pool, listener, configure(builder), (provider, keys)).await
}

/// Attach to `served` presenting `grant`, resuming with `resume` when given.
pub(super) async fn attach(
    served: &Served,
    grant: &str,
    resume: Option<String>,
) -> (Client, HandshakeAck) {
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
pub(super) async fn answered(client: &mut Client, request_id: &str) -> DurableOutcome {
    loop {
        if let ControlMessage::DurableAnswer(answer) = next_control(client).await
            && answer.request_id == request_id
        {
            return answer.outcome;
        }
    }
}

/// Declare `query` with `binds` as `name`, having observed `observed`, and answer the outcome.
pub(super) async fn declare(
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
pub(super) fn admitted(outcome: DurableOutcome) -> u64 {
    match outcome {
        DurableOutcome::Declared { instance } => instance,
        other => panic!("the declaration was answered {other:?}"),
    }
}

/// The key every declaration here is made with.
pub(super) fn binds() -> Vec<SqliteValue> {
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
pub(super) async fn list(
    client: &mut Client,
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
    let served = served_orders(&fixture, |builder| builder).await;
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
    let stored = PgDurableStore::new(served.pool.clone(), served_major().get())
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
    let served = served_orders(&fixture, |builder| builder.durable_instance_limit(1)).await;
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

    bystander
        .send_control(ControlMessage::DurableAcknowledge(DurableAcknowledge {
            instance,
            through,
        }))
        .await
        .expect("foreign acknowledgement");
    assert_eq!(
        list(&mut bystander, "l2", &["owned"]).await,
        vec![DurableState::Live {
            instance: unrelated,
            unread: None
        }],
        "the bystander's calls run in order, so its acknowledgement was handled first"
    );
    assert_eq!(
        list(&mut reader, "l3", &["owned"]).await,
        vec![DurableState::Live {
            instance,
            unread: Some(through)
        }],
        "an acknowledgement from another session clears nothing"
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

/// The query every `orders` declaration here makes.
const ORDERS: &str = "SELECT id, quantity FROM orders WHERE quantity > ?";

/// A declaration the feed cannot capture before the deadline is answered unsettled, and nothing is stored for it.
#[tokio::test]
async fn a_capture_past_its_deadline_leaves_the_declaration_unsettled() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, |builder| {
        builder.durable_capture_deadline(Duration::ZERO)
    })
    .await;
    let (grant, _account, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut client, _) = attach(&served, &grant, None).await;

    assert_eq!(
        declare(&mut client, "d1", "orders", ORDERS, None).await,
        DurableOutcome::Unsettled
    );
    assert_eq!(
        list(&mut client, "l1", &["orders"]).await,
        vec![DurableState::Unknown]
    );
}

/// A declaration whose name is empty or past 256 characters, or whose query is past 65536 characters, is refused as unsupported and nothing is stored for it, while a name of exactly 256 characters is admitted.
#[tokio::test]
async fn a_declaration_past_the_stored_bounds_is_refused() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, |builder| builder).await;
    let (grant, _account, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut client, _) = attach(&served, &grant, None).await;

    let longest = "é".repeat(256);
    let too_long = "é".repeat(257);
    let long_query = format!("{ORDERS}{}", " ".repeat(65_537 - ORDERS.len()));
    let refused = DurableOutcome::Refused(DurableRefusal::Unsupported);
    assert_eq!(declare(&mut client, "d1", "", ORDERS, None).await, refused);
    assert_eq!(
        declare(&mut client, "d2", &too_long, ORDERS, None).await,
        refused
    );
    assert_eq!(
        declare(&mut client, "d3", "orders", &long_query, None).await,
        refused
    );
    admitted(declare(&mut client, "d4", &longest, ORDERS, None).await);
    assert_eq!(
        list(&mut client, "l1", &["", &too_long, "orders"]).await,
        vec![DurableState::Unknown; 3]
    );
}

/// A session the auth store revoked while it stays attached is refused a waking query as expired, and nothing is stored for it.
#[tokio::test]
async fn a_revoked_session_may_not_declare() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, |builder| builder).await;
    let (grant, account, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut client, _) = attach(&served, &grant, None).await;

    let mut conn = served.pool.get().await.expect("admin connection");
    diesel::update(login_sessions::table.filter(login_sessions::user_id.eq(account)))
        .set(login_sessions::revoked_at.eq(rosetta_utc::TimestampUTC::now()))
        .execute(&mut conn)
        .await
        .expect("revoke");
    drop(conn);

    assert_eq!(
        declare(&mut client, "d1", "orders", ORDERS, None).await,
        DurableOutcome::Refused(DurableRefusal::Expired)
    );
    assert_eq!(
        list(&mut client, "l1", &["orders"]).await,
        vec![DurableState::Unknown]
    );
}

/// A session past its subscription allowance is told when to declare again, and nothing is stored for the refused declaration.
#[tokio::test]
async fn a_declaration_past_the_allowance_is_rate_limited() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, |builder| {
        builder.throttle(ThrottleConfig::new().with_identified(
            TierLimits::identified().with_subscriptions(1, Duration::from_secs(3_600)),
        ))
    })
    .await;
    let (grant, _account, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut client, _) = attach(&served, &grant, None).await;

    let instance = admitted(declare(&mut client, "d1", "orders", ORDERS, None).await);
    let DurableOutcome::RateLimited { retry_after_ms } =
        declare(&mut client, "d2", "other", ORDERS, None).await
    else {
        panic!("the second declaration is past the allowance");
    };
    assert!(retry_after_ms > 0, "the wait names when to come back");
    assert_eq!(
        list(&mut client, "l1", &["orders", "other"]).await,
        vec![
            DurableState::Live {
                instance,
                unread: None
            },
            DurableState::Unknown
        ]
    );
}

/// While the store cannot answer, a declaration and an end are answered unsettled and a list goes unanswered, so the client asks again, and once the store answers the declaration is still live.
#[tokio::test]
async fn calls_the_store_cannot_answer_stay_unsettled() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, |builder| builder).await;
    let (grant, _account, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut client, _) = attach(&served, &grant, None).await;
    let instance = admitted(declare(&mut client, "d1", "orders", ORDERS, None).await);

    exec(
        &served.pool,
        "ALTER TABLE connetto_durable_instances RENAME TO connetto_durable_instances_away",
    )
    .await;
    assert_eq!(
        declare(
            &mut client,
            "d2",
            "orders",
            "SELECT id, price FROM orders WHERE quantity > ?",
            Some(instance)
        )
        .await,
        DurableOutcome::Unsettled
    );
    client
        .send_control(ControlMessage::DurableList(DurableList {
            request_id: "l1".to_owned(),
            declarations: vec![DurableListed {
                name: "orders".to_owned(),
                binds: binds(),
            }],
        }))
        .await
        .expect("list");
    assert_eq!(
        end(
            &mut client,
            "e1",
            "orders",
            instance,
            ControlMessage::DurableRelease
        )
        .await,
        DurableOutcome::Unsettled,
        "answered after the list, which the connection's calls run before it"
    );
    exec(
        &served.pool,
        "ALTER TABLE connetto_durable_instances_away RENAME TO connetto_durable_instances",
    )
    .await;

    client
        .send_control(ControlMessage::DurableList(DurableList {
            request_id: "l2".to_owned(),
            declarations: vec![DurableListed {
                name: "orders".to_owned(),
                binds: binds(),
            }],
        }))
        .await
        .expect("list");
    let answer = loop {
        if let ControlMessage::DurableListAnswer(answer) = next_control(&mut client).await {
            break answer;
        }
    };
    assert_eq!(
        answer.request_id, "l2",
        "the list the store missed is never answered"
    );
    assert_eq!(
        answer.states,
        vec![DurableState::Live {
            instance,
            unread: None
        }]
    );
}

/// While a connection's worker waits on the store, its calls past the mailbox are turned away as rate limited, and every call before them is answered once the worker moves on.
#[tokio::test]
async fn calls_past_a_full_mailbox_are_turned_away() {
    const CALLS: usize = 100;
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, |builder| builder).await;
    let (grant, _account, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut client, _) = attach(&served, &grant, None).await;
    let instance = admitted(declare(&mut client, "d1", "orders", ORDERS, None).await);

    let mut holder = served.pool.get().await.expect("admin connection");
    holder
        .batch_execute("BEGIN; LOCK TABLE connetto_durable_instances IN ACCESS EXCLUSIVE MODE")
        .await
        .expect("hold the instances");
    for call in 0..CALLS {
        client
            .send_control(ControlMessage::DurableRelease(DurableEnd {
                request_id: format!("e{call}"),
                name: "orders".to_owned(),
                binds: binds(),
                observed: instance,
            }))
            .await
            .expect("release");
    }
    let mut outcomes = std::collections::BTreeMap::new();
    while outcomes.len() < CALLS {
        if let ControlMessage::DurableAnswer(answer) = next_control(&mut client).await {
            let refused = matches!(answer.outcome, DurableOutcome::RateLimited { .. });
            assert!(
                outcomes.insert(answer.request_id, answer.outcome).is_none(),
                "every call is answered once"
            );
            if refused && outcomes.len() == 1 {
                holder
                    .batch_execute("ROLLBACK")
                    .await
                    .expect("release the instances");
            }
        }
    }

    let refused = outcomes
        .values()
        .filter(|outcome| {
            matches!(outcome, DurableOutcome::RateLimited { retry_after_ms } if *retry_after_ms > 0)
        })
        .count();
    assert!(refused > 0, "the calls past the mailbox are turned away");
    assert_eq!(
        outcomes
            .values()
            .filter(|outcome| **outcome == DurableOutcome::Ended)
            .count(),
        CALLS - refused,
        "every call the mailbox held ends the instance or finds it ended"
    );
    assert_eq!(
        list(&mut client, "l1", &["orders"]).await,
        vec![DurableState::Retired(DurableCause::Released)]
    );
}

/// A declaration is found only under binds of the storage class it was declared with, so an equal number as real, text or blob, or a null, names another declaration.
#[tokio::test]
async fn binds_name_a_declaration_with_their_storage_class() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, |builder| builder).await;
    let (grant, _account, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut client, _) = attach(&served, &grant, None).await;
    let instance = admitted(declare(&mut client, "d1", "orders", ORDERS, None).await);

    let classes = [
        SqliteValue::Integer(0),
        SqliteValue::Real(0.0),
        SqliteValue::Text("0".to_owned()),
        SqliteValue::Blob(vec![0]),
        SqliteValue::Null,
    ];
    client
        .send_control(ControlMessage::DurableList(DurableList {
            request_id: "l1".to_owned(),
            declarations: classes
                .into_iter()
                .map(|bind| DurableListed {
                    name: "orders".to_owned(),
                    binds: vec![bind],
                })
                .collect(),
        }))
        .await
        .expect("list");
    let answer = loop {
        if let ControlMessage::DurableListAnswer(answer) = next_control(&mut client).await {
            break answer;
        }
    };
    assert_eq!(
        answer.states,
        vec![
            DurableState::Live {
                instance,
                unread: None
            },
            DurableState::Unknown,
            DurableState::Unknown,
            DurableState::Unknown,
            DurableState::Unknown,
        ]
    );
}

/// An end the store cannot record is answered unsettled and leaves the instance live, so the client's next end applies.
#[tokio::test]
async fn an_end_the_store_cannot_record_stays_unsettled() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, |builder| builder).await;
    let (grant, _account, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut client, _) = attach(&served, &grant, None).await;
    let instance = admitted(declare(&mut client, "d1", "orders", ORDERS, None).await);

    exec(
        &served.pool,
        "ALTER TABLE connetto_durable_receipts RENAME TO connetto_durable_receipts_away",
    )
    .await;
    assert_eq!(
        end(
            &mut client,
            "e1",
            "orders",
            instance,
            ControlMessage::DurableRelease
        )
        .await,
        DurableOutcome::Unsettled
    );
    exec(
        &served.pool,
        "ALTER TABLE connetto_durable_receipts_away RENAME TO connetto_durable_receipts",
    )
    .await;

    assert_eq!(
        list(&mut client, "l1", &["orders"]).await,
        vec![DurableState::Live {
            instance,
            unread: None
        }]
    );
    assert_eq!(
        end(
            &mut client,
            "e2",
            "orders",
            instance,
            ControlMessage::DurableRelease
        )
        .await,
        DurableOutcome::Ended
    );
}

/// Once drift refuses a table, a waking query over it is refused as unsupported, as a live subscription of it would be.
#[tokio::test]
async fn a_table_drift_refused_refuses_its_waking_queries() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, |builder| builder).await;
    let (grant, _account, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (mut client, _) = attach(&served, &grant, None).await;
    let first = admitted(declare(&mut client, "d0", "orders", ORDERS, None).await);
    let mut current = admitted(
        declare(
            &mut client,
            "r0",
            "orders",
            &format!("{ORDERS} AND id > {first}"),
            Some(first),
        )
        .await,
    );

    // The `Relation` message ahead of the insert carries the shape drift refuses.
    exec(&served.pool, "ALTER TABLE orders DROP COLUMN price").await;
    exec(
        &served.pool,
        "INSERT INTO orders (id, quantity) VALUES (9001, 1)",
    )
    .await;
    let deadline = tokio::time::Instant::now() + BOUND;
    let outcome = loop {
        // Each round replaces the live instance with another query, so only the read rule refuses it.
        let round = current;
        let outcome = declare(
            &mut client,
            &format!("d{round}"),
            "orders",
            &format!("{ORDERS} AND id > {round}"),
            Some(current),
        )
        .await;
        match outcome {
            DurableOutcome::Declared { instance } if tokio::time::Instant::now() < deadline => {
                current = instance;
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            outcome => break outcome,
        }
    };
    assert_eq!(
        outcome,
        DurableOutcome::Refused(DurableRefusal::Unsupported)
    );
}

/// Drift refusing `orders` retires every waking query reading it as `table_refused`, telling the attached owner at once and leaving the cause for the detached owner's next list.
#[tokio::test]
async fn a_refused_table_retires_the_waking_queries_reading_it() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_orders(&fixture, |builder| builder).await;
    let (attached_grant, _attached, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (detached_grant, _detached, _refresh) = mint_tokens(&served.base, "paris").await;
    let (mut attached, _) = attach(&served, &attached_grant, None).await;
    let (mut detached, acknowledgement) = attach(&served, &detached_grant, None).await;
    let instance = admitted(declare(&mut attached, "d1", "orders", ORDERS, None).await);
    admitted(declare(&mut detached, "d1", "orders", ORDERS, None).await);
    drop(detached);

    // The `Relation` message ahead of the insert carries the new shape.
    fixture.exec("ALTER TABLE orders DROP COLUMN price").await;
    fixture
        .exec("INSERT INTO orders (id, quantity, status) VALUES (1000, 5, 'new')")
        .await;

    let told = loop {
        if let ControlMessage::DurableRetired(retired) = next_control(&mut attached).await {
            break retired;
        }
    };
    assert_eq!(
        told,
        DurableRetired {
            instance,
            cause: DurableCause::TableRefused
        }
    );
    assert_eq!(
        list(&mut attached, "l1", &["orders"]).await,
        vec![DurableState::Retired(DurableCause::TableRefused)]
    );
    let (mut detached, _) =
        attach(&served, &detached_grant, Some(acknowledgement.resume_token)).await;
    assert_eq!(
        list(&mut detached, "l1", &["orders"]).await,
        vec![DurableState::Retired(DurableCause::TableRefused)]
    );
}
