//! Forks, submissions, decisions and publications requested over the wire, on
//! connetto-schema's recipe fixture.

use connetto_core::PROTOCOL_VERSION;
use connetto_core::messages::{
    AcceptProposal, BulkMessage, ConflictingCell, ControlMessage, DismissProposal, ForkRoot, Grant,
    Handshake, PublishRoot, RefreshFork, ResourceKey, SubmitFork, Subscribe, SubscriptionSpec,
    SuggestionOutcome, SuggestionRefusal, WithdrawFork,
};
use connetto_core::traits::{IncomingFrame, Transport as _};
use connetto_schema::audit_events;
use connetto_server::{
    AbuseLimits, ConnectionLimits, ReaderReserve, SessionConfig, WebSocketTransport,
};
use connetto_test_harness::invitations::Login;
use connetto_test_harness::recipes::{ROOT_TABLE, RecipeServer};
use connetto_test_harness::server_fixture::{PG_SERIAL, served_major};
use connetto_test_harness::{Fixture, isolated_session_keyring};
use core::time::Duration;
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::RunQueryDsl as _;
use tokio::net::TcpStream;

use super::lifecycle::{BOUND, next_control};
use super::logging::{open_log, record_logged};

diesel::table! {
    recipes (namespace_id, id) {
        namespace_id -> rosetta_uuid::sql_types::Uuid,
        id -> rosetta_uuid::sql_types::Uuid,
        name -> Text,
    }
}

/// A connection sending requests and reading their answers.
struct Requester {
    transport: WebSocketTransport<TcpStream>,
    sent: u32,
}

impl Requester {
    /// Connect to `served` as `login`, or as an anonymous caller.
    async fn connect(served: &RecipeServer, login: Option<&Login>) -> Self {
        let address = served.server.address();
        let socket = TcpStream::connect(address).await.expect("connect");
        let mut transport = WebSocketTransport::connect(&format!("ws://{address}/sync"), socket)
            .await
            .expect("websocket");
        let mut handshake =
            Handshake::new(PROTOCOL_VERSION, "suggestion-proof").with_major(served_major());
        if let Some(login) = login {
            handshake = handshake.with_grant(Grant::new(&login.access_token));
        }
        transport
            .send_control(ControlMessage::Handshake(handshake))
            .await
            .expect("handshake");
        while !matches!(
            next_control(&mut transport).await,
            ControlMessage::HandshakeAck(_)
        ) {}
        Self { transport, sent: 0 }
    }

    /// The outcome of the request `message` builds from a fresh id and the
    /// root table.
    async fn ask(
        &mut self,
        message: impl FnOnce(String, String) -> ControlMessage,
    ) -> SuggestionOutcome {
        self.ask_on(ROOT_TABLE, message).await
    }

    async fn ask_on(
        &mut self,
        root_table: &str,
        message: impl FnOnce(String, String) -> ControlMessage,
    ) -> SuggestionOutcome {
        self.sent += 1;
        let request_id = format!("suggestion-{}", self.sent);
        self.transport
            .send_control(message(request_id.clone(), root_table.to_owned()))
            .await
            .expect("send the request");
        loop {
            if let ControlMessage::SuggestionAnswer(answer) =
                next_control(&mut self.transport).await
            {
                assert_eq!(answer.request_id, request_id);
                return answer.outcome;
            }
        }
    }

    async fn fork(&mut self, live: ResourceKey) -> SuggestionOutcome {
        self.ask(fork(live)).await
    }

    /// Fork `live`, which the server admits.
    async fn forked(&mut self, live: ResourceKey) -> ResourceKey {
        match self.fork(live).await {
            SuggestionOutcome::Forked(fork) => fork,
            other => panic!("the fork was answered {other:?}"),
        }
    }

    async fn refresh(&mut self, fork: ResourceKey) -> SuggestionOutcome {
        self.ask(|request_id, root_table| {
            ControlMessage::RefreshFork(RefreshFork {
                request_id,
                root_table,
                fork,
            })
        })
        .await
    }

    async fn submit(&mut self, fork: ResourceKey, recipients: &[&Login]) -> SuggestionOutcome {
        let users = recipients.iter().map(|login| login.user_id).collect();
        self.ask(|request_id, root_table| {
            ControlMessage::SubmitFork(SubmitFork {
                request_id,
                root_table,
                fork,
                users,
                grantees: Vec::new(),
            })
        })
        .await
    }

    /// Submit `fork`, which the server admits.
    async fn submitted(&mut self, fork: ResourceKey, recipients: &[&Login]) -> ResourceKey {
        match self.submit(fork, recipients).await {
            SuggestionOutcome::Submitted(proposal) => proposal,
            other => panic!("the submission was answered {other:?}"),
        }
    }

    async fn accept(&mut self, proposal: ResourceKey) -> SuggestionOutcome {
        self.ask(|request_id, root_table| {
            ControlMessage::AcceptProposal(AcceptProposal {
                request_id,
                root_table,
                proposal,
            })
        })
        .await
    }

    async fn dismiss(&mut self, proposal: ResourceKey) -> SuggestionOutcome {
        self.ask(|request_id, root_table| {
            ControlMessage::DismissProposal(DismissProposal {
                request_id,
                root_table,
                proposal,
            })
        })
        .await
    }

    async fn withdraw(&mut self, fork: ResourceKey) -> SuggestionOutcome {
        self.ask(|request_id, root_table| {
            ControlMessage::WithdrawFork(WithdrawFork {
                request_id,
                root_table,
                fork,
            })
        })
        .await
    }

    async fn publish(&mut self, live: ResourceKey) -> SuggestionOutcome {
        self.ask(|request_id, root_table| {
            ControlMessage::PublishRoot(PublishRoot {
                request_id,
                root_table,
                live,
            })
        })
        .await
    }
}

fn fork(live: ResourceKey) -> impl FnOnce(String, String) -> ControlMessage {
    move |request_id, root_table| {
        ControlMessage::ForkRoot(ForkRoot {
            request_id,
            root_table,
            live,
        })
    }
}

/// Name `recipe` as the superuser, standing in for a synced edit.
async fn rename(fixture: &Fixture, recipe: ResourceKey, name: &str) {
    let mut connection = fixture.admin().get().await.expect("admin connection");
    diesel::update(recipes::table.find((recipe.namespace_id, recipe.id)))
        .set(recipes::name.eq(name))
        .execute(&mut *connection)
        .await
        .expect("rename the recipe");
}

/// The name `recipe` holds.
async fn name(fixture: &Fixture, recipe: ResourceKey) -> String {
    let mut connection = fixture.admin().get().await.expect("admin connection");
    recipes::table
        .find((recipe.namespace_id, recipe.id))
        .select(recipes::name)
        .get_result(&mut *connection)
        .await
        .expect("read the recipe")
}

/// Fail every write of `recipe` with the SQLSTATE `code` answers, an SQL
/// expression over the write's 1-based `run` answering `NULL` to let it pass.
async fn fail_writes(fixture: &Fixture, recipe: ResourceKey, code: &str) {
    fixture
        .exec(&format!(
            "DROP SEQUENCE IF EXISTS public.failed_writes; \
             CREATE SEQUENCE public.failed_writes; \
             CREATE OR REPLACE FUNCTION public.fail_write() RETURNS trigger \
             LANGUAGE plpgsql SECURITY DEFINER AS $$ \
             DECLARE run BIGINT := nextval('public.failed_writes'); code TEXT := {code}; \
             BEGIN IF code IS NOT NULL THEN \
                 RAISE EXCEPTION 'failed run %', run USING ERRCODE = code; \
               END IF; RETURN NEW; END $$; \
             CREATE OR REPLACE TRIGGER fail_write BEFORE UPDATE ON recipes FOR EACH ROW \
               WHEN (OLD.id = '{}') EXECUTE FUNCTION public.fail_write();",
            recipe.id
        ))
        .await;
}

/// How many writes [`fail_writes`] has seen since it was last installed.
async fn write_runs(fixture: &Fixture) -> i64 {
    let mut connection = fixture.admin().get().await.expect("admin connection");
    diesel::dsl::sql::<diesel::sql_types::BigInt>(
        "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM public.failed_writes",
    )
    .get_result(&mut *connection)
    .await
    .expect("read the runs")
}

const fn refused(refusal: SuggestionRefusal) -> SuggestionOutcome {
    SuggestionOutcome::Refused(refusal)
}

#[track_caller]
fn assert_not_ready(outcome: &SuggestionOutcome) {
    assert!(
        matches!(
            outcome,
            SuggestionOutcome::Refused(SuggestionRefusal::NotReady { .. })
        ),
        "{outcome:?}"
    );
}

/// What a request writes reaches a subscriber who reads it through the change
/// feed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fork_reaches_its_creator_live() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = RecipeServer::start(&fixture, |builder| builder).await;
    // A second sign-in of the author, since a session holds one connection.
    let elsewhere = served.server.sign_in("b").await;
    assert_eq!(elsewhere.user_id, served.author.user_id);
    let mut watcher = Requester::connect(&served, Some(&elsewhere)).await;
    watcher
        .transport
        .send_control(ControlMessage::Subscribe(Subscribe {
            sub_id: "forks".to_owned(),
            spec: SubscriptionSpec::new("SELECT * FROM user_grants WHERE resource_kind = 'fork'"),
            snapshot_complete: false,
        }))
        .await
        .expect("subscribe");
    loop {
        match next_control(&mut watcher.transport).await {
            ControlMessage::SnapshotEnd(_) => break,
            ControlMessage::SnapshotBegin(_) | ControlMessage::RevocationUpdate(_) => {}
            other => panic!("the subscription was answered {other:?}"),
        }
    }
    let mut author = Requester::connect(&served, Some(&served.author)).await;
    let fork = author.forked(served.soup).await;
    let patch = tokio::time::timeout(BOUND, async {
        loop {
            let frame = watcher.transport.recv().await.expect("receive");
            if let IncomingFrame::Bulk(BulkMessage::LivePatch(patch)) =
                frame.expect("open transport")
            {
                return patch;
            }
        }
    })
    .await
    .expect("the grant on the fork is delivered");
    assert_eq!(patch.sub_id, "forks");
    let changes = zstd::decode_all(patch.patchset_zstd.as_slice()).expect("decompress");
    assert!(
        changes
            .windows(16)
            .any(|window| window == fork.id.as_bytes()),
        "the patch names the fork"
    );
    served.server.stop().await;
}

/// An acceptance takes the live rights of its caller and writes the live
/// recipe as them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_acceptance_writes_as_its_acceptor() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = RecipeServer::start(&fixture, |builder| builder).await;
    let soup = served.soup;
    let mut author = Requester::connect(&served, Some(&served.author)).await;
    let fork = author.forked(soup).await;
    rename(&fixture, fork, "broth").await;
    let proposal = author
        .submitted(fork, &[&served.recipient, &served.author])
        .await;
    assert_eq!(
        author.accept(proposal).await,
        refused(SuggestionRefusal::NotAllowed),
        "a recipient who only reads the live recipe"
    );
    let mut recipient = Requester::connect(&served, Some(&served.recipient)).await;
    assert_eq!(
        recipient.accept(proposal).await,
        SuggestionOutcome::Accepted
    );
    assert_eq!(name(&fixture, soup).await, "broth");

    let mut connection = fixture.admin().get().await.expect("admin connection");
    let actor: Option<rosetta_uuid::Uuid> = audit_events::table
        .filter(audit_events::resource_id.eq(soup.id))
        .filter(audit_events::table_name.eq(ROOT_TABLE))
        .order(audit_events::id.desc())
        .select(audit_events::actor_id)
        .first(&mut *connection)
        .await
        .expect("the acceptance is audited");
    assert_eq!(actor, Some(served.recipient.user_id));
    drop(connection);
    served.server.stop().await;
}

/// An acceptance PostgreSQL cancelled for a deadlock and then for a
/// serialization failure runs again as its acceptor, and its client hears
/// the run that passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_acceptance_runs_again() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = RecipeServer::start(&fixture, |builder| builder).await;
    let soup = served.soup;
    let mut author = Requester::connect(&served, Some(&served.author)).await;
    let fork = author.forked(soup).await;
    rename(&fixture, fork, "broth").await;
    let proposal = author.submitted(fork, &[&served.recipient]).await;
    fail_writes(
        &fixture,
        soup,
        "CASE run WHEN 1 THEN '40P01' WHEN 2 THEN '40001' END",
    )
    .await;
    let mut recipient = Requester::connect(&served, Some(&served.recipient)).await;
    assert_eq!(
        recipient.accept(proposal).await,
        SuggestionOutcome::Accepted
    );
    assert_eq!(write_runs(&fixture).await, 3);
    assert_eq!(name(&fixture, soup).await, "broth");

    let mut connection = fixture.admin().get().await.expect("admin connection");
    let actor: Option<rosetta_uuid::Uuid> = audit_events::table
        .filter(audit_events::resource_id.eq(soup.id))
        .filter(audit_events::table_name.eq(ROOT_TABLE))
        .order(audit_events::id.desc())
        .select(audit_events::actor_id)
        .first(&mut *connection)
        .await
        .expect("the acceptance is audited");
    assert_eq!(actor, Some(served.recipient.user_id));
    drop(connection);
    served.server.stop().await;
}

/// A request cancelled on every run is answered `Unavailable` once the write
/// retry budget is spent, and one that lost its connection at once, since
/// that loss can hide a commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_a_cancelled_request_runs_again_within_the_budget() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = RecipeServer::start(&fixture, |builder| {
        builder.session_config(
            SessionConfig::new().with_write_retry_budget(Duration::from_millis(500)),
        )
    })
    .await;
    let soup = served.soup;
    let mut author = Requester::connect(&served, Some(&served.author)).await;
    let fork = author.forked(soup).await;
    rename(&fixture, fork, "broth").await;
    let proposal = author.submitted(fork, &[&served.recipient]).await;
    let mut recipient = Requester::connect(&served, Some(&served.recipient)).await;
    fail_writes(&fixture, soup, "'40P01'").await;
    assert_eq!(
        recipient.accept(proposal).await,
        refused(SuggestionRefusal::Unavailable)
    );
    let runs = write_runs(&fixture).await;
    assert!(runs > 1, "the cancelled acceptance ran {runs} times");
    fail_writes(&fixture, soup, "'08006'").await;
    assert_eq!(
        recipient.accept(proposal).await,
        refused(SuggestionRefusal::Unavailable)
    );
    assert_eq!(write_runs(&fixture).await, 1);
    assert_ne!(name(&fixture, soup).await, "broth");
    served.server.stop().await;
}

/// A cell the proposal and the live recipe both changed is answered, nothing
/// is written, and the author merges the live recipe to resolve it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conflicts_are_answered_and_write_nothing() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = RecipeServer::start(&fixture, |builder| builder).await;
    let soup = served.soup;
    let mut author = Requester::connect(&served, Some(&served.author)).await;
    let mut recipient = Requester::connect(&served, Some(&served.recipient)).await;
    let fork = author.forked(soup).await;
    rename(&fixture, fork, "broth").await;
    let proposal = author.submitted(fork, &[&served.recipient]).await;
    rename(&fixture, soup, "stew").await;

    let conflicts = SuggestionOutcome::Conflicts(vec![ConflictingCell {
        table: ROOT_TABLE.to_owned(),
        row_key: Vec::new(),
        column: Some("name".to_owned()),
    }]);
    assert_eq!(recipient.accept(proposal).await, conflicts);
    assert_eq!(
        recipient.accept(proposal).await,
        conflicts,
        "the submission stays open"
    );
    assert_eq!(name(&fixture, soup).await, "stew");

    let refreshed = author.refresh(fork).await;
    assert!(
        matches!(refreshed, SuggestionOutcome::Refreshed(savepoint) if savepoint != fork),
        "{refreshed:?}"
    );
    assert_not_ready(&author.submit(fork, &[]).await);
    served.server.stop().await;
}

/// A dismissal and a withdrawal each close their submission once, and only
/// the newest proposal is decided.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_submission_closes_once() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = RecipeServer::start(&fixture, |builder| builder).await;
    let soup = served.soup;
    let mut author = Requester::connect(&served, Some(&served.author)).await;
    let mut recipient = Requester::connect(&served, Some(&served.recipient)).await;

    let dismissed = author.forked(soup).await;
    let first = author.submitted(dismissed, &[&served.recipient]).await;
    rename(&fixture, dismissed, "broth").await;
    let second = author.submitted(dismissed, &[]).await;
    assert_not_ready(&recipient.dismiss(first).await);
    assert_eq!(
        recipient.dismiss(second).await,
        SuggestionOutcome::Dismissed
    );
    assert_eq!(
        recipient.dismiss(second).await,
        refused(SuggestionRefusal::NotFound)
    );

    let withdrawn = author.forked(soup).await;
    author.submitted(withdrawn, &[&served.recipient]).await;
    assert_eq!(
        author.withdraw(withdrawn).await,
        SuggestionOutcome::Withdrawn
    );
    assert_not_ready(&author.withdraw(withdrawn).await);

    // Every member of an organization named as the recipient decides.
    let shared = author.forked(soup).await;
    let organization = served.organization;
    let submitted = author
        .ask(|request_id, root_table| {
            ControlMessage::SubmitFork(SubmitFork {
                request_id,
                root_table,
                fork: shared,
                users: Vec::new(),
                grantees: vec![organization],
            })
        })
        .await;
    let SuggestionOutcome::Submitted(proposal) = submitted else {
        panic!("the submission was answered {submitted:?}");
    };
    assert_eq!(
        recipient.dismiss(proposal).await,
        SuggestionOutcome::Dismissed
    );
    assert_eq!(name(&fixture, soup).await, "soup");
    served.server.stop().await;
}

/// A publication answers the new revision, which holds the live recipe, and
/// a reader publishes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_publication_answers_its_revision() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = RecipeServer::start(&fixture, |builder| builder).await;
    let soup = served.soup;
    let mut author = Requester::connect(&served, Some(&served.author)).await;
    assert_eq!(
        author.publish(soup).await,
        refused(SuggestionRefusal::NotAllowed)
    );
    let mut admin = Requester::connect(&served, Some(&served.admin)).await;
    let SuggestionOutcome::Published(revision) = admin.publish(soup).await else {
        panic!("the admin publishes the recipe");
    };
    assert_ne!(revision, soup);
    rename(&fixture, soup, "stew").await;
    assert_eq!(name(&fixture, revision).await, "soup");
    served.server.stop().await;
}

/// Each refusal reaches the caller as its own answer and changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_name_their_reason() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = RecipeServer::start(&fixture, |builder| {
        builder.session_config(SessionConfig::new().with_open_fork_cap(1))
    })
    .await;
    let soup = served.soup;
    let mut anonymous = Requester::connect(&served, None).await;
    assert_eq!(
        anonymous.fork(soup).await,
        refused(SuggestionRefusal::NotAllowed)
    );
    let mut stranger = Requester::connect(&served, Some(&served.stranger)).await;
    assert_eq!(
        stranger.fork(soup).await,
        refused(SuggestionRefusal::NotFound)
    );

    let mut author = Requester::connect(&served, Some(&served.author)).await;
    assert_eq!(
        author.ask_on("kitchens", fork(soup)).await,
        refused(SuggestionRefusal::Invalid {
            detail: "kitchens is no table with forks".to_owned()
        })
    );
    let held = author.forked(soup).await;
    assert_eq!(
        author.fork(soup).await,
        refused(SuggestionRefusal::OpenForkCap { cap: 1 })
    );
    let unaddressed = author.submit(held, &[]).await;
    assert!(
        matches!(
            unaddressed,
            SuggestionOutcome::Refused(SuggestionRefusal::Invalid { .. })
        ),
        "{unaddressed:?}"
    );
    fixture
        .exec(&format!(
            "DELETE FROM recipe_steps WHERE recipe_id = '{}'",
            held.id
        ))
        .await;
    let incomplete = author.submit(held, &[&served.recipient]).await;
    assert!(
        matches!(
            &incomplete,
            SuggestionOutcome::Refused(SuggestionRefusal::Constraint { detail })
                if detail.ends_with("has no step")
        ),
        "{incomplete:?}"
    );
    fixture
        .exec("DROP FUNCTION public.connetto_withdraw(TEXT, UUID, UUID)")
        .await;
    assert_eq!(
        author.withdraw(held).await,
        refused(SuggestionRefusal::Failed),
        "an application without the function"
    );
    served.server.stop().await;
}

/// Anonymous requests share the unreserved readers, so one waiting past the
/// bound is deferred by its id while another is being settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_over_the_reader_share_is_deferred() {
    open_log();
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = RecipeServer::start(&fixture, |builder| {
        builder.reader_reserve(ReaderReserve::new().with_total(10).with_reserved(9))
    })
    .await;
    let soup = served.soup;
    let mut first = Requester::connect(&served, None).await;
    let mut second = Requester::connect(&served, None).await;
    // A fork that holds its reader until the test lets go of the lock.
    fixture
        .exec(
            "CREATE OR REPLACE FUNCTION public.connetto_fork(root_table TEXT, \
               live_namespace_id UUID, live_id UUID, open_fork_cap BIGINT) \
             RETURNS TABLE (namespace_id UUID, id UUID) LANGUAGE plpgsql AS $$ \
             BEGIN PERFORM pg_advisory_xact_lock(2); \
               RAISE EXCEPTION 'released' USING ERRCODE = 'no_data_found'; END $$; \
             GRANT EXECUTE ON FUNCTION public.connetto_fork(TEXT, UUID, UUID, BIGINT) TO anon;",
        )
        .await;
    let mut holder = fixture.admin().get().await.expect("admin connection");
    diesel::sql_query("SELECT pg_advisory_lock(2)")
        .execute(&mut *holder)
        .await
        .expect("hold the lock");
    for requester in [&mut first, &mut second] {
        requester
            .transport
            .send_control(fork(soup)(
                "over-the-share".to_owned(),
                ROOT_TABLE.to_owned(),
            ))
            .await
            .expect("send the request");
    }
    // Whichever took the share waits on the lock, so the other answers.
    let (deferred, settling) = tokio::select! {
        message = next_control(&mut first.transport) => (message, &mut second),
        message = next_control(&mut second.transport) => (message, &mut first),
    };
    let ControlMessage::RateLimited(deferred) = deferred else {
        panic!("the request was answered {deferred:?}");
    };
    assert_eq!(deferred.related_to.as_deref(), Some("over-the-share"));
    assert!(record_logged(
        "request deferred, the unreserved reader share is full",
        "request_id",
        "over-the-share",
    ));
    diesel::sql_query("SELECT pg_advisory_unlock(2)")
        .execute(&mut *holder)
        .await
        .expect("release the lock");
    drop(holder);
    let ControlMessage::SuggestionAnswer(settled) = next_control(&mut settling.transport).await
    else {
        panic!("the request holding the share is answered");
    };
    assert_eq!(settled.outcome, refused(SuggestionRefusal::NotFound));
    served.server.stop().await;
}

/// A refused request counts as a rejected write, and the connection closes
/// at the limit once it has its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_past_the_limit_close_the_connection() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let limits = AbuseLimits::new()
        .with_connection(ConnectionLimits::new().with_rejected_writes(1))
        .build()
        .expect("the limits are consistent");
    let served = RecipeServer::start(&fixture, |builder| builder.abuse(limits)).await;
    let mut anonymous = Requester::connect(&served, None).await;
    assert_eq!(
        anonymous.fork(served.soup).await,
        refused(SuggestionRefusal::NotAllowed)
    );
    tokio::time::timeout(BOUND, async {
        while let Ok(Some(_)) = anonymous.transport.recv().await {}
    })
    .await
    .expect("the server closes the connection");
    served.server.stop().await;
}

/// The functions refuse a `REPEATABLE READ` transaction, so the server names
/// its isolation whatever the database's default is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeatable_read_default_does_not_reach_a_request() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = RecipeServer::start(&fixture, |builder| builder).await;
    let mut author = Requester::connect(&served, Some(&served.author)).await;
    // The default holds for new connections, so the reader pool loses the
    // ones it opened before.
    fixture
        .exec(
            "DO $$ BEGIN EXECUTE format('ALTER DATABASE %I SET default_transaction_isolation \
             TO ''repeatable read''', current_database()); END $$; \
             SELECT pg_terminate_backend(pid, 30000) FROM pg_stat_activity \
             WHERE usename = 'app_reader' AND datname = current_database();",
        )
        .await;
    author.forked(served.soup).await;
    served.server.stop().await;
}
