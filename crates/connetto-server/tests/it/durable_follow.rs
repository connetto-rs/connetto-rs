//! Waking queries follow live RLS policy edits, judging every commit after an edit's notice by the edited RLS policies (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use core::time::Duration;

use connetto_core::messages::{
    ControlMessage, DurableAcknowledge, DurableBoundary, DurableCause, DurableDeclare,
    DurableOutcome, DurableRetired, DurableState, SubscriptionSpec,
};
use connetto_core::traits::Transport as _;
use connetto_server::defaults::connetto_sessions;
use connetto_server::durable::{PgDurableStore, Retirement};
use connetto_test_harness::server_fixture::{OWNED_POLICIES, PG_SERIAL, mint_tokens};
use connetto_test_harness::{Fixture, OPLOG_TABLE};
use diesel::{ExpressionMethods as _, QueryDsl as _};
use diesel_async::{AsyncConnection as _, RunQueryDsl as _, SimpleAsyncConnection as _};
use tokio::net::TcpListener;
use tokio::time::Instant;

use super::durable_declare::{
    BOUND, Client, Served, admitted, answered, attach, binds, declare, list, serve, served_owned,
    served_schema,
};
use super::lifecycle::{builder_over_owned, next_control};

/// The user a policy reads the row's owner against.
const UID: &str = "NULLIF(current_setting('app.user_id', true), '')::uuid";

/// berlin's waking query.
const QUERY: &str = "SELECT id, body FROM owned WHERE id > ?";

/// `owned` beside `shares`, the membership table an edited `owned_p` reads.
const SHARED_DDL: &str = "-- connetto:major 1\n\
    CREATE TABLE owned (id INT PRIMARY KEY, owner UUID, body TEXT);\n\
    CREATE TABLE shares (row_id INT NOT NULL, member UUID NOT NULL, PRIMARY KEY (row_id, member));";

#[derive(diesel::QueryableByName)]
struct Position {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    lsn: i64,
}

/// Run `statements` in one transaction and answer the WAL insert position read inside it, which its commit lies past.
async fn committed(served: &Served, statements: &str) -> u64 {
    let mut conn = served.pool.get().await.expect("admin connection");
    let statements = statements.to_owned();
    let lsn = conn
        .transaction::<_, diesel::result::Error, _>(async move |conn| {
            conn.batch_execute(&statements).await?;
            diesel::sql_query("SELECT (pg_current_wal_insert_lsn() - '0/0')::bigint AS lsn")
                .get_result::<Position>(conn)
                .await
        })
        .await
        .expect("commit")
        .lsn;
    u64::try_from(lsn).expect("a WAL position is not negative")
}

/// Insert the row `id` of `owner` reading `body`, answering the position its commit lies past.
async fn insert(served: &Served, id: i32, owner: rosetta_uuid::Uuid, body: &str) -> u64 {
    committed(
        served,
        &format!("INSERT INTO owned (id, owner, body) VALUES ({id}, '{owner}', '{body}')"),
    )
    .await
}

/// Edit `owned_p` to read `using`, running `beside` in the same transaction and announcing the edit through the marker table, answering the position its commit lies past.
async fn edit(served: &Served, using: &str, beside: &str) -> u64 {
    committed(
        served,
        &format!(
            "ALTER POLICY owned_p ON owned USING ({using}); {beside} \
             UPDATE public.connetto_policy_changes SET changed = NOT changed WHERE singleton;"
        ),
    )
    .await
}

/// Wait until the durable engine folded a commit at or past `lsn`, so every commit before it too.
async fn folded_past(store: &PgDurableStore, lsn: u64) {
    let deadline = Instant::now() + BOUND;
    loop {
        let at = store
            .load()
            .await
            .expect("load")
            .receipt
            .map(|receipt| receipt.at.commit_lsn().0);
        if at.is_some_and(|at| at >= lsn) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "the durable engine stands at {at:?}, short of {lsn}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The newest change of `instance` its owner has not acknowledged, as a WAL position.
async fn unread(store: &PgDurableStore, instance: u64) -> Option<u64> {
    store
        .unread_of(instance)
        .await
        .expect("unread")
        .map(|at| at.commit_lsn().0)
}

/// Why `instance` retired, `None` while it is live.
async fn retirement(store: &PgDurableStore, instance: u64) -> Option<Retirement> {
    store
        .instances()
        .await
        .expect("instances")
        .into_iter()
        .find(|stored| stored.instance == instance)
        .expect("the instance is stored")
        .retired
}

/// Acknowledge every unread change of `instance` through `client`, waiting until the store holds none.
async fn acknowledge(client: &mut Client, store: &PgDurableStore, instance: u64) {
    let through = store
        .unread_of(instance)
        .await
        .expect("unread")
        .expect("an unread change to acknowledge");
    client
        .send_control(ControlMessage::DurableAcknowledge(DurableAcknowledge {
            instance,
            through: DurableBoundary::new(through.commit_lsn().0, through.xid().0),
        }))
        .await
        .expect("acknowledge");
    let deadline = Instant::now() + BOUND;
    while unread(store, instance).await.is_some() {
        assert!(Instant::now() < deadline, "the acknowledgement lands");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// berlin and paris over `served`, berlin attached with a waking query over `owned` and nothing unread.
struct Scene {
    store: PgDurableStore,
    berlin: rosetta_uuid::Uuid,
    paris: rosetta_uuid::Uuid,
    client: Client,
    instance: u64,
}

impl Scene {
    async fn over(served: &Served) -> Self {
        let store = PgDurableStore::new(served.pool.clone(), OPLOG_TABLE);
        let (grant, berlin, _refresh) = mint_tokens(&served.base, "berlin").await;
        let (_grant, paris, _refresh) = mint_tokens(&served.base, "paris").await;
        let (mut client, _) = attach(served, &grant, None).await;
        let instance = admitted(declare(&mut client, "d1", "owned", QUERY, None).await);
        Self {
            store,
            berlin,
            paris,
            client,
            instance,
        }
    }
}

/// After `owned_p` stops showing berlin its `secret` rows, a `secret` row of berlin's leaves no unread change, and the waking query keeps its id.
#[tokio::test]
async fn a_tightened_policy_stops_a_hidden_row_from_waking() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let mut scene = Scene::over(&served).await;

    let before = insert(&served, 1, scene.berlin, "secret").await;
    folded_past(&scene.store, before).await;
    assert!(
        unread(&scene.store, scene.instance).await.is_some(),
        "before the edit berlin reads its secret rows"
    );
    acknowledge(&mut scene.client, &scene.store, scene.instance).await;

    edit(&served, &format!("owner = {UID} AND body <> 'secret'"), "").await;
    let after = insert(&served, 2, scene.berlin, "secret").await;
    folded_past(&scene.store, after).await;
    assert_eq!(unread(&scene.store, scene.instance).await, None);
    assert_eq!(retirement(&scene.store, scene.instance).await, None);
}

/// After `owned_p` shows every `public` row, a `public` row of paris's wakes berlin.
#[tokio::test]
async fn a_loosened_policy_wakes_on_a_newly_readable_row() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let scene = Scene::over(&served).await;

    let before = insert(&served, 1, scene.paris, "public").await;
    folded_past(&scene.store, before).await;
    assert_eq!(
        unread(&scene.store, scene.instance).await,
        None,
        "before the edit berlin reads only its own rows"
    );

    edit(&served, &format!("owner = {UID} OR body = 'public'"), "").await;
    let after = insert(&served, 2, scene.paris, "public").await;
    folded_past(&scene.store, after).await;
    assert!(
        unread(&scene.store, scene.instance)
            .await
            .is_some_and(|at| at >= after),
        "the public row wakes berlin"
    );
}

/// An edit that changes berlin's answer, loosening or tightening, records no unread change by itself, and the next commit is judged by it.
#[tokio::test]
async fn an_edit_wakes_nobody_by_itself() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let mut scene = Scene::over(&served).await;
    insert(&served, 1, scene.paris, "public").await;
    let mine = insert(&served, 2, scene.berlin, "secret").await;
    folded_past(&scene.store, mine).await;
    acknowledge(&mut scene.client, &scene.store, scene.instance).await;

    // berlin now reads paris's public row 1.
    edit(&served, &format!("owner = {UID} OR body = 'public'"), "").await;
    let sync = insert(&served, 3, scene.paris, "private").await;
    folded_past(&scene.store, sync).await;
    assert_eq!(unread(&scene.store, scene.instance).await, None);

    // berlin no longer reads its own secret row 2.
    edit(&served, &format!("owner = {UID} AND body <> 'secret'"), "").await;
    let sync = insert(&served, 4, scene.paris, "private").await;
    folded_past(&scene.store, sync).await;
    assert_eq!(unread(&scene.store, scene.instance).await, None);

    let woken = insert(&served, 5, scene.berlin, "plain").await;
    folded_past(&scene.store, woken).await;
    assert!(
        unread(&scene.store, scene.instance)
            .await
            .is_some_and(|at| at >= woken),
        "berlin's plain row still wakes it"
    );
    assert_eq!(retirement(&scene.store, scene.instance).await, None);
}

/// A change berlin never acknowledged before an edit is still unread after it, acknowledgeable, and the engine judges the next commit by the edit.
#[tokio::test]
async fn an_unread_change_survives_an_edit() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let mut scene = Scene::over(&served).await;
    let mine = insert(&served, 1, scene.berlin, "plain").await;
    folded_past(&scene.store, mine).await;
    let pending = unread(&scene.store, scene.instance).await;
    assert!(pending.is_some(), "berlin's row wakes it");

    edit(&served, &format!("owner = {UID} OR body = 'public'"), "").await;
    let sync = insert(&served, 2, scene.paris, "private").await;
    folded_past(&scene.store, sync).await;
    assert_eq!(unread(&scene.store, scene.instance).await, pending);

    acknowledge(&mut scene.client, &scene.store, scene.instance).await;
    let public = insert(&served, 3, scene.paris, "public").await;
    folded_past(&scene.store, public).await;
    assert!(
        unread(&scene.store, scene.instance)
            .await
            .is_some_and(|at| at >= public),
        "paris's public row wakes berlin"
    );
}

/// A waking query whose owner's session was revoked when an edit lands leaves in the edit's receipt.
#[tokio::test]
async fn a_revoked_owner_leaves_with_the_edit() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let scene = Scene::over(&served).await;
    let mut conn = served.pool.get().await.expect("admin connection");
    diesel::update(connetto_sessions::table.filter(connetto_sessions::user_id.eq(scene.berlin)))
        .set(connetto_sessions::revoked.eq(true))
        .execute(&mut conn)
        .await
        .expect("revoke");
    drop(conn);

    let edited = edit(&served, &format!("owner = {UID} OR body = 'public'"), "").await;
    folded_past(&scene.store, edited).await;
    assert_eq!(
        retirement(&scene.store, scene.instance).await,
        Some(Retirement::Denied)
    );
}

/// A waking query the edited policy refuses, here through a function the durable engine does not evaluate, leaves in the edit's receipt as `policies_changed`, and its attached owner is told.
#[tokio::test]
async fn a_waking_query_the_edit_refuses_retires_as_policies_changed() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let mut scene = Scene::over(&served).await;

    let edited = edit(
        &served,
        &format!("owner = {UID} AND upper(body) <> 'SECRET'"),
        "",
    )
    .await;
    folded_past(&scene.store, edited).await;
    let told = loop {
        if let ControlMessage::DurableRetired(retired) = next_control(&mut scene.client).await {
            break retired;
        }
    };
    assert_eq!(
        told,
        DurableRetired {
            instance: scene.instance,
            cause: DurableCause::PoliciesChanged,
        }
    );
    assert_eq!(
        retirement(&scene.store, scene.instance).await,
        Some(Retirement::PoliciesChanged)
    );
    assert_eq!(
        list(&mut scene.client, "l1", &["owned"]).await,
        vec![DurableState::Retired(DurableCause::PoliciesChanged)]
    );
}

/// The policy that lets a member of `shares` read a row it does not own.
fn shared_using() -> String {
    format!(
        "owner = {UID} OR EXISTS (SELECT 1 FROM shares \
         WHERE shares.row_id = owned.id AND shares.member = {UID})"
    )
}

/// After `owned_p` starts reading `shares`, a change to a row shared with berlin before the edit wakes berlin.
#[tokio::test]
async fn an_edit_reading_a_new_table_captures_it() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_schema(&fixture, SHARED_DDL, OWNED_POLICIES, &["shares"]).await;
    let scene = Scene::over(&served).await;
    insert(&served, 1, scene.paris, "draft").await;
    let shared = committed(
        &served,
        &format!(
            "INSERT INTO shares (row_id, member) VALUES (1, '{}')",
            scene.berlin
        ),
    )
    .await;
    folded_past(&scene.store, shared).await;
    assert_eq!(unread(&scene.store, scene.instance).await, None);

    edit(&served, &shared_using(), "").await;
    let sync = insert(&served, 2, scene.paris, "private").await;
    folded_past(&scene.store, sync).await;
    assert_eq!(
        unread(&scene.store, scene.instance).await,
        None,
        "the edit itself wakes nobody"
    );

    let changed = committed(&served, "UPDATE owned SET body = 'final' WHERE id = 1").await;
    folded_past(&scene.store, changed).await;
    assert!(
        unread(&scene.store, scene.instance)
            .await
            .is_some_and(|at| at >= changed),
        "the shared row wakes berlin"
    );
    assert_eq!(retirement(&scene.store, scene.instance).await, None);
}

/// A share written in the edit's own transaction, after its notice and before the capture of `shares`, is folded once and under the edit.
#[tokio::test]
async fn a_share_inside_the_edit_is_folded_once() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_schema(&fixture, SHARED_DDL, OWNED_POLICIES, &["shares"]).await;
    let scene = Scene::over(&served).await;
    let draft = insert(&served, 1, scene.paris, "draft").await;
    folded_past(&scene.store, draft).await;

    let edited = edit(
        &served,
        &shared_using(),
        &format!(
            "INSERT INTO shares (row_id, member) VALUES (1, '{}');",
            scene.berlin
        ),
    )
    .await;
    folded_past(&scene.store, edited).await;
    assert_eq!(retirement(&scene.store, scene.instance).await, None);
    assert!(
        unread(&scene.store, scene.instance)
            .await
            .is_some_and(|at| at >= edited),
        "the share, judged by the edit, wakes berlin"
    );
}

/// Whether the capture of a registration is waiting, a second replication slot standing beside the feed's.
async fn capturing(served: &Served) -> bool {
    #[derive(diesel::QueryableByName)]
    struct Slots {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        slots: i64,
    }
    let mut conn = served.pool.get().await.expect("admin connection");
    diesel::sql_query("SELECT count(*) AS slots FROM pg_replication_slots")
        .get_result::<Slots>(&mut conn)
        .await
        .expect("slots")
        .slots
        > 1
}

/// An edit landing while a declaration captures answers that declaration unsettled, and declaring again follows the edit.
#[tokio::test]
async fn an_edit_supersedes_the_declaration_in_flight() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let (grant, _berlin, _refresh) = mint_tokens(&served.base, "berlin").await;
    let (_grant, paris, _refresh) = mint_tokens(&served.base, "paris").await;
    let (mut client, _) = attach(&served, &grant, None).await;
    let store = PgDurableStore::new(served.pool.clone(), OPLOG_TABLE);

    // A transaction holding an id, and no lock the edit waits for, keeps the capture's slot from reaching its consistent point.
    let mut open = served.pool.get().await.expect("admin connection");
    open.batch_execute("BEGIN; SELECT txid_current();")
        .await
        .expect("open");
    client
        .send_control(ControlMessage::DurableDeclare(DurableDeclare {
            request_id: "d1".to_owned(),
            name: "owned".to_owned(),
            spec: SubscriptionSpec::new(QUERY).with_binds(binds()),
            observed: None,
            alert: connetto_core::messages::DurableAlert::App,
        }))
        .await
        .expect("declare");
    let deadline = Instant::now() + BOUND;
    while !capturing(&served).await {
        assert!(
            Instant::now() < deadline,
            "the declaration starts its capture"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    edit(&served, &format!("owner = {UID} OR body = 'public'"), "").await;
    assert_eq!(answered(&mut client, "d1").await, DurableOutcome::Unsettled);
    open.batch_execute("ROLLBACK").await.expect("rollback");
    drop(open);

    let instance = admitted(declare(&mut client, "d2", "owned", QUERY, None).await);
    let public = insert(&served, 1, paris, "public").await;
    folded_past(&store, public).await;
    assert!(
        unread(&store, instance)
            .await
            .is_some_and(|at| at >= public),
        "the declaration made again follows the edit"
    );
}

/// Serve the `owned` fixture again on the pool of `served`, which stopped.
async fn restarted(fixture: &Fixture, served: Served) -> Served {
    let pool = served.pool.clone();
    drop(served);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    let (builder, provider, keys) = builder_over_owned(fixture, port).await;
    serve(pool, listener, builder, (provider, keys)).await
}

/// A restart under the policies a waking query followed live restores it unchanged.
#[tokio::test]
async fn a_restart_after_a_live_edit_keeps_the_waking_query() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let scene = Scene::over(&served).await;
    edit(&served, &format!("owner = {UID} OR body = 'public'"), "").await;
    let sync = insert(&served, 1, scene.paris, "private").await;
    folded_past(&scene.store, sync).await;

    drop(scene.client);
    let served = restarted(&fixture, served).await;
    let public = insert(&served, 2, scene.paris, "public").await;
    folded_past(&scene.store, public).await;
    assert_eq!(retirement(&scene.store, scene.instance).await, None);
    assert!(
        unread(&scene.store, scene.instance)
            .await
            .is_some_and(|at| at >= public),
        "the restored waking query still follows the edit"
    );
}

/// An edit made while no server runs retires the waking query it changes as `policies_changed` at the next boot.
#[tokio::test]
async fn an_edit_while_no_server_runs_retires_as_policies_changed() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let scene = Scene::over(&served).await;
    drop(scene.client);
    let pool = served.pool.clone();
    drop(served);

    fixture
        .exec(&format!(
            "ALTER POLICY owned_p ON owned USING (owner = {UID} OR body = 'public')"
        ))
        .await;
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let port = listener.local_addr().expect("address").port();
    let (builder, provider, keys) = builder_over_owned(&fixture, port).await;
    let served = serve(pool, listener, builder, (provider, keys)).await;
    // The boot settles the engine before its feed folds this commit.
    let sync = insert(&served, 1, scene.paris, "private").await;
    folded_past(&scene.store, sync).await;
    assert_eq!(
        retirement(&scene.store, scene.instance).await,
        Some(Retirement::PoliciesChanged)
    );
}
