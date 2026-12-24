//! Stored declarations made through `ConnettoClient::live` against real Postgres, across a client restart (R101).
//!
//! Needs Docker: the fixture starts its own Postgres.

use core::time::Duration;
use std::path::Path;

use connetto_client::{
    ClientBuilder, ConnettoClient, DataDir, DurableAlert, DurableCause, Grant, HeldCredential,
    Lifetime, LiveHandle as _, LiveQuery, LiveSpec, MemoryKeyStore, MemoryRefreshStore, Retirement,
    SyncSchema, SyncTuning, Watchable,
};
use connetto_core::traits::{MaybeSend, ReplicaKeyStore as _, Transport};
use connetto_server::WebSocketTransport;
use connetto_server::durable::{self, PgDurableStore, StoredInstance};
use connetto_test_harness::Fixture;
use connetto_test_harness::server_fixture::{
    OWNED_PG_DDL, OWNED_POLICIES, PG_SERIAL, exec, mint_tokens, served_major,
};
use diesel::{ExpressionMethods as _, QueryDsl as _, RunQueryDsl as _};
use diesel_async::SimpleAsyncConnection as _;
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::durable_declare::{BOUND, Served, served_owned, served_schema_with};

/// The replica's copy of `owned`, as the spec reads it.
mod replica {
    diesel::table! {
        owned (id) {
            id -> Integer,
            body -> Nullable<Text>,
        }
    }
}

type Socket = WebSocketTransport<TcpStream>;

/// A row of `owned` the replica holds.
#[derive(Debug, Clone, PartialEq, Eq, diesel::Queryable, serde::Serialize, serde::Deserialize)]
struct Owned {
    id: i32,
    body: Option<String>,
}

/// The rows of `owned` past `floor`, the declaration every test stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct OwnedAbove {
    floor: i32,
}

impl LiveSpec for OwnedAbove {
    const NAME: &'static str = "owned_above";
    type Row = Owned;
    type Handle = LiveQuery<Owned>;

    fn query<T>(&self) -> impl Watchable<T, Owned, Handle = LiveQuery<Owned>> + use<T>
    where
        T: Transport + MaybeSend + 'static,
        T::Error: core::fmt::Display,
    {
        replica::owned::table
            .select((replica::owned::id, replica::owned::body))
            .filter(replica::owned::id.gt(self.floor))
            .order(replica::owned::id)
    }
}

const SPEC: OwnedAbove = OwnedAbove { floor: 0 };

/// The client's schema, from the artifact the server serves.
fn schema() -> SyncSchema {
    let artifact = connetto_test_harness::artifact::<connetto_test_harness::ConnettoDefaults>(
        connetto_translate::Documents::new(
            OWNED_PG_DDL,
            OWNED_POLICIES,
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ),
    )
    .expect("translate the sources");
    SyncSchema::new(artifact.bundle().clone())
}

/// A signed-in client over the replica in `dir`, and the task driving its pump.
struct Running {
    client: ConnettoClient<Socket>,
    pump: JoinHandle<()>,
}

impl Running {
    /// Open the replica in `dir` as `user` presenting `grant`, dialing `served`, with no grace, so a query outlives its last handle only through a declaration.
    async fn open(served: &Served, dir: &Path, grant: &str, user: &rosetta_uuid::Uuid) -> Self {
        let credential =
            HeldCredential::new(Grant::new(grant), user).expect("the credential holds");
        let keys = MemoryKeyStore::default();
        keys.store(
            credential.replica_name(),
            &connetto_core::test_support::replica_key(),
        )
        .await
        .expect("the in-memory store never fails");
        let address = served
            .base
            .strip_prefix("http://")
            .expect("the base is plain HTTP")
            .to_owned();
        let dial = move || {
            let address = address.clone();
            async move {
                let socket = TcpStream::connect(&address)
                    .await
                    .map_err(|failure| failure.to_string())?;
                WebSocketTransport::connect(&format!("ws://{address}/sync"), socket)
                    .await
                    .map_err(|failure| failure.to_string())
            }
        };
        let (core, pump) = ClientBuilder::new(schema(), dial)
            .with_tuning(SyncTuning::default().with_watch_grace(Duration::ZERO))
            .signed_in(credential)
            .durable(
                DataDir::new(dir.to_path_buf()),
                keys,
                MemoryRefreshStore::default(),
            )
            .connect_with_pump()
            .await
            .expect("the client connects");
        Self {
            client: core.client().clone(),
            pump: tokio::spawn(pump),
        }
    }

    /// Close the client and wait for its pump to end, so the replica is free to reopen.
    async fn close(self) {
        self.client.close().await;
        drop(self.client);
        self.pump.await.expect("the pump ends");
    }

    /// The ids of `owned` the replica holds, with no live handle open.
    async fn held_ids(&self) -> Vec<i32> {
        self.client
            .with_conn(|conn| {
                replica::owned::table
                    .select(replica::owned::id)
                    .order(replica::owned::id)
                    .load(conn.conn())
                    .expect("read the replica")
            })
            .await
            .expect("the gate is open")
    }

    /// Wait until the replica holds `ids`, bounded.
    async fn holds(&self, ids: &[i32]) {
        let deadline = Instant::now() + BOUND;
        loop {
            let held = self.held_ids().await;
            if held == ids {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "the replica holds {held:?}, not {ids:?}"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// Insert the row `id` of `owner` reading `body`, as the admin.
async fn insert(served: &Served, id: i32, owner: &rosetta_uuid::Uuid, body: &str) {
    exec(
        &served.pool,
        &format!("INSERT INTO owned (id, owner, body) VALUES ({id}, '{owner}', '{body}')"),
    )
    .await;
}

/// Wait until `handle` reads the rows `ids`, bounded.
async fn reads(handle: &mut LiveQuery<Owned>, ids: &[i32]) {
    let deadline = Instant::now() + BOUND;
    loop {
        let read: Vec<i32> = handle.rows().iter().map(|row| row.id).collect();
        if read == ids {
            return;
        }
        tokio::time::timeout_at(deadline, handle.changed())
            .await
            .unwrap_or_else(|_| panic!("the handle reads {read:?}, not {ids:?}"))
            .expect("the handle follows");
    }
}

/// The server's instances of the declaration, once `done` holds for them, bounded.
async fn instances_until(
    store: &PgDurableStore,
    done: impl Fn(&[StoredInstance]) -> bool,
) -> Vec<StoredInstance> {
    let deadline = Instant::now() + BOUND;
    loop {
        let stored = store.instances().await.expect("instances");
        if done(&stored) {
            return stored;
        }
        assert!(Instant::now() < deadline, "the server stores {stored:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The one live instance among `stored`.
fn live(stored: &[StoredInstance]) -> Option<u64> {
    let mut live = stored.iter().filter(|stored| stored.retired.is_none());
    let first = live.next()?.instance;
    assert!(live.next().is_none(), "one instance is live: {stored:?}");
    Some(first)
}

/// A `Kept` declaration is listed, follows its rows with no handle open after a restart, and is gone after its release.
#[tokio::test]
async fn a_kept_declaration_outlives_a_restart_until_released() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let (grant, user, _refresh) = mint_tokens(&served.base, "berlin").await;
    let dir = tempfile::tempdir().expect("data dir");
    let listed = vec![(
        OwnedAbove::NAME.to_owned(),
        serde_json::to_string(&SPEC).expect("the spec serializes"),
    )];

    let running = Running::open(&served, dir.path(), &grant, &user).await;
    let mut handle = running
        .client
        .live(SPEC, Lifetime::Kept)
        .await
        .expect("the declaration is stored");
    insert(&served, 1, &user, "first").await;
    reads(&mut handle, &[1]).await;
    assert_eq!(handle.retirement(), None);
    assert_eq!(running.client.declarations().await.expect("listed"), listed);
    drop(handle);
    running.close().await;

    insert(&served, 2, &user, "second").await;
    let running = Running::open(&served, dir.path(), &grant, &user).await;
    assert_eq!(
        running.client.declarations().await.expect("listed"),
        listed,
        "the declaration is stored on the device"
    );
    running.holds(&[1, 2]).await;

    running
        .client
        .release(&SPEC)
        .await
        .expect("the declaration is released");
    assert_eq!(running.client.declarations().await.expect("listed"), []);
    running.close().await;
    let running = Running::open(&served, dir.path(), &grant, &user).await;
    assert_eq!(
        running.client.declarations().await.expect("listed"),
        [],
        "a released declaration does not return at the next start"
    );
    running.close().await;
}

/// A `Waking` declaration is stored at the server, a restart keeps its instance, and its release retires it there.
#[tokio::test]
async fn a_waking_declaration_keeps_its_server_instance_across_a_restart() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let store = PgDurableStore::new(served.pool.clone(), served_major().get());
    let (grant, user, _refresh) = mint_tokens(&served.base, "berlin").await;
    let dir = tempfile::tempdir().expect("data dir");

    let running = Running::open(&served, dir.path(), &grant, &user).await;
    let mut handle = running
        .client
        .live(SPEC, Lifetime::Waking(DurableAlert::App))
        .await
        .expect("the declaration is stored");
    let declared = live(&instances_until(&store, |stored| live(stored).is_some()).await)
        .expect("an instance is live");
    insert(&served, 1, &user, "first").await;
    reads(&mut handle, &[1]).await;
    drop(handle);
    running.close().await;

    let running = Running::open(&served, dir.path(), &grant, &user).await;
    running.holds(&[1]).await;
    let stored = store.instances().await.expect("instances");
    assert_eq!(
        live(&stored),
        Some(declared),
        "the restart answers the live instance"
    );

    running
        .client
        .release(&SPEC)
        .await
        .expect("the declaration is released");
    let stored = instances_until(&store, |stored| live(stored).is_none()).await;
    assert_eq!(
        stored
            .iter()
            .find(|stored| stored.instance == declared)
            .and_then(|stored| stored.retired),
        Some(durable::Retirement::Released)
    );
    assert_eq!(running.client.declarations().await.expect("listed"), []);
    running.close().await;
}

#[tokio::test]
async fn durable_waking_to_kept_ends_the_server_instance_without_releasing_the_declaration() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let store = PgDurableStore::new(served.pool.clone(), served_major().get());
    let (grant, user, _refresh) = mint_tokens(&served.base, "berlin").await;
    let directory = tempfile::tempdir().expect("data directory");
    let running = Running::open(&served, directory.path(), &grant, &user).await;
    let mut waking = running
        .client
        .live(SPEC, Lifetime::Waking(DurableAlert::App))
        .await
        .expect("waking");
    insert(&served, 1, &user, "held").await;
    reads(&mut waking, &[1]).await;
    let first = live(&instances_until(&store, |stored| live(stored).is_some()).await)
        .expect("live instance");
    let mut kept = running
        .client
        .live(SPEC, Lifetime::Kept)
        .await
        .expect("kept");
    let stored = instances_until(&store, |stored| live(stored).is_none()).await;
    assert!(
        stored
            .iter()
            .any(|stored| stored.instance == first && stored.retired.is_some())
    );
    reads(&mut kept, &[1]).await;
    assert_eq!(kept.retirement(), None);
    assert_eq!(
        running.client.declarations().await.expect("listing"),
        vec![(
            OwnedAbove::NAME.to_owned(),
            serde_json::to_string(&SPEC).expect("key")
        )]
    );
    let mut replacement = running
        .client
        .live(
            SPEC,
            Lifetime::Waking(DurableAlert::Fixed("changed".to_owned())),
        )
        .await
        .expect("waking again");
    let second =
        live(&instances_until(&store, |stored| live(stored).is_some()).await).expect("replacement");
    assert_ne!(first, second);
    running.client.release(&SPEC).await.expect("released");
    instances_until(&store, |stored| live(stored).is_none()).await;
    tokio::time::timeout(BOUND, async {
        while replacement.retirement() != Some(Retirement::Retired(DurableCause::Released)) {
            replacement.changed().await.expect("retirement");
        }
    })
    .await
    .expect("released handle");
    assert_eq!(running.client.declarations().await.expect("listing"), []);
    drop((waking, kept, replacement));
    running.close().await;
}

#[tokio::test]
async fn durable_limit_refusal_stays_on_redeclaration_until_moved_to_kept() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_schema_with(&fixture, OWNED_PG_DDL, OWNED_POLICIES, &[], |builder| {
        builder.durable_instance_limit(1)
    })
    .await;
    let store = PgDurableStore::new(served.pool.clone(), served_major().get());
    let (grant, user, _refresh) = mint_tokens(&served.base, "berlin").await;
    let directory = tempfile::tempdir().expect("data directory");
    let running = Running::open(&served, directory.path(), &grant, &user).await;
    let first = running
        .client
        .live(SPEC, Lifetime::Waking(DurableAlert::App))
        .await
        .expect("first declaration");
    instances_until(&store, |stored| live(stored).is_some()).await;
    let refused_spec = OwnedAbove { floor: 1 };
    let mut refused = running
        .client
        .live(refused_spec, Lifetime::Waking(DurableAlert::App))
        .await
        .expect("second declaration");
    let retirement = Some(Retirement::Refused(
        connetto_core::messages::DurableRefusal::Limit,
    ));
    tokio::time::timeout(BOUND, async {
        while refused.retirement() != retirement {
            refused.changed().await.expect("refusal");
        }
    })
    .await
    .expect("refused within bound");
    let again = running
        .client
        .live(refused_spec, Lifetime::Waking(DurableAlert::App))
        .await
        .expect("same declaration");
    assert_eq!(again.retirement(), retirement);
    let kept = running
        .client
        .live(refused_spec, Lifetime::Kept)
        .await
        .expect("kept");
    assert_eq!(kept.retirement(), None);
    assert_eq!(
        running.client.declarations().await.expect("listing"),
        vec![
            (
                OwnedAbove::NAME.to_owned(),
                serde_json::to_string(&SPEC).expect("key")
            ),
            (
                OwnedAbove::NAME.to_owned(),
                serde_json::to_string(&refused_spec).expect("key")
            ),
        ]
    );
    drop((first, refused, again, kept));
    running.close().await;
}

/// An RLS policy edit the durable engine refuses retires a `Waking` declaration, and its open handle reports why.
#[tokio::test]
async fn a_refusing_policy_edit_retires_the_waking_handle() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let served = served_owned(&fixture).await;
    let store = PgDurableStore::new(served.pool.clone(), served_major().get());
    let (grant, user, _refresh) = mint_tokens(&served.base, "berlin").await;
    let dir = tempfile::tempdir().expect("data dir");

    let running = Running::open(&served, dir.path(), &grant, &user).await;
    let mut handle = running
        .client
        .live(SPEC, Lifetime::Waking(DurableAlert::App))
        .await
        .expect("the declaration is stored");
    instances_until(&store, |stored| live(stored).is_some()).await;
    served
        .pool
        .get()
        .await
        .expect("admin connection")
        .batch_execute(
            "ALTER POLICY owned_p ON owned USING \
             (owner = NULLIF(current_setting('app.user_id', true), '')::uuid AND upper(body) <> 'SECRET'); \
             UPDATE public.connetto_policy_changes SET changed = NOT changed WHERE singleton;",
        )
        .await
        .expect("the policy edit commits");

    let retired = Some(Retirement::Retired(DurableCause::PoliciesChanged));
    let deadline = Instant::now() + BOUND;
    while handle.retirement() != retired {
        tokio::time::timeout_at(deadline, handle.changed())
            .await
            .unwrap_or_else(|_| panic!("the handle reports {:?}", handle.retirement()))
            .expect("the handle follows");
    }
    assert_eq!(
        running.client.declarations().await.expect("listed").len(),
        1,
        "a retired declaration stays listed until released"
    );
    running.close().await;
}
