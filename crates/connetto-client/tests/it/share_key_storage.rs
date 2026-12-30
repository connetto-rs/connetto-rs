//! R95 native acceptance for the share-key secret store.
//!
//! A durable held-credential build names its share-key store beside its
//! replica-key store. These proofs hold that the store's records survive a
//! restart, that builder and stored pairs form one set with expired grants
//! dropped, that a store refusal fails the build, that identities keep
//! separate records in one store, that the store's custody claim folds into
//! the build, and that a forget removes the record.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use connetto_client::share_keys::{ShareKeyFuture, ShareKeySet, ShareKeyStore, share_key_record};
use connetto_client::{
    ClientBuilder, ConnettoConnection, DataDir, Grant, NativeClientBuilder, REPLICA_PREFIX,
    SyncSchema, is_reserved_record, replica_db_name,
};
use connetto_core::SchemaBundle;
use connetto_core::auth::CapabilitySubject;
use connetto_core::custody::{Custody, NoGate};
use connetto_core::test_support::{FakeTransport, replica_key};
use connetto_core::traits::{RefreshFuture, RefreshTokenStore, ReplicaKeyStore};
use diesel::prelude::*;
use parking_lot::Mutex;

/// The grant the suite hands to a subject, distinct per use so one test
/// cannot pass on the subject alone.
fn grant(tag: &str) -> Grant {
    Grant::new(format!("share:{tag}"))
}

/// A grant whose payload claims an expiry long past, so the client's own
/// advisory check drops it while presenting nothing the server would refuse
/// anyway.
fn expired_grant() -> Grant {
    Grant::new("eyJhbGciOiJFZERTQSIsInR5cCI6IkpXVCJ9.eyJleHAiOjEwMDB9.notation-a-signature")
}

const SQLITE_DDL: &str = "CREATE TABLE notes (id INTEGER PRIMARY KEY, owner BLOB, link_namespace_id BLOB, link_id BLOB); \
         CREATE VIEW visible AS SELECT * FROM notes \
         WHERE owner = unhex(replace(current_app_user(), '-', '')) \
            OR (link_namespace_id, link_id) IN (SELECT unhex(replace(json_extract(held_link.value, '$.namespace_id'), '-', '')), unhex(replace(json_extract(held_link.value, '$.id'), '-', '')) FROM json_each(current_link_ids()) AS held_link);";

fn schema() -> SyncSchema {
    SyncSchema::new(
        SchemaBundle::new(
            "-- connetto:major 1",
            "",
            connetto_core::ReplicaCopy::new(
                SQLITE_DDL,
                Vec::<(String, String)>::new(),
                vec!["visible".to_owned()],
            ),
            None::<&str>,
        )
        .expect("the source declares major 1"),
    )
}

diesel::table! {
    /// The rows the view filters on the caller's subject set.
    notes (id) {
        /// Row identifier.
        id -> Integer,
        /// The subject the row belongs to.
        owner -> Nullable<rosetta_uuid::sql_types::Uuid>,
        link_namespace_id -> Nullable<rosetta_uuid::sql_types::Uuid>,
        link_id -> Nullable<rosetta_uuid::sql_types::Uuid>,
    }
}

diesel::table! {
    /// The policy view, readable only for the caller's own and shared rows.
    visible (id) {
        /// Row identifier.
        id -> Integer,
        /// The subject the row belongs to.
        owner -> Nullable<rosetta_uuid::sql_types::Uuid>,
        link_namespace_id -> Nullable<rosetta_uuid::sql_types::Uuid>,
        link_id -> Nullable<rosetta_uuid::sql_types::Uuid>,
    }
}

/// A refresh-token store that shares its records through every clone and
/// refuses every access while a refusal stands, so a test inspects the same
/// records the build reads and writes.
#[derive(Clone, Default)]
struct SharedStore {
    inner: Arc<Mutex<SharedStoreState>>,
    changed: Arc<tokio::sync::Notify>,
}

#[derive(Default)]
struct SharedStoreState {
    records: HashMap<String, String>,
    refusal: Option<&'static str>,
}

impl SharedStore {
    /// The raw record under `name`, if the store holds one.
    fn record(&self, name: &str) -> Option<String> {
        self.inner.lock().records.get(name).cloned()
    }

    /// Refuse every load and store with `reason`.
    fn set_refusal(&self, reason: &'static str) {
        self.inner.lock().refusal = Some(reason);
    }

    /// Lift the refusal.
    fn lift_refusal(&self) {
        self.inner.lock().refusal = None;
    }

    fn refused(state: &SharedStoreState) -> Option<String> {
        state.refusal.map(str::to_owned)
    }
}

impl RefreshTokenStore for SharedStore {
    type Error = connetto_client::ClientError;

    fn load<'a>(
        &'a self,
        account: &'a str,
    ) -> RefreshFuture<'a, Option<String>, connetto_client::ClientError> {
        Box::pin(async move {
            let state = self.inner.lock();
            match Self::refused(&state) {
                Some(reason) => Err(connetto_client::ClientError::Auth(reason)),
                None => Ok(state.records.get(account).cloned()),
            }
        })
    }

    fn store<'a>(
        &'a self,
        account: &'a str,
        token: &'a str,
    ) -> RefreshFuture<'a, (), connetto_client::ClientError> {
        Box::pin(async move {
            let mut state = self.inner.lock();
            if let Some(reason) = Self::refused(&state) {
                return Err(connetto_client::ClientError::Auth(reason));
            }
            state.records.insert(account.to_owned(), token.to_owned());
            self.changed.notify_one();
            Ok(())
        })
    }

    fn clear<'a>(
        &'a self,
        account: &'a str,
    ) -> RefreshFuture<'a, (), connetto_client::ClientError> {
        Box::pin(async move {
            let mut state = self.inner.lock();
            if let Some(reason) = Self::refused(&state) {
                return Err(connetto_client::ClientError::Auth(reason));
            }
            state.records.remove(account);
            Ok(())
        })
    }

    fn accounts(&self) -> RefreshFuture<'_, Vec<String>, connetto_client::ClientError> {
        Box::pin(std::future::ready(Ok(self
            .inner
            .lock()
            .records
            .keys()
            .filter(|name| !is_reserved_record(name))
            .cloned()
            .collect())))
    }

    /// No user-verified gate reaches the records, so the claim states it.
    fn protection(&self) -> Custody {
        Custody::Unverified(NoGate::Unsupported)
    }
}

/// A share-key store over the same shared records that claims `Ephemeral`
/// custody, the strongest weakness, so a test can see the claim fold into
/// the build.
#[derive(Clone, Default)]
struct EphemeralShareKeys(SharedStore);

impl ShareKeyStore for EphemeralShareKeys {
    type Error = connetto_client::ClientError;

    fn load<'a>(
        &'a self,
        record: &'a str,
    ) -> ShareKeyFuture<'a, Option<ShareKeySet>, connetto_client::ClientError> {
        ShareKeyStore::load(&self.0, record)
    }

    fn save<'a>(
        &'a self,
        record: &'a str,
        set: &'a ShareKeySet,
    ) -> ShareKeyFuture<'a, (), connetto_client::ClientError> {
        ShareKeyStore::save(&self.0, record, set)
    }

    fn clear<'a>(
        &'a self,
        record: &'a str,
    ) -> ShareKeyFuture<'a, (), connetto_client::ClientError> {
        ShareKeyStore::clear(&self.0, record)
    }

    fn protection(&self) -> Custody {
        Custody::Ephemeral
    }
}

/// The replica name a held credential for `user` takes.
fn replica_name(user: &str) -> String {
    replica_db_name(REPLICA_PREFIX, &connetto_test_harness::ids::user(user))
        .expect("a UUID identity serializes")
}

/// The seed every visibility test reads back, one row per subject.
fn seed(conn: &mut ConnettoConnection<FakeTransport>) {
    let first_link = connetto_core::test_support::share_link("a1");
    let second_link = connetto_core::test_support::share_link("s1");
    diesel::insert_into(notes::table)
        .values([
            (
                notes::id.eq(1),
                notes::link_namespace_id.eq(Some(first_link.namespace_id)),
                notes::link_id.eq(Some(first_link.id)),
            ),
            (
                notes::id.eq(2),
                notes::link_namespace_id.eq(Some(second_link.namespace_id)),
                notes::link_id.eq(Some(second_link.id)),
            ),
        ])
        .execute(conn.conn())
        .expect("seed the rows");
}

/// The ids the policy view shows the caller at its current subject set.
fn visible_ids(conn: &mut ConnettoConnection<FakeTransport>) -> Vec<i32> {
    visible::table
        .select(visible::id)
        .order(visible::id)
        .load(conn.conn())
        .expect("read the policy rows")
}

/// A durable driven build over a held credential, the replica key pre-seeded
/// under the credential's name and the share-key store named beside it.
async fn durable_build(
    user: &str,
    dir: &Path,
    keys: super::support::SharedKeys,
    share: SharedStore,
    builder_keys: Vec<(Grant, CapabilitySubject)>,
) -> Result<ConnettoConnection<FakeTransport>, connetto_client::ClientError> {
    let credential = super::support::held(user);
    ClientBuilder::new(
        schema(),
        super::support::Once::new(FakeTransport::accepting()),
    )
    .with_share_keys(builder_keys)
    .signed_in(credential)
    .durable(DataDir::new(dir.to_path_buf()), keys, share)
    .connect_driven()
    .await
}

/// Seed the replica key store with the suite's key under the credential's name.
async fn seeded_keys(user: &str) -> super::support::SharedKeys {
    let keys = super::support::SharedKeys::default();
    keys.store(&replica_name(user), &replica_key())
        .await
        .expect("seed the replica key");
    keys
}

/// The share-key record a build for `user` reads and writes.
fn share_record(user: &str) -> String {
    share_key_record(&replica_name(user))
}

/// Write `set` into the store's record for `user`, the way a prior run left it.
async fn stored_set(user: &str, share: &SharedStore, set: &ShareKeySet) {
    share
        .store(
            &share_record(user),
            &serde_json::to_string(set).expect("the set serializes"),
        )
        .await
        .expect("seed the stored set");
}

/// The set the store holds for `user`, decoded back through the wire shape.
fn held_set(user: &str, share: &SharedStore) -> Option<ShareKeySet> {
    let raw = share.record(&share_record(user))?;
    Some(serde_json::from_str(&raw).expect("the stored set deserializes"))
}

#[tokio::test]
async fn a_durable_restart_presents_the_stored_share_key() {
    let dir = tempfile::tempdir().expect("a directory");
    let keys = seeded_keys("alice").await;
    let share = SharedStore::default();

    {
        let mut conn = durable_build(
            "alice",
            dir.path(),
            keys.clone(),
            share.clone(),
            vec![(
                grant("first"),
                CapabilitySubject::new(connetto_core::test_support::share_link("a1")),
            )],
        )
        .await
        .expect("the build connects");
        seed(&mut conn);
        assert_eq!(visible_ids(&mut conn), vec![1]);
    }

    // The builder names no key on the restart, so the stored pair is the
    // whole set and the replica still shows what it held before.
    let mut conn = durable_build("alice", dir.path(), keys, share.clone(), Vec::new())
        .await
        .expect("the restart connects");
    assert_eq!(visible_ids(&mut conn), vec![1]);
    let held = held_set("alice", &share).expect("the build persisted the set");
    let expected = ShareKeySet::new(vec![(
        grant("first"),
        CapabilitySubject::new(connetto_core::test_support::share_link("a1")),
    )]);
    assert_eq!(held, expected, "the stored set is the builder's, unchanged");
}

#[tokio::test]
async fn a_server_dropped_link_stays_absent_after_a_durable_restart() {
    use connetto_core::messages::ControlMessage;
    use connetto_core::traits::IncomingFrame;
    let directory = tempfile::tempdir().unwrap();
    let keys = seeded_keys("alice").await;
    let store = SharedStore::default();
    let link = connetto_core::test_support::share_link("a1");
    let script = super::support::Script::default();
    script.say(super::support::handshake_ack());
    let mut connection = ClientBuilder::new(schema(), super::support::Once::new(script.clone()))
        .with_share_keys([(grant("revoked"), CapabilitySubject::new(link))])
        .signed_in(super::support::held("alice"))
        .durable(
            DataDir::new(directory.path().to_path_buf()),
            keys.clone(),
            store.clone(),
        )
        .connect_driven()
        .await
        .unwrap();
    script.say(IncomingFrame::Control(ControlMessage::ShareKeysDropped {
        links: vec![link],
    }));
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let connetto_client::ClientEvent::ShareKeysDropped { links } =
                connection.pump_one().await.unwrap()
            {
                assert_eq!(links, vec![link]);
                break;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(held_set("alice", &store), Some(ShareKeySet::new([])));
    drop(connection);
    let mut restarted = durable_build("alice", directory.path(), keys, store, Vec::new())
        .await
        .unwrap();
    assert_eq!(restarted.relay_identity().unwrap().link_ids, None);
}

#[tokio::test]
async fn runtime_additions_and_removals_survive_durable_restarts() {
    let dir = tempfile::tempdir().expect("a directory");
    let keys = seeded_keys("alice").await;
    let share = SharedStore::default();
    let subject = CapabilitySubject::new(connetto_core::test_support::share_link("a1"));
    let mut conn = durable_build("alice", dir.path(), keys.clone(), share.clone(), Vec::new())
        .await
        .expect("open the empty set");
    seed(&mut conn);
    assert_eq!(visible_ids(&mut conn), Vec::<i32>::new());
    conn.add_share_key(&grant("runtime"), &subject)
        .await
        .expect("add a share key");
    assert_eq!(visible_ids(&mut conn), vec![1]);
    drop(conn);

    let mut conn = durable_build("alice", dir.path(), keys.clone(), share.clone(), Vec::new())
        .await
        .expect("restart after the addition");
    assert_eq!(visible_ids(&mut conn), vec![1]);
    conn.remove_share_key(&subject)
        .await
        .expect("remove the stored key");
    assert_eq!(visible_ids(&mut conn), Vec::<i32>::new());
    drop(conn);

    let mut conn = durable_build("alice", dir.path(), keys, share.clone(), Vec::new())
        .await
        .expect("restart after the removal");
    assert_eq!(visible_ids(&mut conn), Vec::<i32>::new());
    assert_eq!(held_set("alice", &share), Some(ShareKeySet::new([])));
}

#[tokio::test]
async fn builder_and_stored_pairs_form_one_set() {
    let dir = tempfile::tempdir().expect("a directory");
    let keys = seeded_keys("alice").await;
    let share = SharedStore::default();
    stored_set(
        "alice",
        &share,
        &ShareKeySet::new(vec![(
            grant("stored"),
            CapabilitySubject::new(connetto_core::test_support::share_link("s1")),
        )]),
    )
    .await;

    let mut conn = durable_build(
        "alice",
        dir.path(),
        keys,
        share.clone(),
        vec![(
            grant("builder"),
            CapabilitySubject::new(connetto_core::test_support::share_link("a1")),
        )],
    )
    .await
    .expect("the build connects");
    seed(&mut conn);
    // The caller sees both the stored subject's row and the builder's.
    assert_eq!(visible_ids(&mut conn), vec![1, 2]);

    let held = held_set("alice", &share).expect("the build persisted the set");
    let expected = ShareKeySet::new(vec![
        (
            grant("builder"),
            CapabilitySubject::new(connetto_core::test_support::share_link("a1")),
        ),
        (
            grant("stored"),
            CapabilitySubject::new(connetto_core::test_support::share_link("s1")),
        ),
    ]);
    assert_eq!(
        held, expected,
        "the persisted set is the union, both pairs exactly as held"
    );
}

#[tokio::test]
async fn expired_grants_are_dropped_before_the_set_is_held() {
    let dir = tempfile::tempdir().expect("a directory");
    let keys = seeded_keys("alice").await;
    let share = SharedStore::default();
    stored_set(
        "alice",
        &share,
        &ShareKeySet::new(vec![
            (
                expired_grant(),
                CapabilitySubject::new(connetto_core::test_support::share_link("s1")),
            ),
            (
                grant("live"),
                CapabilitySubject::new(connetto_core::test_support::share_link("a1")),
            ),
        ]),
    )
    .await;

    // The stored expired pair is dropped, and the builder's expired pair is
    // never presented either.
    let mut conn = durable_build(
        "alice",
        dir.path(),
        keys,
        share.clone(),
        vec![(
            expired_grant(),
            CapabilitySubject::new(connetto_core::test_support::share_link("s1")),
        )],
    )
    .await
    .expect("the build connects");
    seed(&mut conn);
    assert_eq!(
        visible_ids(&mut conn),
        vec![1],
        "only the live grant's subject is visible"
    );

    let held = held_set("alice", &share).expect("the build persisted the set");
    let expected = ShareKeySet::new(vec![(
        grant("live"),
        CapabilitySubject::new(connetto_core::test_support::share_link("a1")),
    )]);
    assert_eq!(
        held, expected,
        "the persisted set drops the expired pairs and writes the rest back"
    );
}

#[tokio::test]
async fn a_store_refusal_fails_the_durable_build() {
    let dir = tempfile::tempdir().expect("a directory");
    let keys = seeded_keys("alice").await;
    let share = SharedStore::default();
    share.set_refusal("the secret store is unavailable");

    let result = durable_build("alice", dir.path(), keys.clone(), share.clone(), Vec::new()).await;
    match result {
        Err(connetto_client::ClientError::Auth(reason)) => {
            assert!(
                reason.contains("the secret store is unavailable"),
                "the store's refusal names the store: {reason}"
            );
        }
        Err(other) => panic!("unexpected build error {other}"),
        Ok(_) => panic!("a refusing store must fail construction"),
    }

    share.lift_refusal();
    durable_build("alice", dir.path(), keys, share, Vec::new())
        .await
        .expect("a healthy store builds again");
}

#[tokio::test]
async fn share_keys_are_isolated_per_identity() {
    let alice_dir = tempfile::tempdir().expect("a directory");
    let bob_dir = tempfile::tempdir().expect("a directory");
    let share = SharedStore::default();

    {
        let mut conn = durable_build(
            "alice",
            alice_dir.path(),
            seeded_keys("alice").await,
            share.clone(),
            vec![(
                grant("alice"),
                CapabilitySubject::new(connetto_core::test_support::share_link("a1")),
            )],
        )
        .await
        .expect("alice connects");
        seed(&mut conn);
        assert_eq!(visible_ids(&mut conn), vec![1]);
    }

    // Bob signs into the same store with no builder keys. Alice's pair must
    // not reach him, and his store holds no record of her subject.
    let mut conn = durable_build(
        "bob",
        bob_dir.path(),
        seeded_keys("bob").await,
        share.clone(),
        Vec::new(),
    )
    .await
    .expect("bob connects");
    seed(&mut conn);
    assert!(
        visible_ids(&mut conn).is_empty(),
        "bob sees none of alice's rows"
    );
    assert_eq!(
        held_set("alice", &share),
        Some(ShareKeySet::new([(
            grant("alice"),
            CapabilitySubject::new(connetto_core::test_support::share_link("a1")),
        )])),
    );
}

#[tokio::test]
async fn the_share_store_claim_folds_into_the_reported_custody() {
    let dir = tempfile::tempdir().expect("a directory");
    let credential = super::support::held("alice");
    let keys = super::support::SharedKeys::default();
    keys.store(credential.replica_name(), &replica_key())
        .await
        .expect("seed the replica key");

    let (client, pump) = ClientBuilder::new(
        schema(),
        super::support::Once::new(FakeTransport::accepting()),
    )
    .signed_in(credential)
    .durable(
        DataDir::new(dir.path().to_path_buf()),
        keys,
        EphemeralShareKeys::default(),
    )
    .connect_with_pump()
    .await
    .expect("the build connects");
    drop(pump);
    assert_eq!(
        client.custody(),
        Custody::Ephemeral,
        "the share store's weaker claim wins over the key store's"
    );
}

#[cfg(feature = "native-auth")]
#[tokio::test]
async fn forget_removes_the_share_key_record() {
    let dir = tempfile::tempdir().expect("a directory");
    let credential = super::support::held("alice");
    let keys = super::support::key_store(&credential).await;
    let share = SharedStore::default();
    stored_set(
        "alice",
        &share,
        &ShareKeySet::new(vec![(
            grant("first"),
            CapabilitySubject::new(connetto_core::test_support::share_link("a1")),
        )]),
    )
    .await;

    let client = NativeClientBuilder::new("ws://127.0.0.1:9/", schema())
        .signed_in(credential)
        .durable(dir.path().to_path_buf(), keys, share.clone())
        .connect()
        .await
        .expect("the build connects");
    client
        .forget_device(false)
        .await
        .expect("the device is forgotten");

    assert!(
        share.record(&share_record("alice")).is_none(),
        "the share key record goes with the forget"
    );
}

#[tokio::test]
async fn the_share_key_record_is_never_offered_as_an_account() {
    let share = connetto_client::MemoryRefreshStore::default();
    share
        .store("alice", "refresh-token")
        .await
        .expect("store an account");
    let record = share_record("alice");
    let set = ShareKeySet::new([(
        grant("first"),
        CapabilitySubject::new(connetto_core::test_support::share_link("a1")),
    )]);
    ShareKeyStore::save(&share, &record, &set)
        .await
        .expect("save share keys");
    assert_eq!(
        share.accounts().await.expect("list accounts"),
        vec!["alice"]
    );
}

#[tokio::test]
async fn a_locked_expiry_defers_its_secret_write_until_unlock() {
    use connetto_client::{ClientEvent, ConnettoClient};
    use std::time::{Duration, SystemTime};

    let dir = tempfile::tempdir().expect("replica directory");
    let keys = seeded_keys("alice").await;
    let share = SharedStore::default();
    let subject = CapabilitySubject::new(connetto_core::test_support::share_link("a1"));
    let authority =
        connetto_server::TokenAuthority::generate(&connetto_server::AuthConfig::default())
            .expect("token authority");
    let mut conn = durable_build("alice", dir.path(), keys, share.clone(), Vec::new())
        .await
        .expect("open durable replica");
    seed(&mut conn);
    conn.disconnect();
    let token = authority
        .mint_capability(*subject.key(), SystemTime::now(), Duration::from_secs(3))
        .expect("short-lived key");
    conn.add_share_key(&Grant::new(token), &subject)
        .await
        .expect("add the expiry key");
    let wait = conn.share_key_timer().expect("expiry timer").wait();
    let previous = share.record(&share_record("alice")).expect("stored key");
    let (client, pump) = ConnettoClient::with_pump(conn);
    let mut query: connetto_client::LiveQuery<i32> = client
        .live(VisibleIds, connetto_client::Lifetime::Element)
        .await
        .expect("watch policy rows");
    assert_eq!(query.rows(), vec![1]);
    let gate = Arc::new(super::share_keys::TestGate::default());
    let mut events = client.events();
    client.enable_gate(None, gate.clone()).await;
    share.set_refusal("locked secret store");
    let pump = tokio::spawn(pump);
    tokio::time::sleep(wait + Duration::from_millis(20)).await;
    assert_eq!(share.record(&share_record("alice")), Some(previous));

    share.lift_refusal();
    gate.approve();
    client.unlock().await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if matches!(
                events.recv().await.expect("gate event"),
                ClientEvent::Unlocked
            ) {
                break;
            }
        }
        loop {
            if held_set("alice", &share) == Some(ShareKeySet::new([])) {
                break;
            }
            share.changed.notified().await;
        }
        while !query.rows().is_empty() {
            query
                .changed()
                .await
                .expect("expiry becomes visible after unlock");
        }
    })
    .await
    .expect("unlock persists the expiry");
    tokio::time::timeout(Duration::from_secs(5), client.close())
        .await
        .expect("close");
    tokio::time::timeout(Duration::from_secs(5), pump)
        .await
        .expect("pump exits")
        .expect("no panic");
}

#[tokio::test]
async fn a_failed_removal_preserves_durable_keys_and_local_visibility() {
    let dir = tempfile::tempdir().expect("replica directory");
    let share = SharedStore::default();
    let keys = seeded_keys("alice").await;
    let subject = CapabilitySubject::new(connetto_core::test_support::share_link("a1"));
    let mut conn = durable_build(
        "alice",
        dir.path(),
        keys.clone(),
        share.clone(),
        vec![(grant("held"), subject.clone())],
    )
    .await
    .expect("open durable replica");
    seed(&mut conn);
    let held = held_set("alice", &share);
    share.set_refusal("removal refused");
    assert!(matches!(
        conn.remove_share_key(&subject).await,
        Err(connetto_client::ClientError::Auth(_))
    ));
    assert_eq!(visible_ids(&mut conn), vec![1]);
    assert_eq!(held_set("alice", &share), held);
    share.lift_refusal();
    drop(conn);
    let mut reopened = durable_build("alice", dir.path(), keys, share, Vec::new())
        .await
        .expect("reopen after refused removal");
    assert_eq!(visible_ids(&mut reopened), vec![1]);
}

#[tokio::test]
async fn an_expiry_save_failure_hides_rows_and_stops_connected_or_offline_pumps() {
    use connetto_client::{ClientEvent, ConnettoClient};
    use std::time::{Duration, SystemTime};

    for connected in [false, true] {
        let dir = tempfile::tempdir().expect("replica directory");
        let share = SharedStore::default();
        let subject = CapabilitySubject::new(connetto_core::test_support::share_link("a1"));
        let authority =
            connetto_server::TokenAuthority::generate(&connetto_server::AuthConfig::default())
                .expect("token authority");
        let mut conn = durable_build(
            "alice",
            dir.path(),
            seeded_keys("alice").await,
            share.clone(),
            Vec::new(),
        )
        .await
        .expect("open durable replica");
        seed(&mut conn);
        conn.disconnect();
        let token = authority
            .mint_capability(*subject.key(), SystemTime::now(), Duration::from_secs(5))
            .expect("short-lived key");
        conn.add_share_key(&Grant::new(token), &subject)
            .await
            .expect("add the expiry key");
        if connected {
            conn.attach(FakeTransport::accepting_but_silent())
                .await
                .expect("attach silent peer");
        }
        let held = held_set("alice", &share);
        let (client, pump) = ConnettoClient::with_pump(conn);
        let mut query: connetto_client::LiveQuery<i32> = client
            .live(VisibleIds, connetto_client::Lifetime::Element)
            .await
            .expect("watch policy rows");
        assert_eq!(query.rows(), vec![1]);
        let mut events = client.events();
        share.set_refusal("expiry persistence refused");
        let pump = tokio::spawn(pump);
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if let ClientEvent::Stopped { detail } = events.recv().await.expect("pump event") {
                    assert!(detail.contains("expiry persistence refused"));
                    break;
                }
            }
            assert_eq!(
                events.recv().await.expect("terminal event"),
                ClientEvent::Closed
            );
            pump.await.expect("pump exits without panic");
        })
        .await
        .expect("expiry failure stops the pump");
        assert_eq!(query.rows(), [] as [i32; 0]);
        assert!(matches!(
            query.changed().await,
            Err(connetto_client::ClientError::Stopped(_))
        ));
        assert_eq!(held_set("alice", &share), held);
        let local: connetto_client::LiveQuery<i32> = client
            .live(VisibleIds, connetto_client::Lifetime::Element)
            .await
            .expect("read after stop");
        assert_eq!(local.rows(), [] as [i32; 0]);
    }
}

#[tokio::test]
async fn an_expiry_save_failure_terminates_recovery_during_backoff_or_dial() {
    use connetto_client::{ClientEvent, ReconnectPolicy};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, SystemTime};

    for during_dial in [false, true] {
        let dir = tempfile::tempdir().expect("replica directory");
        let share = SharedStore::default();
        let subject = CapabilitySubject::new(connetto_core::test_support::share_link("a1"));
        let authority =
            connetto_server::TokenAuthority::generate(&connetto_server::AuthConfig::default())
                .expect("token authority");
        let attempts = Arc::new(AtomicUsize::new(0));
        let probe = Arc::clone(&attempts);
        let factory = move || {
            let first = probe.fetch_add(1, Ordering::Relaxed) == 0;
            async move {
                if first {
                    Err(super::support::Unreachable)
                } else {
                    core::future::pending::<Result<FakeTransport, super::support::Unreachable>>()
                        .await
                }
            }
        };
        let delay = if during_dial {
            Duration::from_millis(10)
        } else {
            Duration::from_secs(30)
        };
        let (running, pump) = ClientBuilder::new(schema(), factory)
            .with_reconnect(
                ReconnectPolicy::new()
                    .with_initial_backoff(delay)
                    .with_max_backoff(delay)
                    .with_jitter(false),
            )
            .with_sleeper(tokio::time::sleep)
            .signed_in(super::support::held("alice"))
            .durable(
                DataDir::new(dir.path().to_path_buf()),
                seeded_keys("alice").await,
                share.clone(),
            )
            .connect_with_pump()
            .await
            .expect("open offline replica");
        let client = running.client();
        client.with_conn(seed).await.expect("seed cached rows");
        // The key's five seconds start after setup, so a slow setup cannot
        // spend them before recovery runs.
        let token = authority
            .mint_capability(*subject.key(), SystemTime::now(), Duration::from_secs(5))
            .expect("short-lived key");
        client
            .add_share_key(&Grant::new(token), &subject)
            .await
            .expect("hold the short-lived key");
        let query: connetto_client::LiveQuery<i32> = client
            .live(VisibleIds, connetto_client::Lifetime::Element)
            .await
            .expect("watch policy rows");
        assert_eq!(query.rows(), vec![1]);
        let mut events = client.events();
        share.set_refusal("recovery expiry refused");
        let pump = tokio::spawn(pump);
        tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                if let ClientEvent::Stopped { detail } = events.recv().await.expect("pump event") {
                    assert!(detail.contains("recovery expiry refused"));
                    break;
                }
            }
            assert_eq!(
                events.recv().await.expect("terminal event"),
                ClientEvent::Closed
            );
            pump.await.expect("recovery exits without panic");
        })
        .await
        .expect("expiry failure stops recovery");
        assert_eq!(
            attempts.load(Ordering::Relaxed),
            if during_dial { 2 } else { 1 }
        );
        let local: connetto_client::LiveQuery<i32> = client
            .live(VisibleIds, connetto_client::Lifetime::Element)
            .await
            .expect("read after recovery stops");
        assert_eq!(local.rows(), [] as [i32; 0]);
    }
}

#[tokio::test]
async fn an_unlocked_expiry_persists_the_reduced_set_before_restart() {
    use std::time::{Duration, SystemTime};

    let dir = tempfile::tempdir().expect("replica directory");
    let keys = seeded_keys("alice").await;
    let share = SharedStore::default();
    let subject = CapabilitySubject::new(connetto_core::test_support::share_link("a1"));
    let authority =
        connetto_server::TokenAuthority::generate(&connetto_server::AuthConfig::default())
            .expect("token authority");
    let mut conn = durable_build("alice", dir.path(), keys.clone(), share.clone(), Vec::new())
        .await
        .expect("open durable replica");
    seed(&mut conn);
    let token = authority
        .mint_capability(*subject.key(), SystemTime::now(), Duration::from_secs(3))
        .expect("short-lived key");
    conn.add_share_key(&Grant::new(token), &subject)
        .await
        .expect("add the expiry key");
    assert_eq!(visible_ids(&mut conn), vec![1]);
    let wait = conn.share_key_timer().expect("expiry timer").wait();
    tokio::time::sleep(wait + Duration::from_millis(20)).await;
    assert!(conn.process_share_keys(true).await.expect("persist expiry"));
    assert_eq!(held_set("alice", &share), Some(ShareKeySet::new([])));
    assert_eq!(visible_ids(&mut conn), Vec::<i32>::new());
    drop(conn);
    let mut reopened = durable_build("alice", dir.path(), keys, share, Vec::new())
        .await
        .expect("reopen expired set");
    assert_eq!(visible_ids(&mut reopened), Vec::<i32>::new());
}

super::support::live_spec!(
    VisibleIds,
    i32,
    connetto_client::LiveQuery<i32>,
    visible::table.select(visible::id).order(visible::id)
);
