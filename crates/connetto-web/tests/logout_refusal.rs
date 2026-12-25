//! The logout guard, against work that is genuinely stuck offline.
//!
//! The other logout coverage runs against a live stack, where the replica is always
//! caught up, so the refusal never fires and a forced delete forces past nothing.
//! This suite arranges the opposite: a replica holding a mutation that cannot be
//! uploaded, which is what a user who wrote something on a train and then pressed
//! "delete my data" actually has.
//!
//! Offline is `FakeTransport`, which answers the handshake and acknowledges nothing
//! after it, so an uploaded mutation is never retired. No server of any kind runs
//! here, and none is needed: the guard is consulted before the revoke, so the
//! refusal path never reaches the network.
//!
//! Runs in a dedicated worker for the OPFS sahpool VFS, and drives a real
//! [`ConnettoConnection`] behind a real [`RelayHub`], because the count the guard
//! reads comes out of the hub's pump and nowhere else.

#![cfg(all(target_family = "wasm", target_os = "unknown"))]

use core::cell::Cell;
use core::convert::Infallible;
use core::future::ready;
use std::rc::Rc;

use connetto_client::reconnect::ReconnectPolicy;
use connetto_client::{
    ClientBuilder, ClientError, ConnettoConnection, ContentPlace, Custody, FirstThen, Gate,
    HeldCredential, Located, ReplicaKey, ReplicaPlace, SyncSchema, UnsyncedWrite,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::test_support::{FakeTransport, replica_key};
use connetto_core::traits::ReplicaKeyStore;
use connetto_core::{BulkMessage, ControlMessage, IncomingFrame, Transport};
use connetto_file_client::{BrowserHttp, BrowserStore, ContentArchive};
use connetto_file_core::{EncryptingStore, MimeClass, process_file};
use connetto_web::RelayHub;
use connetto_web::auth::{
    AuthError, BuilderKeyStore, IdbKeyStore, LogoutOutcome, PendingWork, forget_retired_content,
    request_logout, request_unsynced,
};
use connetto_web::relay::HubReconnect;
use connetto_web::storage::{PendingWipe, ReplicaStorage, take_pending_wipes};
use connetto_web::workers::{LogoutConfig, serve_logout_requests};
use diesel::prelude::*;
use diesel::sql_types::{BigInt, Binary};
use tokio::sync::Notify;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// The major line the test schema source declares.
const SOURCE: &str = "-- connetto:major 1";

const SQLITE_DDL: &str = "CREATE TABLE items (id INTEGER PRIMARY KEY, label TEXT)";

/// Distinct from the other suites' names so one OPFS pool holds them all.
const REPLICA: &str = "e43-refusal.sqlite";
/// Never opened for a credential in this suite, because the refusal comes first.
const AUTH_DB: &str = "e43-refusal-auth.sqlite";

diesel::table! {
    /// Test table for replica contents
    items (id) {
        /// Item identifier, the primary key
        id -> Integer,
        /// Optional item label
        label -> Nullable<Text>,
    }
}

/// The client schema over [`SQLITE_DDL`].
fn schema() -> SyncSchema {
    SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                SQLITE_DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            None::<&str>,
        )
        .expect("the source declares major 1"),
    )
}

/// The replica at exactly `url`, fresh or already there as the test says.
struct At {
    url: String,
    exists: bool,
}

impl ReplicaPlace for At {
    fn locate(&self, name: &str) -> Result<Located, ClientError> {
        Ok(Located::new(
            name,
            self.url.clone(),
            self.exists,
            ContentPlace::InMemory,
        ))
    }
}

/// A key store holding one key for every record.
struct Holding(ReplicaKey);

impl ReplicaKeyStore for Holding {
    type Error = ClientError;

    fn load(&self, _name: &str) -> impl Future<Output = Result<Option<ReplicaKey>, ClientError>> {
        core::future::ready(Ok(Some(self.0.clone())))
    }

    fn store(
        &self,
        _name: &str,
        _key: &ReplicaKey,
    ) -> impl Future<Output = Result<(), ClientError>> {
        core::future::ready(Ok(()))
    }

    fn clear(&self, _name: &str) -> impl Future<Output = Result<(), ClientError>> {
        core::future::ready(Ok(()))
    }

    fn protection(&self) -> Custody {
        Custody::Ephemeral
    }
}

/// A dialer handing out `transport` once and nothing after.
fn once<T: Transport + 'static>(
    transport: T,
) -> FirstThen<impl FnMut() -> core::future::Ready<Result<T, &'static str>>> {
    FirstThen::new(transport, || core::future::ready(Err("spent")))
}

/// The share keys' store a durable build passes beside the fixture replica
/// keys, over the real `IndexedDB` key store the worker uses.
async fn share_store() -> BuilderKeyStore {
    BuilderKeyStore::new(Rc::new(
        IdbKeyStore::open().await.expect("open the key store"),
    ))
}

struct CountingTransport {
    inner: FakeTransport,
    ticket_requests: Rc<Cell<u32>>,
    ticket_sent: Rc<Notify>,
}

impl CountingTransport {
    fn new(ticket_requests: Rc<Cell<u32>>, ticket_sent: Rc<Notify>) -> Self {
        Self {
            inner: FakeTransport::accepting_but_silent(),
            ticket_requests,
            ticket_sent,
        }
    }
}

impl Transport for CountingTransport {
    type Error = <FakeTransport as Transport>::Error;

    async fn send_control(&mut self, message: ControlMessage) -> Result<(), Self::Error> {
        if matches!(&message, ControlMessage::ContentTicketRequest(_)) {
            self.ticket_requests
                .set(self.ticket_requests.get().saturating_add(1));
            self.ticket_sent.notify_one();
        }
        self.inner.send_control(message).await
    }

    async fn send_bulk(&mut self, message: BulkMessage) -> Result<(), Self::Error> {
        self.inner.send_bulk(message).await
    }

    async fn recv(&mut self) -> Result<Option<IncomingFrame>, Self::Error> {
        self.inner.recv().await
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        self.inner.close().await
    }
}

async fn stage_pending_content<T: Transport>(
    worker: &mut ConnettoConnection<T>,
) -> ContentArchive<BrowserStore> {
    let store = BrowserStore::ephemeral();
    let root_key = [0x71; 32];
    let encrypted = EncryptingStore::new(store.clone(), &root_key);
    let manifest = process_file(b"stranded photo", MimeClass::Generic, &encrypted)
        .await
        .expect("stage content bytes");
    let [chunk] = manifest.chunks() else {
        panic!("the small fixture must produce one chunk");
    };
    let content = ContentArchive::new(store, root_key);
    content.install(worker).expect("install content tables");
    diesel::sql_query(
        "INSERT INTO _connetto_content_chunks (file_id, ordinal, hash, len) VALUES (?, 0, ?, ?)",
    )
    .bind::<Binary, _>(manifest.file_id().as_bytes().to_vec())
    .bind::<Binary, _>(chunk.hash.as_bytes().to_vec())
    .bind::<BigInt, _>(i64::try_from(chunk.len).expect("fixture length"))
    .execute(worker.conn())
    .expect("record content manifest");
    diesel::sql_query("INSERT INTO _connetto_content_outbox (file_id) VALUES (?)")
        .bind::<Binary, _>(manifest.file_id().as_bytes().to_vec())
        .execute(worker.conn())
        .expect("queue content");
    content
}
async fn stranded_worker(
    storage: &ReplicaStorage,
    ticket_requests: Rc<Cell<u32>>,
    ticket_sent: Rc<Notify>,
) -> (
    ConnettoConnection<CountingTransport>,
    ContentArchive<BrowserStore>,
    Vec<UnsyncedWrite>,
) {
    let url = storage.db_url(REPLICA);
    let mut worker = ClientBuilder::new(
        schema(),
        once(CountingTransport::new(ticket_requests, ticket_sent)),
    )
    .signed_in(
        HeldCredential::new(
            connetto_client::Grant::new(format!("user:{}", user("tester"))),
            &user("tester"),
        )
        .expect("a string identity serializes"),
    )
    .durable(
        At { url, exists: false },
        Holding(replica_key()),
        share_store().await,
    )
    .with_gate(Gate::off())
    .connect_driven()
    .await
    .expect("connect over an upstream that never acknowledges");
    diesel::insert_into(items::table)
        .values((items::id.eq(1), items::label.eq("written on a train")))
        .execute(worker.conn())
        .expect("write locally");
    worker.push().await.expect("upload the captured mutation");
    let stranded = worker.unsynced();
    assert!(!stranded.is_empty(), "the mutation must remain queued");
    let content = stage_pending_content(&mut worker).await;
    (worker, content, stranded)
}

/// A delete is refused while a write is stranded offline, and forcing it through
/// destroys the replica anyway.
#[wasm_bindgen_test]
async fn a_delete_is_refused_while_a_write_is_stranded_and_force_overrides_it() {
    let storage = ReplicaStorage::install().await.expect("install storage");
    storage
        .delete_db(REPLICA)
        .expect("clear an earlier replica");
    storage
        .delete_db(AUTH_DB)
        .expect("clear an earlier auth db");
    take_pending_wipes().await.expect("drain any earlier wipes");

    // Strand a write: the insert is captured, the push uploads it, and the fake
    // upstream never acknowledges it, so its seq stays queued for good.
    let ticket_requests = Rc::new(Cell::new(0));
    let ticket_sent = Rc::new(Notify::new());
    let (worker, content, stranded) = stranded_worker(
        &storage,
        Rc::clone(&ticket_requests),
        Rc::clone(&ticket_sent),
    )
    .await;

    let hub = start_content_hub(worker, content, &ticket_requests, &ticket_sent);
    serve_logout_requests(
        LogoutConfig {
            auth_base_url: "http://127.0.0.1:1".to_owned(),
            login_base_url: None,
            provider: "unused".to_owned(),
            redirect_uri: "http://127.0.0.1:1/unused".to_owned(),
            auth_db_name: AUTH_DB.to_owned(),
            replica_db_name: REPLICA.to_owned(),
            replica_db_prefix: "connetto".to_owned(),
            key_store: Rc::new(IdbKeyStore::open().await.expect("open the key store")),
            content_namespace: Some("content-wipe-namespace".to_owned()),
            content_namespace_seed: None,
            account: None,
        },
        hub.clone(),
    )
    .expect("install the logout service");
    ticket_sent.notified().await;

    let pending = PendingWork {
        unsynced: stranded,
        content_files: 1,
        held_files: 0,
        retired_files: Vec::new(),
    };
    assert_eq!(
        request_unsynced().await.expect("the worker answers"),
        pending,
        "the query reports both queues"
    );

    // The acknowledgement protocol answers the caller that asked: an identity
    // this build cannot read is refused with a reason rather than left to wait.
    assert!(matches!(
        forget_retired_content(vec!["not-a-file-identity".to_owned()]).await,
        Err(AuthError::Store(_))
    ));
    forget_retired_content(Vec::new())
        .await
        .expect("an acknowledgement of nothing is still answered");

    // The delete is refused, and refused without destroying anything, so the write
    // can still be uploaded once the network returns.
    assert_eq!(
        request_logout(true, false)
            .await
            .expect("the worker answers"),
        LogoutOutcome::Refused {
            pending: pending.clone()
        },
        "a delete that would lose queued work is refused"
    );
    assert_eq!(
        ticket_requests.get(),
        1,
        "local requests resume the pending ticket instead of minting another"
    );
    assert!(
        take_pending_wipes().await.expect("drain").is_empty(),
        "the refusal marks nothing for deletion"
    );

    // Forcing is the user saying they understand. Now it goes through, and the
    // replica is marked for destruction at the next startup.
    assert_eq!(
        request_logout(true, true)
            .await
            .expect("the worker answers"),
        LogoutOutcome::Deleted,
        "force destroys the replica despite the queued work"
    );
    assert_eq!(
        take_pending_wipes().await.expect("drain"),
        vec![PendingWipe::new(
            REPLICA,
            Some("content-wipe-namespace".to_owned())
        )],
        "the forced delete names both stores"
    );
}

/// Starts a content-aware hub over `worker`, whose reconnects count their
/// ticket requests the same way the stranded worker's transport does.
fn start_content_hub(
    worker: ConnettoConnection<CountingTransport>,
    content: ContentArchive<BrowserStore>,
    ticket_requests: &Rc<Cell<u32>>,
    ticket_sent: &Rc<Notify>,
) -> RelayHub {
    let reconnect_tickets = Rc::clone(ticket_requests);
    let reconnect_signal = Rc::clone(ticket_sent);
    let reconnect = HubReconnect {
        factory: move || {
            ready(Ok::<_, Infallible>(CountingTransport::new(
                Rc::clone(&reconnect_tickets),
                Rc::clone(&reconnect_signal),
            )))
        },
        sleeper: |_| ready(()),
        policy: ReconnectPolicy::default(),
        upstream: Vec::new(),
    };
    let (hub, pump, _notices) = RelayHub::with_reconnect_and_content(
        worker,
        ":memory:",
        reconnect,
        content,
        BrowserHttp::new(),
    )
    .expect("hub meta");
    wasm_bindgen_futures::spawn_local(async move {
        Box::pin(pump).await.expect("hub pump");
    });
    hub
}

fn user(name: &str) -> rosetta_uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes()).into()
}
