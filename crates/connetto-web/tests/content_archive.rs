//! Browser content survives archive transfer and uploads from the replacement worker.

use core::convert::Infallible;
use core::future::{Future, ready};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use connetto_client::live::ConnettoClient;
use connetto_client::reconnect::ReconnectPolicy;
use connetto_client::{
    ClientBuilder, ConnettoConnection, ExportScope, FirstThen, Grant, HeldCredential,
    ImportChoices, SyncSchema,
};
use connetto_core::Cursor;
use connetto_core::messages::{
    BulkMessage, ContentTicketGrant, ControlMessage, HandshakeAck, SubscriptionSpec, WriterGrant,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_file_client::{BrowserHttp, BrowserStore, ContentArchive};
use connetto_file_core::{FileId, MimeClass};
use connetto_web::relay::HubReconnect;
use connetto_web::workers::{
    DB_ALIVE_LOCK, request_export, request_import, serve_export_requests, serve_import_requests,
};
use connetto_web::{
    BrowserContentClient, BrowserResolved, RelayHub, attach_browser_content, locks,
};
use diesel::prelude::*;
use futures_channel::mpsc;
use futures_util::StreamExt;
use futures_util::future::{Either, select};
use js_sys::{Array, Uint8Array};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::spawn_local;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::{DedicatedWorkerGlobalScope, FileReaderSync};

#[expect(
    dead_code,
    reason = "shared transfer events are consumed by the courier audit browser suite"
)]
#[path = "content_archive/support.rs"]
mod support;

use support::{
    fetch_bytes, install_blocked_content_transport, install_content_transport, timeout_ms, until,
};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

/// The major line the test schema source declares.
const SOURCE: &str = "-- connetto:major 1";

const DDL: &str = "CREATE TABLE photos (id INTEGER PRIMARY KEY, content_id BLOB NOT NULL)";
const TEST_LOCK: &str = "connetto-content-archive-test";
/// Distinct bytes per test, because a relay a finished test left running keeps
/// driving its own outbox against whatever `fetch` the current test installed.
const PHOTO: &[u8] = b"a photograph written offline and restored onto a replacement browser worker";
const RELAY_PHOTO: &[u8] = b"a photograph a relay import hands to the worker outbox with no tab";
const CONCURRENT_PHOTO: &[u8] = b"a photograph uploading while the hub answers a local request";

diesel::table! {
    /// Photo rows restored with the pending content.
    photos (id) {
        /// Row identity.
        id -> Integer,
        /// Content identity.
        content_id -> Binary,
    }
}

struct TicketTransport {
    incoming: mpsc::UnboundedReceiver<IncomingFrame>,
    answers: mpsc::UnboundedSender<IncomingFrame>,
    completed_subscribes: Rc<Cell<u32>>,
    stall_subscribe: bool,
    mutation_sent: Rc<Cell<bool>>,
}

/// The relay worker's writer and the restore target's, distinct as two profiles' numbers are.
const RELAY_WRITER: u64 = 1;
const TARGET_WRITER: u64 = 2;

impl TicketTransport {
    fn hanging(completed_subscribes: Rc<Cell<u32>>) -> Self {
        Self {
            completed_subscribes,
            stall_subscribe: true,
            ..Self::counted(Rc::new(Cell::new(0)), RELAY_WRITER)
        }
    }

    fn new() -> Self {
        Self::counted(Rc::new(Cell::new(0)), TARGET_WRITER)
    }

    fn counted(completed_subscribes: Rc<Cell<u32>>, writer: u64) -> Self {
        let (answers, incoming) = mpsc::unbounded();
        answers
            .unbounded_send(IncomingFrame::Control(ControlMessage::HandshakeAck(
                HandshakeAck {
                    connection_id: "browser-content".to_owned(),
                    session_token: "browser-content".to_owned(),
                    resume_token: "browser-content".to_owned(),
                    current_cursor: Cursor::new(Vec::new()),
                    schema_version: None,
                    sunset_at_secs: None,
                    courier: false,
                    push: false,
                    durable: false,
                    initial_credits: 64,
                    writer: Some(WriterGrant {
                        number: writer,
                        frontier: 0,
                    }),
                },
            )))
            .expect("queue handshake");
        Self {
            incoming,
            answers,
            completed_subscribes,
            stall_subscribe: false,
            mutation_sent: Rc::new(Cell::new(false)),
        }
    }
}

impl Transport for TicketTransport {
    type Error = Infallible;

    fn send_control(
        &mut self,
        message: ControlMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> {
        let subscribe = matches!(&message, ControlMessage::Subscribe(_));
        let stall = self.stall_subscribe && subscribe;
        if stall {
            self.stall_subscribe = false;
        }
        let completed_subscribes = Rc::clone(&self.completed_subscribes);
        let mutation_sent = Rc::clone(&self.mutation_sent);
        if let ControlMessage::ContentTicketRequest(request) = message {
            assert!(
                mutation_sent.get(),
                "restored mutations must precede the content ticket"
            );
            let file_id = FileId::from_bytes(request.file_id);
            self.answers
                .unbounded_send(IncomingFrame::Control(ControlMessage::ContentTicketGrant(
                    ContentTicketGrant {
                        request_id: request.request_id,
                        url: format!(
                            "https://content.invalid/files/{file_id}/intent?t=browser-ticket"
                        ),
                    },
                )))
                .expect("queue content grant");
        }
        async move {
            if stall {
                core::future::pending().await
            } else {
                if subscribe {
                    completed_subscribes.set(completed_subscribes.get() + 1);
                }
                Ok(())
            }
        }
    }

    fn send_bulk(&mut self, message: BulkMessage) -> impl Future<Output = Result<(), Self::Error>> {
        if matches!(message, BulkMessage::MutationPatch(_)) {
            self.mutation_sent.set(true);
        }
        ready(Ok(()))
    }

    async fn recv(&mut self) -> Result<Option<IncomingFrame>, Self::Error> {
        Ok(self.incoming.next().await)
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> {
        ready(Ok(()))
    }
}

/// The client schema over [`DDL`].
fn schema() -> SyncSchema {
    SyncSchema::new(
        SchemaBundle::new(
            SOURCE,
            "",
            connetto_core::ReplicaCopy::new(
                DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            None::<&str>,
        )
        .expect("the source declares major 1"),
    )
}

/// A dialer handing out `transport` once and nothing after.
fn once<T: Transport + 'static>(
    transport: T,
) -> FirstThen<impl FnMut() -> core::future::Ready<Result<T, &'static str>>> {
    FirstThen::new(transport, || core::future::ready(Err("spent")))
}

/// A dialer that never reaches a server.
fn never<T: Transport + 'static>() -> impl FnMut() -> core::future::Ready<Result<T, &'static str>> {
    || core::future::ready(Err("offline"))
}

/// The signed-in build every case opens, dialing through `dialer`.
fn build<F: connetto_client::TransportFactory<Transport = TicketTransport> + 'static>(
    dialer: F,
) -> connetto_client::CoreSignedIn<TicketTransport> {
    ClientBuilder::new(schema(), dialer).signed_in(
        HeldCredential::new(
            Grant::new(format!("user:{}", user("browser"))),
            &user("browser"),
        )
        .expect("a string identity serializes"),
    )
}

fn offline_client() -> ConnettoClient<TicketTransport> {
    let connection = build(never()).open_driven().expect("open offline replica");
    let (client, pump) = ConnettoClient::with_pump(connection);
    spawn_local(pump);
    client
}

async fn connected_client() -> ConnettoClient<TicketTransport> {
    let connection = build(once(TicketTransport::new()))
        .connect_driven()
        .await
        .expect("connect replacement replica");
    let (client, pump) = ConnettoClient::with_pump(connection);
    spawn_local(pump);
    client
}

#[wasm_bindgen_test]
async fn an_offline_photo_restores_displays_locally_and_uploads() {
    let serial = locks::hold_lock(TEST_LOCK).await;
    let (source_archive, file_id) = stage_source(PHOTO).await;
    let archive = relay_round_trip(&source_archive).await;
    let replacement = restore_target(&archive).await;

    let resolved = replacement
        .resolve(file_id)
        .await
        .expect("resolve restored photo");
    let BrowserResolved::Local { url, .. } =
        BrowserResolved::from_resolved(resolved, "image/jpeg").expect("create display URL")
    else {
        panic!("restored photo must display from local bytes");
    };
    assert_eq!(
        fetch_bytes(url.as_str()).await.expect("fetch object URL"),
        PHOTO
    );

    let uploaded = Rc::new(RefCell::new(Vec::new()));
    let transport = install_content_transport(&uploaded);
    assert_eq!(
        replacement
            .flush_outbox()
            .await
            .expect("upload restored photo"),
        1
    );
    drop(transport);
    assert_eq!(uploads_of(&uploaded, PHOTO), 1);
    serial.release();
}

/// A relay import uploads restored content without a tab-owned client.
#[wasm_bindgen_test]
async fn a_relay_import_drives_the_worker_outbox() {
    let serial = locks::hold_lock(TEST_LOCK).await;
    let (archive, _) = stage_source(RELAY_PHOTO).await;
    let worker = build(never()).open_driven().expect("open relay replica");
    let scope = js_sys::global()
        .dyn_into::<DedicatedWorkerGlobalScope>()
        .expect("dedicated worker");
    let store = BrowserStore::install(&scope, "r68-archive-uploader")
        .await
        .expect("install content store");
    let (hub, _, _) = start_recovering_relay(worker, ContentArchive::new(store, [3; 32]));
    let uploaded = Rc::new(RefCell::new(Vec::new()));
    let transport = install_content_transport(&uploaded);
    let blob = archive_to_blob(&archive);
    hub.import_local_data(blob).await.expect("relay import");
    assert!(
        until(async || uploads_of(&uploaded, RELAY_PHOTO) > 0).await,
        "the relay import must upload the restored photo"
    );
    drop(transport);
    assert_eq!(uploads_of(&uploaded, RELAY_PHOTO), 1);
    serial.release();
}

#[wasm_bindgen_test]
async fn hub_requests_are_served_while_a_content_upload_is_in_flight() {
    let serial = locks::hold_lock(TEST_LOCK).await;
    let (archive, _) = stage_source(CONCURRENT_PHOTO).await;
    let worker = build(never()).open_driven().expect("open relay replica");
    let scope = js_sys::global()
        .dyn_into::<DedicatedWorkerGlobalScope>()
        .expect("dedicated worker");
    let store = BrowserStore::install(&scope, "r68-concurrent-uploader")
        .await
        .expect("install content store");
    let (hub, _, _) = start_recovering_relay(worker, ContentArchive::new(store, [4; 32]));
    let uploaded = Rc::new(RefCell::new(Vec::new()));
    let transfer = install_blocked_content_transport(&uploaded);
    let blob = archive_to_blob(&archive);
    hub.import_local_data(blob).await.expect("relay import");
    assert!(
        until(async || transfer.started.get()).await,
        "the content transfer must start"
    );

    let answer = select(Box::pin(hub.unsynced()), Box::pin(timeout_ms(1_000))).await;
    transfer.release();
    let pending = match answer {
        Either::Left((answer, _)) => answer.expect("pending-work reply"),
        Either::Right(_) => panic!("the hub did not service local work during content transfer"),
    };
    assert_eq!(pending.content_files, 1);
    assert!(
        until(async || uploads_of(&uploaded, CONCURRENT_PHOTO) > 0).await,
        "the released transfer must reach the server"
    );
    assert_eq!(uploads_of(&uploaded, CONCURRENT_PHOTO), 1);
    assert!(
        until(async || {
            hub.unsynced()
                .await
                .expect("pending-work reply")
                .content_files
                == 0
        })
        .await,
        "the content outbox must drain once the upload lands"
    );
    serial.release();
}

async fn stage_source(photo: &'static [u8]) -> (Vec<u8>, FileId) {
    let source = attach_browser_content(
        offline_client(),
        "r68-archive-source",
        [1; 32],
        BrowserHttp::new(),
    )
    .await
    .expect("attach source content");
    let (file_id, ()) = source
        .stage(photo, MimeClass::Jpeg, |connection, file_id| {
            diesel::insert_into(photos::table)
                .values((
                    photos::id.eq(1),
                    photos::content_id.eq(file_id.as_bytes().to_vec()),
                ))
                .execute(connection)
                .map(|_| ())
        })
        .await
        .expect("stage offline photo");
    let archive = source
        .export_local_data(ExportScope::Unsynced, Vec::new())
        .await
        .expect("export through content policy");
    (archive, file_id)
}

/// How many of the recorded uploads carried `photo`.
fn uploads_of(uploaded: &RefCell<Vec<Vec<u8>>>, photo: &[u8]) -> usize {
    uploaded
        .borrow()
        .iter()
        .filter(|body| body.as_slice() == photo)
        .count()
}

async fn relay_round_trip(archive: &[u8]) -> Vec<u8> {
    let mut worker = build(never()).open_driven().expect("open relay replica");
    worker
        .subscribe_spec("stalled", SubscriptionSpec::new("SELECT * FROM photos"))
        .await
        .expect("declare offline subscription");
    let scope = js_sys::global()
        .dyn_into::<DedicatedWorkerGlobalScope>()
        .expect("dedicated worker");
    let store = BrowserStore::install(&scope, "r68-archive-relay")
        .await
        .expect("install content store");
    let content = ContentArchive::new(store, [3; 32]);
    let (hub, completed_subscribes, attempts) = start_recovering_relay(worker, content);
    serve_export_requests(hub.clone()).expect("export service");
    serve_import_requests(hub).expect("import service");
    let _alive = locks::hold_lock(DB_ALIVE_LOCK).await;
    let blob = archive_to_blob(archive);
    let (_, collisions) = request_import(blob).await.expect("relay import");
    assert_eq!(collisions, 0);
    wait_for_reconnect(&completed_subscribes).await;
    assert_eq!(
        attempts.get(),
        1,
        "local archive work must not discard a transport that completed its handshake"
    );
    let export_blob = request_export(ExportScope::Unsynced)
        .await
        .expect("relay export");
    // Read the Blob to bytes so restore_target can call prepare_local_data_import.
    let reader = FileReaderSync::new().expect("FileReaderSync in dedicated worker");
    let buffer = reader
        .read_as_array_buffer(&export_blob)
        .expect("read export blob");
    Uint8Array::new(&buffer).to_vec()
}

/// Build a `Blob` from a byte slice so it can be posted across `postMessage`.
fn archive_to_blob(bytes: &[u8]) -> web_sys::Blob {
    let arr = Uint8Array::from(bytes);
    web_sys::Blob::new_with_u8_array_sequence(&Array::of1(&arr)).expect("blob from archive bytes")
}

fn start_recovering_relay(
    worker: ConnettoConnection<TicketTransport>,
    content: ContentArchive<BrowserStore>,
) -> (RelayHub, Rc<Cell<u32>>, Rc<Cell<u32>>) {
    let attempts = Rc::new(Cell::new(0));
    let completed_subscribes = Rc::new(Cell::new(0));
    let reconnect = HubReconnect {
        factory: {
            let attempts = Rc::clone(&attempts);
            let completed_subscribes = Rc::clone(&completed_subscribes);
            move || {
                let attempt = attempts.get();
                attempts.set(attempt + 1);
                let transport = if attempt == 0 {
                    TicketTransport::hanging(Rc::clone(&completed_subscribes))
                } else {
                    TicketTransport::counted(Rc::clone(&completed_subscribes), RELAY_WRITER)
                };
                ready(Ok::<_, Infallible>(transport))
            }
        },
        sleeper: |_| ready(()),
        policy: ReconnectPolicy::new().with_max_attempts(Some(1)),
        upstream: Vec::new(),
    };
    let (hub, pump, _notices) = RelayHub::with_reconnect_and_content(
        worker,
        ":memory:",
        reconnect,
        content,
        BrowserHttp::new(),
    )
    .expect("content relay");
    spawn_local(async move {
        pump.await.expect("content relay pump");
    });
    (hub, completed_subscribes, attempts)
}

async fn wait_for_reconnect(completed_subscribes: &Cell<u32>) {
    assert!(
        until(async || completed_subscribes.get() == 1).await,
        "the replacement transport completes one subscription replay"
    );
}

async fn restore_target(archive: &[u8]) -> Rc<BrowserContentClient<TicketTransport>> {
    let replacement = Rc::new(
        attach_browser_content(
            connected_client().await,
            "r68-archive-replacement",
            [2; 32],
            BrowserHttp::new(),
        )
        .await
        .expect("attach replacement content"),
    );
    let mut plan = replacement
        .prepare_local_data_import(std::io::Cursor::new(archive))
        .await
        .expect("prepare content archive");
    assert_eq!(plan.replica_plan().collisions().len(), 0);
    replacement
        .apply_local_data_import(&mut plan, &ImportChoices::keeping_the_file())
        .await
        .expect("apply content archive");
    replacement
}

fn user(name: &str) -> rosetta_uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes()).into()
}
