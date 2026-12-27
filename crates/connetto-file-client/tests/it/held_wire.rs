//! The held-content ticket walk against the raw connection a relay drives
//! (R31): a request whose drain wire dies settles as abandoned and reissues
//! on the redial, an interruption with the wire still up keeps the request,
//! and the in-flight answer settles the wait that sent it.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use core::time::Duration;

use connetto_client::{
    ClientBuilder, ClientError, ClientEvent, ConnettoClient, ConnettoConnection, Gate, Grant,
    HeldCredential, MemoryRefreshStore, SyncSchema,
};
use connetto_core::messages::{
    ContentTicketGrant, ContentVerb, ControlMessage, HandshakeAck, HeldWork, RateLimited,
    ReplaceShareKeys, ShareKeysReplaced,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{Cursor, LoopbackTransport, MAJOR_DIRECTIVE, Major, SchemaVersion, loopback};
use connetto_file_client::{
    ContentArchive, ContentClient, ContentError, ContentEvent, ContentFlush, ContentFlushStart,
    ContentFlushState, ContentHttp, ContentUpload, FsStore, HttpFailure, HttpReply, content_hooks,
};
use connetto_file_core::{FileId, MimeClass};
use tempfile::{TempDir, tempdir};
use tokio::sync::{mpsc, oneshot};

use crate::support::{At, FixedKey, ROOT_KEY, RecordingHttp};

const DDL: &str = "CREATE TABLE photos (id INTEGER PRIMARY KEY, \
                   content_id BLOB NOT NULL, content_state TEXT)";

const GRANT_URL: &str = "https://files.test/files/ab/intent?t=TOKEN";

/// A cancel that never fires, so a walk waits only on the wire.
#[derive(Clone, Copy)]
struct Never;

impl Future for Never {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        Poll::Pending
    }
}

/// The bytes the test file holds.
const BYTES: &[u8] = b"held";

fn schema(major: u32) -> SyncSchema {
    SyncSchema::new(
        SchemaBundle::new(
            format!("{MAJOR_DIRECTIVE} {major}\n-- {DDL}"),
            "",
            connetto_core::ReplicaCopy::new(
                DDL,
                Vec::<(String, String)>::new(),
                Vec::<String>::new(),
            ),
            None::<&str>,
        )
        .expect("the source declares its major"),
    )
}

fn one() -> Major {
    Major::new(1).expect("one is a major")
}

/// What one scripted drain server does once its held ticket request arrives.
enum DrainScript {
    /// Hang up, so the request's answer can no longer come.
    HangUp,
    /// Hold the wire open until told to drop it.
    Hold { kill: oneshot::Receiver<()> },
    /// Send the grant when told, then hold until told to drop.
    Answer {
        kill: oneshot::Receiver<()>,
        grant: oneshot::Receiver<()>,
    },
}

/// A scripted server for the drain wire of a major 1 replica. It acks the
/// handshake with the held major's hash and no writer, records every ticket
/// request on `seen`, and then plays its script.
fn drain_server(
    version: SchemaVersion,
    script: DrainScript,
    seen: mpsc::UnboundedSender<String>,
) -> LoopbackTransport {
    let (client_end, mut server_end) = loopback();
    tokio::spawn(async move {
        let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_)))) =
            server_end.recv().await
        else {
            return;
        };
        let _ = server_end
            .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                connection_id: "old".to_owned(),
                session_token: "old".to_owned(),
                resume_token: "old".to_owned(),
                current_cursor: Cursor::new(Vec::new()),
                schema_version: Some(version),
                sunset_at_secs: None,
                courier: false,
                push: false,
                durable: false,
                initial_credits: 64,
                writer: None,
            }))
            .await;
        // The server exists to answer one ticket request.
        let Ok(Some(IncomingFrame::Control(ControlMessage::ContentTicketRequest(request)))) =
            server_end.recv().await
        else {
            return;
        };
        let request_id = request.request_id;
        let _ = seen.send(request_id.clone());
        match script {
            DrainScript::HangUp => {
                let _ = server_end.close().await;
            }
            DrainScript::Hold { kill } => {
                let _ = kill.await;
            }
            DrainScript::Answer { kill, grant } => {
                let _ = grant.await;
                let _ = server_end
                    .send_control(ControlMessage::ContentTicketGrant(ContentTicketGrant {
                        request_id,
                        url: GRANT_URL.to_owned(),
                    }))
                    .await;
                let _ = kill.await;
            }
        }
    });
    client_end
}

/// The one request a scripted drain server recorded, if it has any.
fn recorded(rx: &mut mpsc::UnboundedReceiver<String>) -> Option<String> {
    rx.try_recv().ok()
}

/// A replica at major 1 with one staged file and no transport, closed so a
/// reopen at major 2 holds it. Returns the replica directory and the file.
async fn held_file_offline() -> (TempDir, FileId) {
    let (dir, files) = held_files_offline(&[BYTES]).await;
    (dir, files[0])
}

/// Stages each file before a major-changing reopen.
async fn held_files_offline(files: &[&[u8]]) -> (TempDir, Vec<FileId>) {
    let dir = tempdir().expect("temp dir");
    let credential = HeldCredential::new(
        Grant::new("user:a86364c9-602b-594c-ab4e-7def2fb4ccb0"),
        &connetto_test_harness::ids::user("tester"),
    )
    .expect("a user identity");
    let (_client, content) = {
        let conn = ClientBuilder::new(schema(1), || async {
            Err::<LoopbackTransport, _>("no server")
        })
        .signed_in(credential)
        .durable(
            At(dir.path().join("replica.sqlite")),
            FixedKey,
            MemoryRefreshStore::default(),
        )
        .with_gate(Gate::off())
        .open_driven()
        .await
        .expect("open offline");
        let (client, pump) = ConnettoClient::with_pump(conn);
        tokio::spawn(pump);
        let content = ContentClient::attach(
            client.clone(),
            FsStore::new(dir.path().join("chunks")),
            ROOT_KEY,
            RecordingHttp::default(),
        )
        .await
        .expect("attach content");
        (client, content)
    };
    let mut staged = Vec::new();
    for bytes in files {
        let (file_id, ()) = content
            .stage(*bytes, MimeClass::Jpeg, |_, _| Ok(()))
            .await
            .expect("stage the file with no row");
        staged.push(file_id);
    }
    (dir, staged)
}

/// Reopens the replica at major 2, so the rebuild holds the staged file.
async fn reopen_held(dir: &TempDir) -> ConnettoConnection<LoopbackTransport> {
    let credential = HeldCredential::new(
        Grant::new("user:a86364c9-602b-594c-ab4e-7def2fb4ccb0"),
        &connetto_test_harness::ids::user("tester"),
    )
    .expect("a user identity");
    ClientBuilder::new(schema(2), || async {
        Err::<LoopbackTransport, _>("no server")
    })
    .with_content_hooks(content_hooks())
    .signed_in(credential)
    .durable(
        At(dir.path().join("replica.sqlite")),
        FixedKey,
        MemoryRefreshStore::default(),
    )
    .with_gate(Gate::off())
    .open_driven()
    .await
    .expect("rebuild holds the file")
}

/// One walk of the held drain over `conn`, the shape a relay hub drives.
async fn begin<C: Future<Output = ()>>(
    archive: &ContentArchive<FsStore>,
    conn: &mut ConnettoConnection<LoopbackTransport>,
    state: &mut ContentFlushState,
    cancel: C,
) -> (
    Result<ContentFlushStart<FsStore>, ContentError>,
    Vec<ClientEvent>,
) {
    archive
        .begin_held_flush_next_or(conn, state, one(), cancel)
        .await
}

/// Transfers and finishes one granted held upload, returning the flush.
async fn finish_upload(
    archive: &ContentArchive<FsStore>,
    conn: &mut ConnettoConnection<LoopbackTransport>,
    upload: &ContentUpload<FsStore>,
) -> ContentFlush {
    let http = RecordingHttp::new([(200, br#"{"needed":[]}"#.to_vec()), (200, Vec::new())]);
    upload.transfer(&http).await.expect("the transfer");
    archive
        .finish_held_upload(conn, upload, one(), Ok(()))
        .await
        .expect("the bookkeeping")
}

/// A wire that dies under an in-flight held ticket settles the walk as
/// abandoned, defers the file, and the walk on the redial reissues a fresh
/// request that grants and uploads.
#[tokio::test]
async fn a_wire_lost_under_an_in_flight_held_ticket_reissues_on_the_redial() {
    let (dir, _file_id) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let archive = ContentArchive::new(FsStore::new(dir.path().join("chunks")), ROOT_KEY);
    assert!(
        archive
            .held_files_pending(&mut conn, one())
            .expect("read the held rows"),
        "the rebuild held the file"
    );

    let first = schema(1);
    let (seen1_tx, mut seen1) = mpsc::unbounded_channel::<String>();
    let timer = conn.drain_timer().expect("the held batch owes a dial");
    conn.attach_drain(
        timer,
        drain_server(first.version(), DrainScript::HangUp, seen1_tx),
    )
    .await
    .expect("attach the drain");
    assert_eq!(
        conn.held_files_ready(),
        Some(one()),
        "the wire is up and the major holds no writes"
    );

    let mut state = ContentFlushState::default();
    let (start, observed) = begin(&archive, &mut conn, &mut state, Never).await;
    assert!(
        matches!(
            start,
            Ok(ContentFlushStart::Complete(ContentFlush::Deferred))
        ),
        "the lost wire settles the walk as a deferral"
    );
    assert!(
        observed.iter().any(|event| {
            matches!(event, ClientEvent::Held(HeldWork::WireLost { major }) if *major == one())
        }),
        "the walk observes that its wire is gone"
    );
    assert!(!state.is_waiting(), "the settled wait frees the slot");

    let (seen2_tx, mut seen2) = mpsc::unbounded_channel::<String>();
    let redial = conn.drain_timer().expect("the drop owes a redial");
    conn.attach_drain(
        redial,
        drain_server(
            first.version(),
            DrainScript::Answer {
                kill: oneshot::channel::<()>().1,
                grant: oneshot::channel::<()>().1,
            },
            seen2_tx,
        ),
    )
    .await
    .expect("attach the redial");

    let (start, _observed) = begin(&archive, &mut conn, &mut state, Never).await;
    let upload = match start.expect("the reissued walk grants") {
        ContentFlushStart::Upload(upload) => upload,
        ContentFlushStart::Complete(flush) => panic!("the reissued walk uploads, not {flush:?}"),
    };
    let first_request = recorded(&mut seen1).expect("the first wire saw the request");
    let fresh = recorded(&mut seen2).expect("the redial saw one request");
    assert_ne!(first_request, fresh, "the reissue carries a fresh id");
    finish_upload(&archive, &mut conn, &upload).await;
    assert!(
        !archive
            .held_files_pending(&mut conn, one())
            .expect("read the held rows"),
        "the uploaded file leaves the held rows"
    );
}

/// An interruption with the wire still up keeps the request, and the walk on
/// the redial recognizes the changed dial and reissues before it waits.
#[tokio::test]
async fn an_interrupted_held_ticket_reissues_on_the_redial() {
    let (dir, _file_id) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let archive = ContentArchive::new(FsStore::new(dir.path().join("chunks")), ROOT_KEY);

    let first = schema(1);
    let (seen1_tx, mut seen1) = mpsc::unbounded_channel::<String>();
    let (kill1_tx, kill1_rx) = oneshot::channel();
    let timer = conn.drain_timer().expect("the held batch owes a dial");
    conn.attach_drain(
        timer,
        drain_server(
            first.version(),
            DrainScript::Hold { kill: kill1_rx },
            seen1_tx,
        ),
    )
    .await
    .expect("attach the drain");

    let mut state = ContentFlushState::default();
    let (start, _observed) = begin(&archive, &mut conn, &mut state, async {}).await;
    assert!(
        matches!(
            start,
            Ok(ContentFlushStart::Complete(ContentFlush::Interrupted))
        ),
        "the interruption keeps the file queued and unprogressed"
    );
    assert!(state.is_waiting(), "the request still awaits its answer");
    let first_request = tokio::time::timeout(std::time::Duration::from_secs(5), seen1.recv())
        .await
        .expect("the request reached the wire")
        .expect("one request recorded");

    kill1_tx.send(()).expect("the server drops the wire");
    let dropped = tokio::time::timeout(std::time::Duration::from_secs(5), conn.pump_one())
        .await
        .expect("the pump settles within the bound")
        .expect("a pump step");
    assert!(
        matches!(dropped, ClientEvent::Held(HeldWork::WireLost { major }) if major == one()),
        "the dropped wire reports its held work"
    );

    let (seen2_tx, mut seen2) = mpsc::unbounded_channel::<String>();
    let redial = conn.drain_timer().expect("the drop owes a redial");
    conn.attach_drain(
        redial,
        drain_server(
            first.version(),
            DrainScript::Answer {
                kill: oneshot::channel::<()>().1,
                grant: oneshot::channel::<()>().1,
            },
            seen2_tx,
        ),
    )
    .await
    .expect("attach the redial");

    let (start, _observed) = begin(&archive, &mut conn, &mut state, Never).await;
    let upload = match start.expect("the reissued walk grants") {
        ContentFlushStart::Upload(upload) => upload,
        ContentFlushStart::Complete(flush) => panic!("the reissued walk uploads, not {flush:?}"),
    };
    let fresh = tokio::time::timeout(std::time::Duration::from_secs(5), seen2.recv())
        .await
        .expect("the redial saw one request")
        .expect("one request recorded");
    assert_ne!(
        first_request, fresh,
        "the changed dial reissued before the wait"
    );
    finish_upload(&archive, &mut conn, &upload).await;
}

/// An interruption with the wire still up keeps the request, and the answer
/// that arrives on that same wire settles the next walk without a reissue.
#[tokio::test]
async fn an_interrupted_held_ticket_its_answer_settles_the_next_walk() {
    let (dir, _file_id) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let archive = ContentArchive::new(FsStore::new(dir.path().join("chunks")), ROOT_KEY);

    let first = schema(1);
    let (seen1_tx, mut seen1) = mpsc::unbounded_channel::<String>();
    let (kill1_tx, kill1_rx) = oneshot::channel();
    let (grant1_tx, grant1_rx) = oneshot::channel();
    let timer = conn.drain_timer().expect("the held batch owes a dial");
    conn.attach_drain(
        timer,
        drain_server(
            first.version(),
            DrainScript::Answer {
                kill: kill1_rx,
                grant: grant1_rx,
            },
            seen1_tx,
        ),
    )
    .await
    .expect("attach the drain");

    let mut state = ContentFlushState::default();
    let (start, _observed) = begin(&archive, &mut conn, &mut state, async {}).await;
    assert!(
        matches!(
            start,
            Ok(ContentFlushStart::Complete(ContentFlush::Interrupted))
        ),
        "the interruption keeps the file queued and unprogressed"
    );
    assert!(state.is_waiting(), "the request still awaits its answer");
    let _recorded_request = tokio::time::timeout(std::time::Duration::from_secs(5), seen1.recv())
        .await
        .expect("the request reached the wire")
        .expect("one request recorded");

    grant1_tx
        .send(())
        .expect("the server answers on the same wire");
    let (start, _observed) = begin(&archive, &mut conn, &mut state, Never).await;
    let upload = match start.expect("the kept walk grants") {
        ContentFlushStart::Upload(upload) => upload,
        ContentFlushStart::Complete(flush) => panic!("the kept walk uploads, not {flush:?}"),
    };
    assert_eq!(
        recorded(&mut seen1),
        None,
        "the next walk did not reissue the request"
    );
    let _ = kill1_tx;
    finish_upload(&archive, &mut conn, &upload).await;
}

async fn control(server: &mut LoopbackTransport) -> ControlMessage {
    match tokio::time::timeout(Duration::from_secs(5), server.recv())
        .await
        .expect("the correlated request arrives within its bound")
        .expect("receive the request")
    {
        Some(IncomingFrame::Control(message)) => message,
        _ => panic!("expected a control request"),
    }
}

async fn attach_held(conn: &mut ConnettoConnection<LoopbackTransport>) -> LoopbackTransport {
    let (transport, mut server) = loopback();
    let timer = conn.drain_timer().expect("the held batch owes a dial");
    let answer = async {
        assert!(matches!(
            control(&mut server).await,
            ControlMessage::Handshake(_)
        ));
        server
            .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                connection_id: "held-key-fence".to_owned(),
                session_token: "held-key-fence".to_owned(),
                resume_token: "held-key-fence".to_owned(),
                current_cursor: Cursor::new(Vec::new()),
                schema_version: Some(schema(1).version()),
                sunset_at_secs: None,
                courier: false,
                push: false,
                durable: false,
                initial_credits: 64,
                writer: None,
            }))
            .await
            .expect("acknowledge the held handshake");
    };
    let (attached, ()) = tokio::join!(conn.attach_drain(timer, transport), answer);
    attached.expect("attach the held drain");
    server
}

async fn replacement(server: &mut LoopbackTransport) -> ReplaceShareKeys {
    match control(server).await {
        ControlMessage::ReplaceShareKeys(request) => request,
        _ => panic!("expected the held share-key replacement"),
    }
}

async fn accept_keys(
    conn: &mut ConnettoConnection<LoopbackTransport>,
    server: &mut LoopbackTransport,
    request_id: String,
) {
    server
        .send_control(ControlMessage::ShareKeysReplaced(ShareKeysReplaced {
            request_id,
        }))
        .await
        .expect("answer the correlated replacement");
    conn.pump_one_or(tokio::time::sleep(Duration::from_secs(5)))
        .await
        .expect("process the replacement answer");
}

/// Grants the held file's ticket on `server` while one walk asks for it, and
/// returns the upload the walk starts.
async fn granted_upload(
    archive: &ContentArchive<FsStore>,
    conn: &mut ConnettoConnection<LoopbackTransport>,
    server: &mut LoopbackTransport,
) -> ContentUpload<FsStore> {
    let mut state = ContentFlushState::default();
    let ((start, _), ()) = tokio::join!(
        begin(
            archive,
            conn,
            &mut state,
            tokio::time::sleep(Duration::from_secs(5))
        ),
        grant_ticket(server),
    );
    let ContentFlushStart::Upload(upload) = start.expect("the authorized file gets a ticket")
    else {
        panic!("the authorized file must upload");
    };
    upload
}

/// Grants the next held ticket request `server` receives.
async fn grant_ticket(server: &mut LoopbackTransport) {
    let ControlMessage::ContentTicketRequest(request) = control(server).await else {
        panic!("expected the held file's ticket request");
    };
    server
        .send_control(ControlMessage::ContentTicketGrant(ContentTicketGrant {
            request_id: request.request_id,
            url: GRANT_URL.to_owned(),
        }))
        .await
        .expect("grant the correlated file ticket");
}

async fn upload_authorized_file(
    dir: &TempDir,
    conn: &mut ConnettoConnection<LoopbackTransport>,
    server: &mut LoopbackTransport,
) {
    let archive = ContentArchive::new(FsStore::new(dir.path().join("chunks")), ROOT_KEY);
    let upload = granted_upload(&archive, conn, server).await;
    assert_eq!(
        finish_upload(&archive, conn, &upload).await,
        ContentFlush::Progressed
    );
    assert!(!conn.held_files_pending().expect("read the held files"));
    assert_eq!(conn.draining_major(), None);
}

/// A held upload the file server refuses for good loses the file. Its rows
/// go, the loss is reported, and the batch closes with nothing left to walk.
#[tokio::test]
async fn a_held_upload_the_file_server_refuses_loses_the_file() {
    let (dir, _file_id) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let archive = ContentArchive::new(FsStore::new(dir.path().join("chunks")), ROOT_KEY);
    let mut server = attach_held(&mut conn).await;
    let upload = granted_upload(&archive, &mut conn, &mut server).await;
    let refused = upload
        .transfer(&RecordingHttp::new([(422, Vec::new())]))
        .await
        .expect_err("the file server refuses the upload");
    assert_eq!(
        archive
            .finish_held_upload(&mut conn, &upload, one(), Err(refused))
            .await
            .expect("the bookkeeping"),
        ContentFlush::Progressed,
        "the refused file settles the walk"
    );
    assert!(!conn.held_files_pending().expect("read the held files"));
    let mut events = Vec::new();
    while let Some(event) = conn
        .pump_one_or(core::future::ready(()))
        .await
        .expect("a pump step")
    {
        if !matches!(event, ClientEvent::SyncStatus(_)) {
            events.push(event);
        }
    }
    assert_eq!(
        events,
        [
            ClientEvent::Held(HeldWork::Lost {
                major: one(),
                writes: Vec::new(),
                files: 1,
            }),
            ClientEvent::Held(HeldWork::Drained { major: one() }),
        ]
    );
    assert_eq!(conn.draining_major(), None);
    let mut state = ContentFlushState::default();
    let (start, _observed) = begin(&archive, &mut conn, &mut state, Never).await;
    assert!(
        matches!(start, Ok(ContentFlushStart::Complete(ContentFlush::Empty))),
        "nothing is left to walk"
    );
}

/// A protocol failure on the drain wire while a held ticket waits defers the
/// file and frees the waiting slot, so the next walk asks again.
#[tokio::test]
async fn a_protocol_failure_under_a_held_ticket_defers_the_file() {
    let (dir, _file_id) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let archive = ContentArchive::new(FsStore::new(dir.path().join("chunks")), ROOT_KEY);
    let mut server = attach_held(&mut conn).await;
    let mut state = ContentFlushState::default();
    let violate = async {
        let ControlMessage::ContentTicketRequest(_) = control(&mut server).await else {
            panic!("expected the held file's ticket request");
        };
        server
            .send_control(ControlMessage::ShareKeysReplaced(ShareKeysReplaced {
                request_id: "never-asked".to_owned(),
            }))
            .await
            .expect("answer a replacement nobody asked for");
    };
    let ((start, _observed), ()) = tokio::join!(
        begin(
            &archive,
            &mut conn,
            &mut state,
            tokio::time::sleep(Duration::from_secs(5))
        ),
        violate,
    );
    assert!(
        matches!(
            start,
            Ok(ContentFlushStart::Complete(ContentFlush::Deferred))
        ),
        "the failed wait keeps the file for a later walk"
    );
    assert!(!state.is_waiting(), "the failed wait frees the slot");
    assert!(conn.held_files_pending().expect("read the held files"));
}

/// A held file whose chunk list is gone cannot upload, so it is lost rather
/// than holding its batch open for ever.
#[tokio::test]
async fn a_held_file_without_its_manifest_is_lost() {
    use diesel::connection::SimpleConnection as _;

    let (dir, _file_id) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let archive = ContentArchive::new(FsStore::new(dir.path().join("chunks")), ROOT_KEY);
    let _server = attach_held(&mut conn).await;
    conn.conn()
        .batch_execute("DELETE FROM _connetto_held_content_chunks")
        .expect("drop the held chunk list");
    let mut state = ContentFlushState::default();
    let (start, _observed) = begin(&archive, &mut conn, &mut state, Never).await;
    assert!(
        matches!(
            start,
            Ok(ContentFlushStart::Complete(ContentFlush::Progressed))
        ),
        "the file settles as lost"
    );
    assert!(!conn.held_files_pending().expect("read the held files"));
    assert_eq!(conn.draining_major(), None, "the batch closes");
}

/// The native content driver forgets a held file the file server refuses
/// for good, and says so.
#[tokio::test]
async fn the_content_driver_reports_a_refused_held_file() {
    let (dir, file_id) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let mut server = attach_held(&mut conn).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    let content = ContentClient::attach(
        client.clone(),
        FsStore::new(dir.path().join("chunks")),
        ROOT_KEY,
        RecordingHttp::new([(422, Vec::new())]),
    )
    .await
    .expect("attach content");
    let mut events = content.events();
    let refused = async {
        grant_ticket(&mut server).await;
        loop {
            if let Ok(ContentEvent::UploadRefused { file_id, .. }) = events.recv().await {
                break file_id;
            }
        }
    };
    let refused_file = tokio::select! {
        () = content.drive_outbox(|_| core::future::ready(())) => panic!("the driver ended"),
        refused_file = refused => refused_file,
        () = tokio::time::sleep(Duration::from_secs(10)) => panic!("the refusal never surfaced"),
    };
    assert_eq!(refused_file, file_id);
    assert!(
        !client
            .held_files_pending()
            .await
            .expect("read the held files"),
        "the refused file leaves the held rows"
    );
}

#[tokio::test]
async fn a_key_change_holds_tickets_until_the_drain_accepts_its_current_keys() {
    let (dir, file_id) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let subject =
        connetto_core::auth::CapabilitySubject::new(connetto_core::test_support::share_link("a"));
    conn.add_share_key(&Grant::new("grant-a"), &subject)
        .await
        .expect("add the initial share key");
    let mut server = attach_held(&mut conn).await;
    let dial = conn.drain_dial_generation();
    assert_eq!(conn.held_files_ready(), Some(one()));
    conn.remove_share_key(&subject)
        .await
        .expect("remove the initial share key");
    assert_eq!(conn.held_files_ready(), None);
    assert!(matches!(
        conn.request_held_ticket(
            "blocked-ticket".to_owned(),
            *file_id.as_bytes(),
            ContentVerb::Write { declared_len: 4 }
        )
        .await,
        Err(ClientError::ShareKeysPending),
    ));
    let archive = ContentArchive::new(FsStore::new(dir.path().join("chunks")), ROOT_KEY);
    let mut state = ContentFlushState::default();
    let (start, _) = begin(&archive, &mut conn, &mut state, async {}).await;
    assert!(matches!(
        start,
        Ok(ContentFlushStart::Complete(ContentFlush::Deferred))
    ));
    assert!(!state.is_waiting());
    assert!(
        conn.held_files_pending()
            .expect("the deferred file remains held")
    );
    conn.pump_one_or(async {})
        .await
        .expect("send the replacement");
    let first = replacement(&mut server).await;
    conn.add_share_key(&Grant::new("grant-b"), &subject)
        .await
        .expect("advance the desired key generation");
    server
        .send_control(ControlMessage::ShareKeysReplaced(ShareKeysReplaced {
            request_id: "foreign-key-request".to_owned(),
        }))
        .await
        .expect("send an unrelated answer");
    assert!(matches!(
        conn.pump_one_or(tokio::time::sleep(Duration::from_secs(5)))
            .await,
        Err(ClientError::Protocol(_)),
    ));
    assert_eq!(conn.held_files_ready(), None);
    accept_keys(&mut conn, &mut server, first.request_id).await;
    assert_eq!(conn.held_files_ready(), None);
    let latest = replacement(&mut server).await;
    assert!(matches!(
        conn.request_held_ticket(
            "still-blocked".to_owned(),
            *file_id.as_bytes(),
            ContentVerb::Write { declared_len: 4 }
        )
        .await,
        Err(ClientError::ShareKeysPending),
    ));
    accept_keys(&mut conn, &mut server, latest.request_id).await;
    assert_eq!(conn.held_files_ready(), Some(one()));
    assert_eq!(conn.drain_dial_generation(), dial);
    assert_eq!(conn.drain_timer(), None);
    upload_authorized_file(&dir, &mut conn, &mut server).await;
}

#[tokio::test]
async fn a_throttled_drain_replacement_waits_for_its_floor_and_uses_the_latest_keys() {
    let (dir, _) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let mut server = attach_held(&mut conn).await;
    let subject =
        connetto_core::auth::CapabilitySubject::new(connetto_core::test_support::share_link("a"));
    conn.add_share_key(&Grant::new("grant-a"), &subject)
        .await
        .expect("add a key");
    conn.pump_one_or(async {})
        .await
        .expect("send the replacement");
    let first = replacement(&mut server).await;
    server
        .send_control(ControlMessage::RateLimited(RateLimited {
            related_to: Some(first.request_id),
            retry_after_ms: 30_000,
        }))
        .await
        .expect("defer the correlated replacement");
    conn.pump_one_or(tokio::time::sleep(Duration::from_secs(5)))
        .await
        .expect("process the retry floor");
    conn.remove_share_key(&subject)
        .await
        .expect("remove the deferred key");
    conn.pump_one_or(async {})
        .await
        .expect("honor the retry floor");
    assert_eq!(conn.held_files_ready(), None);
    assert!(
        tokio::time::timeout(Duration::from_millis(25), server.recv())
            .await
            .is_err()
    );
    tokio::time::sleep(
        conn.share_key_timer()
            .expect("the retry floor wakes the pump")
            .wait(),
    )
    .await;
    conn.pump_one_or(async {})
        .await
        .expect("retry the latest set");
    let latest = replacement(&mut server).await;
    assert_eq!(latest.keys, [] as [Grant; 0]);
    accept_keys(&mut conn, &mut server, latest.request_id).await;
    assert_eq!(conn.held_files_ready(), Some(one()));
    assert_eq!(conn.drain_timer(), None);
    upload_authorized_file(&dir, &mut conn, &mut server).await;
}

#[tokio::test]
async fn an_unanswered_drain_replacement_recovers_without_losing_its_file() {
    let (dir, file_id) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let mut server = attach_held(&mut conn).await;
    let subject =
        connetto_core::auth::CapabilitySubject::new(connetto_core::test_support::share_link("a"));
    conn.add_share_key(&Grant::new("grant-a"), &subject)
        .await
        .expect("add a key");
    conn.pump_one_or(async {})
        .await
        .expect("send the replacement");
    let _unanswered = replacement(&mut server).await;
    tokio::time::sleep(
        conn.share_key_timer()
            .expect("the answer has a deadline")
            .wait(),
    )
    .await;
    let event = conn
        .pump_one_or(async {})
        .await
        .expect("expire the unanswered request");
    assert!(
        matches!(event, Some(ClientEvent::Held(HeldWork::WireLost { major })) if major == one())
    );
    assert!(conn.held_files_pending().expect("keep the held file"));
    assert!(matches!(
        conn.request_held_ticket(
            "disconnected-ticket".to_owned(),
            *file_id.as_bytes(),
            ContentVerb::Write { declared_len: 4 }
        )
        .await,
        Err(ClientError::NotConnected),
    ));
    let mut recovered = attach_held(&mut conn).await;
    assert_eq!(conn.held_files_ready(), Some(one()));
    upload_authorized_file(&dir, &mut conn, &mut recovered).await;
}

fn expiring_grant(expires: u64) -> Grant {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let payload = format!(r#"{{"exp":{expires}}}"#);
    let body: String = payload
        .as_bytes()
        .chunks(3)
        .flat_map(|chunk| {
            let word = (u32::from(chunk[0]) << 16)
                | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
                | u32::from(chunk.get(2).copied().unwrap_or(0));
            (0..(chunk.len() * 8).div_ceil(6))
                .map(move |index| char::from(ALPHABET[((word >> (18 - index * 6)) & 63) as usize]))
        })
        .collect();
    Grant::new(format!("h.{body}.s"))
}

#[tokio::test]
async fn a_held_file_waits_for_the_drain_to_remove_an_expired_key() {
    let (dir, file_id) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the wall clock")
        .as_secs()
        + 5;
    let subject =
        connetto_core::auth::CapabilitySubject::new(connetto_core::test_support::share_link("a"));
    conn.add_share_key(&expiring_grant(expires), &subject)
        .await
        .expect("hold an expiring key");
    let mut server = attach_held(&mut conn).await;
    assert_eq!(conn.held_files_ready(), Some(one()));
    tokio::time::sleep(
        conn.share_key_timer()
            .expect("the key has an expiry")
            .wait()
            + Duration::from_millis(20),
    )
    .await;
    assert_eq!(conn.held_files_ready(), None);
    assert!(matches!(
        conn.request_held_ticket(
            "expired-ticket".to_owned(),
            *file_id.as_bytes(),
            ContentVerb::Write { declared_len: 4 }
        )
        .await,
        Err(ClientError::ShareKeysPending),
    ));
    conn.pump_one_or(async {})
        .await
        .expect("replace the expired key");
    let latest = replacement(&mut server).await;
    assert_eq!(latest.keys, [] as [Grant; 0]);
    accept_keys(&mut conn, &mut server, latest.request_id).await;
    assert_eq!(conn.drain_timer(), None);
    upload_authorized_file(&dir, &mut conn, &mut server).await;
}

#[tokio::test]
async fn a_held_ticket_already_sent_finishes_while_share_keys_are_pending() {
    let (dir, _) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let mut server = attach_held(&mut conn).await;
    let archive = ContentArchive::new(FsStore::new(dir.path().join("chunks")), ROOT_KEY);
    let mut state = ContentFlushState::default();
    let (start, _) = begin(&archive, &mut conn, &mut state, async {}).await;
    assert!(matches!(
        start,
        Ok(ContentFlushStart::Complete(ContentFlush::Interrupted))
    ));
    let ControlMessage::ContentTicketRequest(ticket) = control(&mut server).await else {
        panic!("expected the earlier held ticket request");
    };
    let subject =
        connetto_core::auth::CapabilitySubject::new(connetto_core::test_support::share_link("a"));
    conn.add_share_key(&Grant::new("grant-a"), &subject)
        .await
        .expect("add a key");
    conn.pump_one_or(async {})
        .await
        .expect("send the replacement");
    let _pending = replacement(&mut server).await;
    server
        .send_control(ControlMessage::ContentTicketGrant(ContentTicketGrant {
            request_id: ticket.request_id,
            url: GRANT_URL.to_owned(),
        }))
        .await
        .expect("answer the earlier ticket");
    let (start, _) = begin(
        &archive,
        &mut conn,
        &mut state,
        tokio::time::sleep(Duration::from_secs(5)),
    )
    .await;
    let ContentFlushStart::Upload(upload) = start.expect("the earlier ticket settles") else {
        panic!("the granted earlier ticket must upload");
    };
    assert_eq!(conn.held_files_ready(), None);
    assert!(!state.is_waiting());
    assert_eq!(
        finish_upload(&archive, &mut conn, &upload).await,
        ContentFlush::Progressed
    );
    assert!(!conn.held_files_pending().expect("the granted file settled"));
}

#[tokio::test]
async fn the_native_pump_bounds_a_held_key_replacement_without_another_wake() {
    let (dir, _) = held_file_offline().await;
    let mut conn = reopen_held(&dir).await;
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("the wall clock")
        .as_secs()
        + 3;
    let subject =
        connetto_core::auth::CapabilitySubject::new(connetto_core::test_support::share_link("a"));
    conn.add_share_key(&expiring_grant(expires), &subject)
        .await
        .expect("hold an expiring key");
    let mut server = attach_held(&mut conn).await;
    let (client, pump) = ConnettoClient::with_pump(conn);
    let pump = tokio::spawn(pump);
    let pending = replacement(&mut server).await;
    let closed = matches!(
        tokio::time::timeout(Duration::from_secs(35), server.recv()).await,
        Ok(Ok(None)),
    );
    assert!(
        client
            .held_files_pending()
            .await
            .expect("keep the held file")
    );
    tokio::time::timeout(Duration::from_secs(5), client.close())
        .await
        .expect("close the retained client");
    tokio::time::timeout(Duration::from_secs(5), pump)
        .await
        .expect("the pump finishes")
        .expect("the pump does not panic");
    assert!(
        closed,
        "the native pump must bound held replacement {} without an external wake",
        pending.request_id,
    );
}

struct PausedCommit {
    http: RecordingHttp,
    gate: std::sync::Mutex<Option<(oneshot::Sender<String>, oneshot::Receiver<String>)>>,
}

impl ContentHttp for PausedCommit {
    type Error = core::convert::Infallible;

    async fn post(
        &self,
        url: &str,
        json: Option<Vec<u8>>,
    ) -> Result<HttpReply, HttpFailure<Self::Error>> {
        let commit = json.is_none();
        let reply = self.http.post(url, json).await?;
        let gate = if commit {
            self.gate.lock().expect("commit gate").take()
        } else {
            None
        };
        if let Some((arrived, release)) = gate {
            arrived.send(url.to_owned()).expect("report the commit");
            let released = tokio::time::timeout(Duration::from_secs(10), release)
                .await
                .expect("the commit is released")
                .expect("the commit gate remains open");
            assert_eq!(released, url);
        }
        Ok(reply)
    }

    fn put(
        &self,
        url: &str,
        body: Vec<u8>,
    ) -> impl Future<Output = Result<HttpReply, HttpFailure<Self::Error>>> {
        self.http.put(url, body)
    }

    fn get(
        &self,
        url: &str,
        range: Option<(u64, u64)>,
    ) -> impl Future<Output = Result<HttpReply, HttpFailure<Self::Error>>> {
        self.http.get(url, range)
    }
}

struct Redialled {
    client: ConnettoClient<LoopbackTransport>,
    pump: tokio::task::JoinHandle<()>,
    main_server: LoopbackTransport,
    first_server: LoopbackTransport,
    second_server: LoopbackTransport,
    redial: oneshot::Sender<&'static str>,
}

/// A pumped client whose second drain connection waits for permission.
async fn redialled(dir: &TempDir) -> Redialled {
    let (main, mut main_server) = loopback();
    let (first, mut first_server) = loopback();
    let (second, mut second_server) = loopback();
    for (server, major) in [
        (&mut main_server, 2),
        (&mut first_server, 1),
        (&mut second_server, 1),
    ] {
        server
            .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                connection_id: format!("major-{major}"),
                session_token: "held-walk".to_owned(),
                resume_token: "held-walk".to_owned(),
                current_cursor: Cursor::new(Vec::new()),
                schema_version: Some(schema(major).version()),
                sunset_at_secs: None,
                courier: false,
                push: false,
                durable: false,
                initial_credits: 64,
                writer: (major == 2).then_some(connetto_core::messages::WriterGrant {
                    number: 1,
                    frontier: 0,
                }),
            }))
            .await
            .expect("queue the handshake answer");
    }
    let (redial, redial_gate) = oneshot::channel();
    let mut transports = std::collections::VecDeque::from([
        (main, None),
        (first, None),
        (second, Some(redial_gate)),
    ]);
    let factory = move || {
        let next = transports.pop_front();
        async move {
            let (transport, gate) = next.ok_or("no further wire")?;
            if let Some(gate) = gate {
                assert_eq!(
                    tokio::time::timeout(Duration::from_secs(10), gate)
                        .await
                        .expect("the redial is released")
                        .expect("the redial gate remains open"),
                    "second-drain"
                );
            }
            Ok::<_, &'static str>(transport)
        }
    };
    let (core, pump) = ClientBuilder::new(schema(2), factory)
        .with_content_hooks(content_hooks())
        .signed_in(
            HeldCredential::new(
                Grant::new("user:a86364c9-602b-594c-ab4e-7def2fb4ccb0"),
                &connetto_test_harness::ids::user("tester"),
            )
            .expect("a user identity"),
        )
        .durable(
            At(dir.path().join("replica.sqlite")),
            FixedKey,
            MemoryRefreshStore::default(),
        )
        .with_gate(Gate::off())
        .connect_with_pump()
        .await
        .expect("reopen at the current major");
    let client = core.client().clone();
    let pump = tokio::spawn(pump);
    assert!(matches!(
        control(&mut first_server).await,
        ControlMessage::Handshake(_)
    ));
    assert_eq!(
        client.held_files_ready().await.expect("first drain"),
        Some(one())
    );
    Redialled {
        client,
        pump,
        main_server,
        first_server,
        second_server,
        redial,
    }
}

/// Grants the next ticket only if it names the expected file.
async fn grant_file(server: &mut LoopbackTransport, file: FileId) {
    let ControlMessage::ContentTicketRequest(request) = control(server).await else {
        panic!("the held file asks for its ticket");
    };
    assert_eq!(request.file_id, *file.as_bytes());
    server
        .send_control(ControlMessage::ContentTicketGrant(ContentTicketGrant {
            request_id: request.request_id,
            url: GRANT_URL.to_owned(),
        }))
        .await
        .expect("grant the upload");
}

#[tokio::test]
async fn the_content_driver_stops_between_held_files_until_the_drain_redials() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let (dir, mut files) = held_files_offline(&[BYTES, b"another held photo"]).await;
        files.sort_by_key(|file| *file.as_bytes());
        let Redialled {
            client,
            pump,
            main_server: _main_server,
            mut first_server,
            mut second_server,
            redial,
        } = redialled(&dir).await;

        let http = RecordingHttp::new([
            (200, br#"{"needed":[]}"#.to_vec()),
            (200, Vec::new()),
            (200, br#"{"needed":[]}"#.to_vec()),
            (200, Vec::new()),
        ]);
        let (arrived, committed) = oneshot::channel();
        let (release_commit, release) = oneshot::channel();
        let content = ContentClient::attach(
            client.clone(),
            FsStore::new(dir.path().join("chunks")),
            ROOT_KEY,
            PausedCommit {
                http: http.clone(),
                gate: std::sync::Mutex::new(Some((arrived, release))),
            },
        )
        .await
        .expect("attach content");
        let mut events = content.events();
        let mut connection_events = client.events();
        let (sleeping, mut slept) = mpsc::channel(1);
        let wake = tokio::sync::Notify::new();
        let scenario = async {
            grant_file(&mut first_server, files[0]).await;
            let commit_url = committed.await.expect("the first upload commits");
            drop(first_server);
            loop {
                if matches!(
                    connection_events.recv().await.expect("connection event"),
                    ClientEvent::Held(HeldWork::WireLost { major }) if major == one()
                ) {
                    break;
                }
            }
            release_commit
                .send(commit_url)
                .expect("finish the first upload");
            assert!(matches!(
                events.recv().await.expect("the first file uploads"),
                ContentEvent::Uploaded { file_id } if file_id == files[0]
            ));
            assert_eq!(slept.recv().await, Some("held-walk"));
            assert!(matches!(
                events.try_recv(),
                Err(tokio::sync::broadcast::error::TryRecvError::Empty)
            ));
            assert!(
                client
                    .held_files_pending()
                    .await
                    .expect("the second file stays held")
            );
            assert_eq!(http.sent().len(), 2);

            redial.send("second-drain").expect("allow the drain redial");
            assert!(matches!(
                control(&mut second_server).await,
                ControlMessage::Handshake(_)
            ));
            assert_eq!(
                client.held_files_ready().await.expect("redial"),
                Some(one())
            );
            wake.notify_one();
            grant_file(&mut second_server, files[1]).await;
            assert!(matches!(
                events.recv().await.expect("the second file uploads"),
                ContentEvent::Uploaded { file_id } if file_id == files[1]
            ));
            assert!(
                !client
                    .held_files_pending()
                    .await
                    .expect("both files drained")
            );
            assert_eq!(http.sent().len(), 4);
        };
        tokio::select! {
            () = content.drive_outbox(|_| async {
                sleeping.send("held-walk").await.expect("report the stopped walk");
                wake.notified().await;
            }) => panic!("the driver ended before the drain completed"),
            () = scenario => {}
        }
        client.close().await;
        pump.await.expect("the pump exits");
    })
    .await
    .expect("the held walk and redial finish within the bound");
}
