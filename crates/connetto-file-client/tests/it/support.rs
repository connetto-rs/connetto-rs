//! Shared scaffolding: an offline replica, a transport that grants tickets,
//! and an HTTP fake that records what the negotiation sent.

use core::future::{Future, ready};
use core::sync::atomic::{AtomicBool, Ordering};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use connetto_client::live::ConnettoClient;
use connetto_client::{
    ClientBuilder, ClientError, ConnettoConnection, ContentPlace, Gate, Grant, HeldCredential,
    Located, MemoryRefreshStore, ReplicaKey, ReplicaPlace, SyncSchema,
};
use connetto_core::Cursor;
use connetto_core::messages::{
    BulkMessage, ContentTicketGrant, ContentTicketRequest, ControlMessage, HandshakeAck,
    NonFatalError,
};
use connetto_core::schema::SchemaBundle;
use connetto_core::test_support::FakeTransport;
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_file_client::{ContentClient, ContentHttp, FsStore, HttpFailure, HttpReply};
use connetto_file_core::{FileId, MimeClass};
use diesel::prelude::*;

/// The major line the test schema source declares.
const SOURCE: &str = "-- connetto:major 1";

/// The application's own table: a photo entry naming its content.
pub const DDL: &str = "CREATE TABLE IF NOT EXISTS photos (id INTEGER PRIMARY KEY, \
                       content_id BLOB NOT NULL, content_state TEXT)";

diesel::table! {
    /// The application's photo entries.
    photos (id) {
        /// Entry identifier.
        id -> Integer,
        /// BLAKE3 identity of the photo's bytes.
        content_id -> diesel::sql_types::Binary,
        /// Availability of the bytes, as the server last said.
        content_state -> Nullable<diesel::sql_types::Text>,
    }
}

/// What a scripted transport answers a ticket request with.
#[derive(Clone)]
pub enum TicketAnswer {
    /// Grant this URL, with the request's own correlation token.
    Grant(String),
    /// Refuse with this detail.
    Refuse(String),
}

/// A transport that completes a handshake and answers ticket requests from a
/// script, so a test drives the whole content path with no server.
///
/// Everything else it is sent is discarded, apart from a courier range a
/// couriering transport rules applied: a mutation upload has nowhere to go
/// here, and the content tests never assert on one.
#[derive(Clone)]
pub struct Scripted {
    greeted: Arc<AtomicBool>,
    answers: Arc<Mutex<VecDeque<TicketAnswer>>>,
    queued: Arc<Mutex<VecDeque<IncomingFrame>>>,
    tickets: Arc<Mutex<Vec<ContentTicketRequest>>>,
    courier: bool,
}

impl Scripted {
    /// A transport that answers each ticket request with the next scripted
    /// answer, and refuses once the script runs out.
    pub fn new(answers: impl IntoIterator<Item = TicketAnswer>) -> Self {
        Self {
            greeted: Arc::new(AtomicBool::new(false)),
            answers: Arc::new(Mutex::new(answers.into_iter().collect())),
            queued: Arc::new(Mutex::new(VecDeque::new())),
            tickets: Arc::new(Mutex::new(Vec::new())),
            courier: false,
        }
    }

    /// A transport that grants the same URL to every request.
    pub fn granting(url: &str) -> Self {
        Self::new(core::iter::repeat_n(
            TicketAnswer::Grant(url.to_owned()),
            64,
        ))
    }

    /// This transport with the courier path granted at the handshake and
    /// every courier range ruled applied, entry by entry.
    #[cfg(feature = "peer")]
    #[must_use]
    pub fn couriering(mut self) -> Self {
        self.courier = true;
        self
    }

    /// Queues `frame` as the server's next one, after the handshake.
    #[cfg(feature = "peer")]
    pub fn say(&self, frame: IncomingFrame) {
        self.queued.lock().expect("queued lock").push_back(frame);
    }

    /// Every ticket request sent so far.
    pub fn tickets(&self) -> Vec<ContentTicketRequest> {
        self.tickets.lock().expect("tickets lock").clone()
    }
}

/// The server's ruling of every entry of `range` as applied.
#[cfg(feature = "peer")]
fn applied(range: &connetto_core::messages::CourierRange) -> ControlMessage {
    use connetto_core::exchange::{CourierEntryOutcome, CourierOutcome, Verdict};
    ControlMessage::CourierAnswer(connetto_core::messages::CourierAnswer {
        request_id: range.request_id.clone(),
        outcome: CourierOutcome::Entries(
            range
                .rows
                .iter()
                .map(|row| (row.seq, CourierEntryOutcome::Ruled(Verdict::Applied)))
                .collect(),
        ),
    })
}

impl Transport for Scripted {
    type Error = core::convert::Infallible;

    fn send_control(
        &mut self,
        message: ControlMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> {
        #[cfg(feature = "peer")]
        if let ControlMessage::CourierRange(range) = &message
            && self.courier
        {
            self.queued
                .lock()
                .expect("queued lock")
                .push_back(IncomingFrame::Control(applied(range)));
        }
        if let ControlMessage::ContentTicketRequest(request) = message {
            let answer = self
                .answers
                .lock()
                .expect("answers lock")
                .pop_front()
                .unwrap_or_else(|| {
                    TicketAnswer::Refuse(connetto_core::messages::CONTENT_TICKET_REFUSED.to_owned())
                });
            let reply = match answer {
                TicketAnswer::Grant(url) => {
                    ControlMessage::ContentTicketGrant(ContentTicketGrant {
                        request_id: request.request_id.clone(),
                        url,
                    })
                }
                TicketAnswer::Refuse(detail) => ControlMessage::NonFatalError(NonFatalError {
                    related_to: Some(request.request_id.clone()),
                    detail,
                }),
            };
            self.tickets.lock().expect("tickets lock").push(request);
            self.queued
                .lock()
                .expect("queued lock")
                .push_back(IncomingFrame::Control(reply));
        }
        ready(Ok(()))
    }

    fn send_bulk(
        &mut self,
        _message: BulkMessage,
    ) -> impl Future<Output = Result<(), Self::Error>> {
        ready(Ok(()))
    }

    /// Waits rather than ending the stream when there is nothing to say.
    ///
    /// A `None` here would tell the client the connection closed, and a
    /// closed connection abandons a ticket request that is still in flight,
    /// so this transport stays open the way a real one does.
    async fn recv(&mut self) -> Result<Option<IncomingFrame>, Self::Error> {
        if !self.greeted.swap(true, Ordering::Relaxed) {
            return Ok(Some(IncomingFrame::Control(ControlMessage::HandshakeAck(
                HandshakeAck {
                    connection_id: "scripted".to_owned(),
                    session_token: "scripted".to_owned(),
                    resume_token: "scripted".to_owned(),
                    current_cursor: Cursor::new(Vec::new()),
                    schema_version: None,
                    sunset_at_secs: None,
                    courier: self.courier,
                    push: false,
                    durable: false,
                    initial_credits: 64,
                    writer: Some(connetto_core::messages::WriterGrant {
                        number: 1,
                        frontier: 0,
                    }),
                },
            ))));
        }
        loop {
            if let Some(next) = self.queued.lock().expect("queued lock").pop_front() {
                return Ok(Some(next));
            }
            tokio::time::sleep(core::time::Duration::from_millis(1)).await;
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> {
        ready(Ok(()))
    }
}

/// Opens a connected replica at `path/replica.sqlite` and attaches a content client over a
/// transport that accepts the handshake and fails every subsequent bulk send.
pub async fn connected_content_bulk_failing(
    root: &std::path::Path,
) -> ContentClient<FakeTransport, FsStore, RecordingHttp> {
    let mut conn = cold::<FakeTransport>(&root.join("replica.sqlite")).await;
    conn.attach(FakeTransport::accepting_but_failing_bulk())
        .await
        .expect("attach the transport");
    let client = started(conn);
    ContentClient::attach(
        client,
        FsStore::new(root.join("chunks")),
        ROOT_KEY,
        RecordingHttp::default(),
    )
    .await
    .expect("attach content handling")
}

/// One request the negotiation sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sent {
    /// The HTTP method.
    pub method: &'static str,
    /// The address it went to, ticket query included.
    pub url: String,
    /// The body, empty when there was none.
    pub body: Vec<u8>,
}

/// An HTTP fake that records every request and answers from a status script.
#[derive(Clone, Default)]
pub struct RecordingHttp {
    sent: Arc<Mutex<Vec<Sent>>>,
    replies: Arc<Mutex<VecDeque<HttpReply>>>,
    hold: Option<Arc<Hold>>,
}

/// A hold on a fake's first `POST`, which answers only once released.
#[derive(Default)]
pub struct Hold {
    armed: AtomicBool,
    arrived: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

#[cfg(feature = "peer")]
impl Hold {
    /// Waits until the held `POST` arrived.
    pub async fn arrived(&self) {
        self.arrived.notified().await;
    }

    /// Lets the held `POST` answer.
    pub fn release(&self) {
        self.release.notify_one();
    }
}

impl RecordingHttp {
    /// A fake whose answers come from `replies`, in order.
    pub fn new(replies: impl IntoIterator<Item = (u16, Vec<u8>)>) -> Self {
        Self {
            sent: Arc::new(Mutex::new(Vec::new())),
            replies: Arc::new(Mutex::new(
                replies
                    .into_iter()
                    .map(|(status, body)| HttpReply { status, body })
                    .collect(),
            )),
            hold: None,
        }
    }

    /// This fake with its first `POST` held until the returned hold
    /// releases it.
    #[cfg(feature = "peer")]
    #[must_use]
    pub fn holding_first(mut self) -> (Self, Arc<Hold>) {
        let hold = Arc::new(Hold {
            armed: AtomicBool::new(true),
            ..Hold::default()
        });
        self.hold = Some(Arc::clone(&hold));
        (self, hold)
    }

    /// Everything sent so far.
    pub fn sent(&self) -> Vec<Sent> {
        self.sent.lock().expect("sent lock").clone()
    }

    /// Records one request and takes the next scripted answer.
    fn answer(&self, method: &'static str, url: &str, body: Vec<u8>) -> HttpReply {
        self.sent.lock().expect("sent lock").push(Sent {
            method,
            url: url.to_owned(),
            body,
        });
        self.replies
            .lock()
            .expect("replies lock")
            .pop_front()
            .unwrap_or(HttpReply {
                status: 500,
                body: Vec::new(),
            })
    }
}

impl ContentHttp for RecordingHttp {
    type Error = core::convert::Infallible;

    fn post(
        &self,
        url: &str,
        json: Option<Vec<u8>>,
    ) -> impl Future<Output = Result<HttpReply, HttpFailure<Self::Error>>> {
        let reply = self.answer("POST", url, json.unwrap_or_default());
        let hold = self
            .hold
            .clone()
            .filter(|hold| hold.armed.swap(false, Ordering::Relaxed));
        async move {
            if let Some(hold) = hold {
                hold.arrived.notify_one();
                hold.release.notified().await;
            }
            Ok(reply)
        }
    }

    fn put(
        &self,
        url: &str,
        body: Vec<u8>,
    ) -> impl Future<Output = Result<HttpReply, HttpFailure<Self::Error>>> {
        ready(Ok(self.answer("PUT", url, body)))
    }

    fn get(
        &self,
        url: &str,
        _range: Option<(u64, u64)>,
    ) -> impl Future<Output = Result<HttpReply, HttpFailure<Self::Error>>> {
        ready(Ok(self.answer("GET", url, Vec::new())))
    }
}

/// The replica file at exactly the path a test names, so a reopen finds it.
pub struct At(pub std::path::PathBuf);

impl ReplicaPlace for At {
    fn locate(&self, name: &str) -> Result<Located, ClientError> {
        Ok(Located::new(
            name,
            self.0.to_str().expect("utf-8 path"),
            self.0.exists(),
            ContentPlace::InMemory,
        ))
    }
}

/// A key store answering the suite's fixed replica key for every record.
pub struct FixedKey;

#[expect(
    clippy::unused_async_trait_impl,
    reason = "the trait methods are async and the bodies finish without awaiting"
)]
impl connetto_core::traits::ReplicaKeyStore for FixedKey {
    type Error = ClientError;

    async fn load(&self, _name: &str) -> Result<Option<ReplicaKey>, ClientError> {
        Ok(Some(connetto_core::test_support::replica_key()))
    }

    async fn store(&self, _name: &str, _key: &ReplicaKey) -> Result<(), ClientError> {
        Ok(())
    }

    async fn clear(&self, _name: &str) -> Result<(), ClientError> {
        Ok(())
    }

    fn protection(&self) -> connetto_client::Custody {
        connetto_client::Custody::Ephemeral
    }
}

/// The durable replica at `path`, signed in as the suite's tester, with no
/// transport attached.
async fn cold<T>(path: &std::path::Path) -> ConnettoConnection<T>
where
    T: Transport + Send + 'static,
    T::Error: core::fmt::Display,
{
    cold_over(
        path,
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
        ),
    )
    .await
}

/// The durable replica at `path` over `schema`, signed in as the suite's
/// tester, with no transport attached, and the content layer's hooks named
/// as a build that attaches content names them.
pub async fn cold_over<T>(path: &std::path::Path, schema: SyncSchema) -> ConnettoConnection<T>
where
    T: Transport + Send + 'static,
    T::Error: core::fmt::Display,
{
    ClientBuilder::new(schema, || async { Err::<T, _>("no server") })
        .with_content_hooks(connetto_file_client::content_hooks())
        .signed_in(
            HeldCredential::new(
                Grant::new("user:a86364c9-602b-594c-ab4e-7def2fb4ccb0"),
                &connetto_test_harness::ids::user("tester"),
            )
            .expect("the identity serializes"),
        )
        .durable(
            At(path.to_path_buf()),
            FixedKey,
            MemoryRefreshStore::default(),
        )
        .with_gate(Gate::off())
        .open_driven()
        .await
        .expect("open with no server")
}

/// A running client over `conn`, its pump spawned.
pub fn started<T>(conn: ConnettoConnection<T>) -> ConnettoClient<T>
where
    T: Transport + Send + 'static,
    T::Error: core::fmt::Display,
{
    let (client, pump) = ConnettoClient::with_pump(conn);
    tokio::spawn(pump);
    client
}

/// The root key the encrypting store derives from, fixed so a reopened
/// replica reads its own chunks.
pub const ROOT_KEY: [u8; 32] = [9; 32];

/// Opens a replica at `path` and returns a client with no transport attached.
///
/// Nothing is connected, which is the state the offline half of every case
/// needs.
pub async fn offline_client(path: &std::path::Path) -> ConnettoClient<Scripted> {
    started(cold(path).await)
}

/// Opens a replica at `path` and attaches `transport`, so the client counts as
/// connected and can be granted tickets.
pub async fn connected_client(
    path: &std::path::Path,
    transport: Scripted,
) -> ConnettoClient<Scripted> {
    let mut conn = cold(path).await;
    conn.attach(transport).await.expect("attach the transport");
    started(conn)
}

/// A content client over a filesystem store in `chunks`.
pub async fn attach_content(
    client: ConnettoClient<Scripted>,
    chunks: &std::path::Path,
    http: RecordingHttp,
) -> ContentClient<Scripted, FsStore, RecordingHttp> {
    ContentClient::attach(client, FsStore::new(chunks), ROOT_KEY, http)
        .await
        .expect("attach content handling")
}

/// Stages `bytes` as photo row `id` and returns the file identity.
///
/// Inserts into the `photos` table from [`DDL`]: `id` and `content_id` only.
/// Every test module that uses the standard two-column photo table can call
/// this instead of writing the stage closure inline.
pub async fn stage_photo(
    content: &ContentClient<Scripted, FsStore, RecordingHttp>,
    id: i32,
    bytes: &[u8],
    mime: MimeClass,
) -> FileId {
    let (file_id, ()) = content
        .stage(bytes, mime, |conn, file_id| {
            diesel::insert_into(photos::table)
                .values((
                    photos::id.eq(id),
                    photos::content_id.eq(file_id.as_bytes().to_vec()),
                ))
                .execute(conn)
                .map(|_| ())
        })
        .await
        .expect("stage a photo");
    file_id
}

/// Opens an offline replica and attaches a content client backed by
/// `RecordingHttp::default()`.
///
/// Returns both the raw client and the content client so tests that need to
/// inspect the replica directly can call `with_conn` on the client.
pub async fn offline_content(
    dir: &std::path::Path,
) -> (
    ConnettoClient<Scripted>,
    ContentClient<Scripted, FsStore, RecordingHttp>,
) {
    let client = offline_client(&dir.join("replica.sqlite")).await;
    let content = attach_content(
        client.clone(),
        &dir.join("chunks"),
        RecordingHttp::default(),
    )
    .await;
    (client, content)
}

/// Derives the content identity of `bytes` without committing anything to a
/// persistent replica.
///
/// Creates a throwaway replica that is discarded when this call returns; the
/// returned `FileId` is the BLAKE3-based identity that any replica would
/// assign to the same bytes.
pub async fn learn_file_id(bytes: &[u8]) -> FileId {
    let dir = tempfile::tempdir().expect("temp dir");
    let probe = attach_content(
        offline_client(&dir.path().join("replica.sqlite")).await,
        &dir.path().join("chunks"),
        RecordingHttp::default(),
    )
    .await;
    let (file_id, ()) = probe
        .stage(bytes, MimeClass::Jpeg, |_, _| Ok(()))
        .await
        .expect("stage against a throwaway replica");
    file_id
}

/// Inserts a photo row naming `file_id` into the client's replica, then pins
/// all `content_id` values from the photos table under the name "album".
///
/// Captures the shared `with_conn` + `pin_content` setup that both
/// `fetch_pinned` tests perform before exercising the download path.
pub async fn insert_row_and_pin_album(
    client: &ConnettoClient<Scripted>,
    content: &ContentClient<Scripted, FsStore, RecordingHttp>,
    file_id: FileId,
) {
    client
        .with_conn(|conn| {
            diesel::insert_into(photos::table)
                .values((
                    photos::id.eq(1),
                    photos::content_id.eq(file_id.as_bytes().to_vec()),
                ))
                .execute(conn.conn())
                .expect("record the row the pin reads")
        })
        .await
        .expect("gate not locked");
    content
        .pin_content("album", "SELECT content_id FROM photos", "content_id")
        .await
        .expect("pin the album");
}

/// Asserts the file resolves from a local source, carrying `why` on failure.
pub async fn assert_local<H: ContentHttp>(
    content: &ContentClient<Scripted, FsStore, H>,
    file_id: FileId,
    why: &str,
) {
    let resolved = content.resolve(file_id).await.expect("resolve");
    assert!(
        matches!(resolved, connetto_file_client::Resolved::Local { .. }),
        "{why}, got {resolved:?}"
    );
}

/// Asserts the file resolves to a signed URL, carrying `why` on failure.
pub async fn assert_remote<H: ContentHttp>(
    content: &ContentClient<Scripted, FsStore, H>,
    file_id: FileId,
    why: &str,
) {
    let resolved = content.resolve(file_id).await.expect("resolve");
    assert!(
        matches!(resolved, connetto_file_client::Resolved::Remote { .. }),
        "{why}, got {resolved:?}"
    );
}

/// Opens a replica with `transport` attached and a content client over it.
///
/// The pairing every connected case needs: the client for replica reads and
/// writes, and the content client for everything about bytes.
pub async fn connected_content(
    root: &std::path::Path,
    transport: Scripted,
    http: RecordingHttp,
) -> (
    ConnettoClient<Scripted>,
    ContentClient<Scripted, FsStore, RecordingHttp>,
) {
    let client = connected_client(&root.join("replica.sqlite"), transport).await;
    let content = attach_content(client.clone(), &root.join("chunks"), http).await;
    (client, content)
}

/// Opens a replica at `path` and hands back the raw attached connection.
///
/// The test owns the pump loop this way, the same shape a relay hub drives
/// the archive's waiting resolve API against.
pub async fn connected_connection(
    path: &std::path::Path,
    transport: Scripted,
) -> ConnettoConnection<Scripted> {
    let mut conn = cold(path).await;
    conn.attach(transport).await.expect("attach the transport");
    conn
}

/// Opens a replica at `path` and hands back the raw connection with no
/// transport, the cold state where asking the server is impossible.
pub async fn cold_connection(path: &std::path::Path) -> ConnettoConnection<Scripted> {
    cold(path).await
}
