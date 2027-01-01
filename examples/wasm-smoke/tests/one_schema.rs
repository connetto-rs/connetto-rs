//! A worker and its tabs on the one replica schema, each side acting as the
//! role of its caller kind over a table the device shares.
//!
//! No server, Postgres or identity provider is needed. Run this suite with:
//! `wasm-pack test --headless --chrome examples/wasm-smoke --test one_schema`

#![cfg(target_arch = "wasm32")]

mod common;

use core::future::Future;
use core::pin::pin;
use core::time::Duration;

use connetto_client::{
    ClientBuilder, ClientError, ClientEvent, Colleague, ConnettoConnection, Snapshot, SyncSchema,
};
use connetto_core::auth::{ActingApp, NamespacedId};
use connetto_core::bots::BotList;
use connetto_core::messages::{
    BulkMessage, ControlMessage, Handshake, HandshakeAck, LivePatch, MutationApplied,
    SnapshotBegin, SnapshotEnd, SnapshotPatch, Subscribe, SubscriptionNotGranted,
    SubscriptionShape, SubscriptionSpec, WriterGrant,
};
use connetto_core::traits::{IncomingFrame, Transport};
use connetto_core::{
    CallerKind, Cursor, LoopbackTransport, PROTOCOL_VERSION, SchemaBundle, loopback,
};
use connetto_wasm_smoke::build::Once;
use connetto_wasm_smoke::workers::{DEMO_WS_URL, sleep, standalone_colleague, standalone_user};
use connetto_wasm_smoke::{MessageTransport, RelayHub};
use connetto_web::ColleagueRefused;
use connetto_web::builder::WebClientBuilder;
use connetto_web::workers::announce_tab;
use diesel::prelude::*;
use futures_channel::mpsc::{UnboundedReceiver, UnboundedSender, unbounded};
use futures_channel::oneshot;
use futures_util::StreamExt as _;
use futures_util::future::{Either, select};
use sqlite_diff_rs::{DiffOps, Insert, ParsedDiffSet, PatchSet, SimpleTable, Value};
use wasm_bindgen_futures::spawn_local;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::BroadcastChannel;

wasm_bindgen_test_configure!(run_in_dedicated_worker);

const QUERY: &str = "SELECT * FROM coded";
/// Reads the column [`CallerKind::Anon`] holds no grant for.
const CODES_QUERY: &str = "SELECT id, code FROM coded";
/// Counts the column [`CallerKind::Anon`] holds no grant for.
const COUNT_QUERY: &str = "SELECT COUNT(code) FROM coded";
const BOUND: Duration = Duration::from_secs(20);
const DB_NAME: &str = "one-schema-standalone";

diesel::table! {
    actions (id) {
        id -> BigInt,
    }
}

diesel::table! {
    coded (id) {
        id -> BigInt,
        code -> Nullable<Text>,
        slug -> Text,
    }
}

fn schema(kind: CallerKind) -> SyncSchema {
    let bundle: SchemaBundle =
        serde_json::from_slice(include_bytes!(concat!(env!("OUT_DIR"), "/one-schema.json")))
            .expect("the build wrote the bundle");
    SyncSchema::new(bundle).acting_as(kind)
}

/// Run `step`, failing once [`BOUND`] has passed.
async fn within<Output>(step: impl Future<Output = Output>, what: &str) -> Output {
    match select(pin!(step), pin!(sleep(BOUND))).await {
        Either::Left((output, _)) => output,
        Either::Right(_) => panic!("{what}: nothing within {BOUND:?}"),
    }
}

/// The compressed patch a server sends `kind` for `rows` of `coded`, the code
/// a role may not read as `NULL`.
fn served(kind: CallerKind, rows: &[(i64, &str)]) -> Vec<u8> {
    let table = SimpleTable::new("coded", &[("id", ""), ("code", ""), ("slug", "")], &[0]);
    let patchset = rows
        .iter()
        .fold(
            PatchSet::<SimpleTable, String, Vec<u8>>::new(),
            |patchset, (id, code)| {
                let code = if kind == CallerKind::Anon {
                    Value::Null
                } else {
                    Value::Text((*code).to_owned())
                };
                patchset.insert(
                    Insert::from(table.clone())
                        .set(0, Value::Integer(*id))
                        .expect("set the id")
                        .set(1, code)
                        .expect("set the code")
                        .set(2, Value::Text("public".to_owned()))
                        .expect("set the slug"),
                )
            },
        )
        .build();
    zstd::encode_all(patchset.as_slice(), 3).expect("compress the patch")
}

fn cursor(position: u64) -> Cursor {
    Cursor::new(position.to_be_bytes().to_vec())
}

/// Serve `kind` two rows, a third once `live` fires, then acknowledge every
/// mutation, handing its compressed changeset to `uploads`.
async fn upstream(
    mut server: LoopbackTransport,
    kind: CallerKind,
    live: oneshot::Receiver<()>,
    uploads: UnboundedSender<Vec<u8>>,
) {
    let Ok(Some(IncomingFrame::Control(ControlMessage::Handshake(_)))) = server.recv().await else {
        return;
    };
    server
        .send_control(ControlMessage::HandshakeAck(HandshakeAck {
            connection_id: "one-schema-upstream".to_owned(),
            session_token: "one-schema".to_owned(),
            resume_token: String::new(),
            current_cursor: Cursor::new(Vec::new()),
            schema_version: None,
            sunset_at_secs: None,
            courier: false,
            push: false,
            durable: false,
            initial_credits: 64,
            writer: Some(WriterGrant {
                number: 1,
                frontier: 0,
            }),
        }))
        .await
        .expect("handshake ack");
    let sub_id = loop {
        match server.recv().await {
            Ok(Some(IncomingFrame::Control(ControlMessage::Subscribe(subscribe)))) => {
                break subscribe.sub_id;
            }
            Ok(Some(_)) => {}
            _ => return,
        }
    };
    server
        .send_control(ControlMessage::SnapshotBegin(SnapshotBegin {
            sub_id: sub_id.clone(),
        }))
        .await
        .expect("snapshot begin");
    server
        .send_bulk(BulkMessage::SnapshotPatch(SnapshotPatch::new(
            sub_id.clone(),
            served(kind, &[(1, "one"), (2, "two")]),
        )))
        .await
        .expect("snapshot patch");
    server
        .send_control(ControlMessage::SnapshotEnd(SnapshotEnd {
            sub_id: sub_id.clone(),
            cursor: cursor(1),
        }))
        .await
        .expect("snapshot end");
    if live.await.is_err() {
        return;
    }
    server
        .send_bulk(BulkMessage::LivePatch(LivePatch::new(
            sub_id,
            cursor(2),
            served(kind, &[(3, "three")]),
        )))
        .await
        .expect("live patch");
    while let Ok(Some(frame)) = server.recv().await {
        if let IncomingFrame::Bulk(BulkMessage::MutationPatch(mutation)) = frame {
            let _ = uploads.unbounded_send(mutation.patchset_zstd);
            server
                .send_control(ControlMessage::MutationApplied(MutationApplied {
                    client_seq: mutation.client_seq,
                }))
                .await
                .expect("acknowledge the mutation");
        }
    }
}

/// A hub over a worker of `kind` holding the served snapshot.
struct Served {
    hub: RelayHub,
    live: oneshot::Sender<()>,
    uploads: UnboundedReceiver<Vec<u8>>,
}

async fn serve(kind: CallerKind) -> Served {
    let (worker_end, server_end) = loopback();
    let (live, live_receiver) = oneshot::channel();
    let (upload_sender, uploads) = unbounded();
    spawn_local(upstream(server_end, kind, live_receiver, upload_sender));
    let mut worker = ClientBuilder::new(schema(kind), Once::new(worker_end))
        .with_client_id(format!("one-schema-worker-{kind}"))
        .connect_driven()
        .await
        .expect("the worker connects");
    worker
        .subscribe("db-coded", QUERY)
        .await
        .expect("the worker subscribes");
    pump_until(&mut worker, |event| {
        matches!(event, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    assert_eq!(identifiers(&mut worker), [1, 2], "{kind}: the worker");
    Served {
        hub: start_hub(worker),
        live,
        uploads,
    }
}

fn start_hub(worker: ConnettoConnection<LoopbackTransport>) -> RelayHub {
    let (hub, pump, _notices) = RelayHub::new(worker, ":memory:").expect("the hub starts");
    spawn_local(async move {
        let _ = pump.await;
    });
    hub
}

/// A tab of `kind` over `transport`, subscribed to `coded` with its snapshot
/// applied.
async fn attach<T>(transport: T, kind: CallerKind) -> ConnettoConnection<T>
where
    T: Transport + 'static,
    T::Error: core::fmt::Display,
{
    let mut tab = ClientBuilder::new(schema(kind).relay_mirror(), Once::new(transport))
        .with_client_id(rosetta_uuid::Uuid::new_v4().to_string())
        .connect_driven()
        .await
        .expect("the tab connects");
    tab.subscribe("tab-coded", QUERY)
        .await
        .expect("the tab subscribes");
    pump_until(&mut tab, |event| {
        matches!(event, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    tab
}

async fn attach_to(hub: &RelayHub, kind: CallerKind) -> ConnettoConnection<LoopbackTransport> {
    let (tab_end, relay_end) = loopback();
    hub.attach(relay_end);
    attach(tab_end, kind).await
}

async fn pump_until<T>(
    connection: &mut ConnettoConnection<T>,
    matches: impl Fn(&ClientEvent) -> bool,
) where
    T: Transport,
    T::Error: core::fmt::Display,
{
    within(
        async {
            loop {
                let event = connection.pump_one().await.expect("pump a frame");
                if matches(&event) {
                    return;
                }
                assert!(!matches!(event, ClientEvent::Closed), "the peer hung up");
            }
        },
        "the awaited event",
    )
    .await;
}

fn identifiers<T>(connection: &mut ConnettoConnection<T>) -> Vec<i64>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    coded::table
        .select(coded::id)
        .order(coded::id)
        .load(connection.conn())
        .expect("read coded")
}

fn codes<T>(connection: &mut ConnettoConnection<T>) -> QueryResult<Vec<Option<String>>>
where
    T: Transport,
    T::Error: core::fmt::Display,
{
    coded::table
        .select(coded::code)
        .order(coded::id)
        .load(connection.conn())
}

/// The tables the compressed changeset `upload` writes, in order.
fn uploaded_tables(upload: &[u8]) -> Vec<String> {
    let bytes = zstd::decode_all(upload).expect("decompress the upload");
    match ParsedDiffSet::parse(&bytes).expect("the upload parses") {
        ParsedDiffSet::Changeset(changes) => changes
            .iter()
            .map(|change| change.table().name().to_owned())
            .collect(),
        ParsedDiffSet::Patchset(changes) => changes
            .iter()
            .map(|change| change.table().name().to_owned())
            .collect(),
    }
}

#[wasm_bindgen_test]
async fn a_tab_reads_the_shared_table_as_its_workers_role_may() {
    for kind in [CallerKind::Anon, CallerKind::Authenticated] {
        let served = serve(kind).await;
        let mut tab = attach_to(&served.hub, kind).await;
        assert_eq!(identifiers(&mut tab), [1, 2], "{kind}: the snapshot");
        served.live.send(()).expect("the server is listening");
        pump_until(&mut tab, |event| {
            matches!(event, ClientEvent::LivePatch { .. })
        })
        .await;
        assert_eq!(identifiers(&mut tab), [1, 2, 3], "{kind}: a live row");
        if kind == CallerKind::Anon {
            codes(&mut tab).expect_err("anon holds no grant for the code");
        } else {
            assert_eq!(
                codes(&mut tab).expect("read the codes"),
                ["one", "two", "three"].map(|code| Some(code.to_owned())),
                "{kind}"
            );
        }
    }
}

#[wasm_bindgen_test]
async fn a_tabs_write_reaches_the_server_and_a_later_tab() {
    let kind = CallerKind::Authenticated;
    let mut served = serve(kind).await;
    let mut tab = attach_to(&served.hub, kind).await;
    served.live.send(()).expect("the server is listening");
    pump_until(&mut tab, |event| {
        matches!(event, ClientEvent::LivePatch { .. })
    })
    .await;

    tab.write(|connection| {
        diesel::insert_into(coded::table)
            .values((
                coded::id.eq(7),
                coded::code.eq("seven"),
                coded::slug.eq("public"),
            ))
            .execute(connection)?;
        diesel::insert_into(actions::table)
            .values(actions::id.eq(1))
            .execute(connection)
    })
    .expect("the tab writes both tables");
    tab.push().await.expect("push").expect("the write goes");
    let upload = within(served.uploads.next(), "the upload")
        .await
        .expect("the server is up");
    assert_eq!(
        uploaded_tables(&upload),
        ["coded", "actions"],
        "the derived row is the server's to derive"
    );
    assert_eq!(identifiers(&mut tab), [1, 2, 3, 7, 101], "the writer");

    let mut sibling = attach_to(&served.hub, kind).await;
    let reached: Option<String> = coded::table
        .find(7)
        .select(coded::code)
        .first(sibling.conn())
        .expect("the write reached the sibling");
    assert_eq!(reached.as_deref(), Some("seven"));
}

#[wasm_bindgen_test]
async fn a_tab_naming_a_column_its_role_may_not_read_is_told_which_table() {
    let kind = CallerKind::Anon;
    let served = serve(kind).await;
    let (mut tab, relay_end) = loopback();
    served.hub.attach(relay_end);
    tab.send_control(ControlMessage::Handshake(
        Handshake::new(PROTOCOL_VERSION, "one-schema-raw-tab").with_major(schema(kind).major()),
    ))
    .await
    .expect("the tab's handshake");
    for (sub_id, spec) in [
        ("tab-codes", SubscriptionSpec::new(CODES_QUERY)),
        (
            "tab-count",
            SubscriptionSpec::new(COUNT_QUERY).with_shape(SubscriptionShape::Scalar),
        ),
    ] {
        tab.send_control(ControlMessage::Subscribe(Subscribe {
            sub_id: sub_id.to_owned(),
            spec,
            snapshot_complete: false,
        }))
        .await
        .expect("the tab's subscription");
        assert_eq!(
            within(refusal(&mut tab), sub_id).await,
            SubscriptionNotGranted {
                sub_id: sub_id.to_owned(),
                table: "coded".to_owned(),
                kind,
            }
        );
    }
    let mut sibling = attach_to(&served.hub, kind).await;
    assert_eq!(identifiers(&mut sibling), [1, 2], "the hub serves on");
}

/// The next refusal the hub sends `tab`, failing on a served row.
async fn refusal(tab: &mut LoopbackTransport) -> SubscriptionNotGranted {
    loop {
        match tab.recv().await.expect("receive").expect("the hub is up") {
            IncomingFrame::Control(ControlMessage::SubscriptionNotGranted(refusal)) => {
                return refusal;
            }
            IncomingFrame::Control(ControlMessage::NonFatalError(error)) => {
                panic!("the hub named no table: {error:?}")
            }
            IncomingFrame::Control(_) => {}
            IncomingFrame::Bulk(frame) => panic!("the hub served {frame:?}"),
        }
    }
}

/// A tab attached to the worker booted in this context.
async fn attach_to_booted(wire: &str) -> ConnettoConnection<MessageTransport<BroadcastChannel>> {
    let kind = announce_tab(wire).await.expect("the worker answers");
    assert_eq!(kind, CallerKind::Authenticated);
    let transport =
        MessageTransport::<BroadcastChannel>::new(wire).expect("the wire channel opens");
    attach(transport, kind).await
}

#[wasm_bindgen_test]
async fn a_standalone_hub_serves_what_an_app_colleague_and_a_tab_write() {
    common::refuse_opfs();
    let kind = CallerKind::Authenticated;
    let schema = schema(kind);
    let snapshot = Snapshot::new(
        &standalone_user(),
        schema.version(),
        served(kind, &[(1, "one"), (2, "two")]),
    )
    .expect("the identity serializes");
    let session = WebClientBuilder::new(DEMO_WS_URL, schema)
        .standalone(snapshot, DB_NAME)
        .boot()
        .await
        .expect("the standalone worker boots");
    let mut tab = attach_to_booted("one-schema-first").await;
    assert_eq!(identifiers(&mut tab), [1, 2], "the seed");

    let pair = NamespacedId {
        namespace_id: standalone_user(),
        id: standalone_colleague(),
    };
    let app = Colleague::app(ActingApp::new(pair, Some(pair)), &BotList::empty());
    session
        .worker
        .write_as(app.clone(), |connection| {
            diesel::insert_into(coded::table)
                .values((
                    coded::id.eq(8),
                    coded::code.eq("eight"),
                    coded::slug.eq("public"),
                ))
                .execute(connection)
        })
        .await
        .expect("an app may write a code");
    pump_until(&mut tab, |event| {
        matches!(event, ClientEvent::LivePatch { .. })
    })
    .await;
    assert_eq!(
        codes(&mut tab).expect("read the codes"),
        ["one", "two", "eight"].map(|code| Some(code.to_owned())),
        "the tab reads the code the app wrote"
    );
    let refused = session
        .worker
        .write_as(app, |connection| {
            coded::table
                .select(coded::code)
                .load::<Option<String>>(connection)
        })
        .await;
    assert!(
        matches!(
            &refused,
            Err(ColleagueRefused::Failed(ClientError::NotGranted {
                table,
                kind: CallerKind::BotInstallation,
            })) if table == "coded"
        ),
        "{refused:?}"
    );

    tab.write(|connection| {
        diesel::insert_into(actions::table)
            .values(actions::id.eq(1))
            .execute(connection)
    })
    .expect("the tab writes an action");
    tab.push().await.expect("push").expect("the action goes");
    pump_until(&mut tab, |event| {
        matches!(event, ClientEvent::MutationApplied { .. })
    })
    .await;
    let mut sibling = attach_to_booted("one-schema-second").await;
    assert_eq!(identifiers(&mut sibling), [1, 2, 8, 101]);
}
