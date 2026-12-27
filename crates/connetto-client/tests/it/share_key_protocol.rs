//! The share-key protocol as a consumer sees it (R95).
//!
//! A replacement answer alone never publishes durable coverage, a known empty
//! checkpoint stays distinct from unknown, a change back to the starting set
//! still replaces, every open delivery keeps coverage unknown until it ends,
//! the replica reading as synced only once coverage publishes, a replay
//! fence is what lets coverage publish after a declaration, and a
//! rate-limited replacement arms the server's delay without losing the
//! accepted set.

use std::future::ready;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use connetto_client::{ClientBuilder, ClientEvent, ConnettoClient, ConnettoConnection, Grant};
use connetto_core::Cursor;
use connetto_core::auth::CapabilitySubject;
use connetto_core::messages::{
    AggregateChange, AggregateColumns, AggregateUpdate, ColumnType, ControlMessage,
    FullResyncReason, FullResyncRequired, Handshake, HandshakeAck, Pong, RateLimited,
    ReplaceShareKeys, ShareKeysReplaced, SnapshotBegin, SnapshotEnd, SqliteValue,
    SubscriptionShape, SubscriptionSpec, WriterGrant,
};
use connetto_core::traits::{IncomingFrame, Transport as _};
use diesel::prelude::*;

use super::support::{Script, handshake_ack as ack, key_gated_notes as schema};

/// The resume cursor the scripted snapshots stamp.
const CURSOR: [u8; 8] = [0, 0, 0, 0, 0, 0, 1, 7];

diesel::table! {
    _connetto_meta (id) {
        id -> Integer,
        cursor -> Binary,
        cursor_subjects -> Nullable<Binary>,
    }
}

impl Script {
    fn handshakes(&self) -> Vec<Handshake> {
        self.sent(|message| match message {
            ControlMessage::Handshake(handshake) => Some(handshake.clone()),
            _ => None,
        })
    }

    fn pings(&self) -> Vec<u64> {
        self.sent(|message| match message {
            ControlMessage::Ping(ping) => Some(ping.nonce),
            _ => None,
        })
    }
}

fn pong(nonce: u64) -> IncomingFrame {
    IncomingFrame::Control(ControlMessage::Pong(Pong { nonce }))
}

fn resnapshot(sub_id: &str) -> IncomingFrame {
    IncomingFrame::Control(ControlMessage::FullResyncRequired(FullResyncRequired {
        sub_id: sub_id.to_owned(),
        reason: FullResyncReason::AuthorizationChange,
    }))
}

fn snapshot_begin(sub_id: &str) -> IncomingFrame {
    IncomingFrame::Control(ControlMessage::SnapshotBegin(SnapshotBegin {
        sub_id: sub_id.to_owned(),
    }))
}

fn snapshot_end(sub_id: &str) -> IncomingFrame {
    IncomingFrame::Control(ControlMessage::SnapshotEnd(SnapshotEnd {
        sub_id: sub_id.to_owned(),
        cursor: Cursor::from(CURSOR.to_vec()),
    }))
}

/// base64url without padding, for minting the JWT-shaped grants this suite holds.
fn b64(text: &str) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in text.as_bytes().chunks(3) {
        // byte to u32 is a lossless widening, and every slice below is 6 bits.
        let value = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        for (shift, kept) in [
            (18u32, true),
            (12, true),
            (6, chunk.len() > 1),
            (0, chunk.len() > 2),
        ] {
            if !kept {
                break;
            }
            let index = (value >> shift) % 64;
            debug_assert!(index < 64, "a 6-bit slice stays inside the alphabet");
            let index = usize::try_from(index).expect("the bound is asserted above");
            out.push(char::from(ALPHABET[index]));
        }
    }
    out
}

/// A grant with the `exp` claim in seconds, or none to read at all.
pub(super) fn mint(exp: Option<i64>) -> Grant {
    let payload = match exp {
        Some(exp) => format!("{{\"exp\":{exp}}}"),
        None => "{}".to_owned(),
    };
    Grant::new(format!("h.{body}.s", body = b64(&payload)))
}

/// The compact JSON the replica stores for a known subject set.
fn known(subjects: &[&str]) -> Vec<u8> {
    let mut links: Vec<_> = subjects
        .iter()
        .map(|subject| connetto_core::test_support::share_link(subject))
        .collect();
    links.sort_unstable();
    links.dedup();
    serde_json::to_vec(&links).expect("share links serialize")
}

fn coverage(conn: &mut ConnettoConnection<Script>) -> Option<Vec<u8>> {
    match _connetto_meta::table
        .select(_connetto_meta::cursor_subjects)
        .filter(_connetto_meta::id.eq(1))
        .first::<Option<Vec<u8>>>(conn.conn())
    {
        Ok(subjects) => subjects,
        Err(diesel::result::Error::NotFound) => None,
        Err(err) => panic!("the replica answers: {err}"),
    }
}

/// Open an in-memory client under the given keys and attach it to a scripted
/// server that acknowledges the handshake.
async fn client(keys: Vec<(Grant, String)>) -> (ConnettoConnection<Script>, Script) {
    let script = Script::default();
    script.say(ack());
    let subjects: Vec<(Grant, CapabilitySubject)> = keys
        .into_iter()
        .map(|(grant, subject)| {
            (
                grant,
                CapabilitySubject::new(connetto_core::test_support::share_link(&subject)),
            )
        })
        .collect();
    let mut conn = ClientBuilder::new(schema(), super::support::NeverDial::<Script>::default())
        .with_share_keys(subjects)
        .signed_in(super::support::held("tester"))
        .open_driven()
        .expect("the builder opens the replica");
    conn.attach(script.clone())
        .await
        .expect("the handshake completes");
    (conn, script)
}

async fn pump(conn: &mut ConnettoConnection<Script>, bound: Duration) -> ClientEvent {
    let deadline = tokio::time::Instant::now() + bound;
    loop {
        let event = tokio::time::timeout_at(deadline, conn.pump_one())
            .await
            .expect("the pump yields in time")
            .expect("the frame applies");
        // Notices drain before the frame a test queued for it.
        if !matches!(event, ClientEvent::SyncStatus(_)) {
            return event;
        }
    }
}

/// One pump step that may idle when the script queued no frame, so a step's
/// sends can be observed without an answer arriving.
#[tokio::test]
async fn a_dropped_link_stops_presentation_and_reports_the_application_event() {
    let link = connetto_core::auth::ShareLinkKey {
        namespace_id: "00000000-0000-0000-0000-000000000001".parse().unwrap(),
        id: "00000000-0000-0000-0000-000000000002".parse().unwrap(),
    };
    let script = Script::default();
    script.say(ack());
    let mut connection =
        ClientBuilder::new(schema(), super::support::NeverDial::<Script>::default())
            .with_share_keys([(mint(None), CapabilitySubject::new(link))])
            .signed_in(super::support::held("tester"))
            .open_driven()
            .expect("open the replica");
    connection.attach(script.clone()).await.unwrap();
    script.say(IncomingFrame::Control(ControlMessage::ShareKeysDropped {
        links: vec![link],
    }));
    assert_eq!(
        pump(&mut connection, Duration::from_secs(5)).await,
        ClientEvent::ShareKeysDropped { links: vec![link] },
    );
    assert_eq!(connection.relay_identity().unwrap().link_ids, None);
    step_or_idle(&mut connection).await;
    assert_eq!(replacement(&script).keys, [] as [Grant; 0]);
}

async fn step_or_idle(conn: &mut ConnettoConnection<Script>) {
    let _ = tokio::time::timeout(Duration::from_millis(100), conn.pump_one()).await;
}

/// The last replacement this script was sent, and its keys' order.
fn replacement(script: &Script) -> ReplaceShareKeys {
    script
        .replacements()
        .last()
        .cloned()
        .expect("a replacement was sent")
}

/// Complete the initial row delivery of `s1`.
async fn first_sync(conn: &mut ConnettoConnection<Script>, script: &Script) {
    script.say(snapshot_begin("s1"));
    pump(conn, Duration::from_secs(5)).await;
    script.say(snapshot_end("s1"));
    pump(conn, Duration::from_secs(5)).await;
}

/// The answer to the replacement in flight, plus its resends, in the server's
/// order, each pumped.
async fn settle(conn: &mut ConnettoConnection<Script>, script: &Script) {
    let id = replacement(script).request_id;
    script.say(resnapshot("s1"));
    script.say(snapshot_begin("s1"));
    script.say(snapshot_end("s1"));
    script.say(IncomingFrame::Control(ControlMessage::ShareKeysReplaced(
        ShareKeysReplaced { request_id: id },
    )));
    pump(conn, Duration::from_secs(5)).await;
    pump(conn, Duration::from_secs(5)).await;
    pump(conn, Duration::from_secs(5)).await;
    pump(conn, Duration::from_secs(5)).await;
}

/// The answer arrives while its snapshot is still credit-gated, so the answer
/// alone must not publish durable coverage.
#[tokio::test]
async fn a_replacement_answer_alone_never_publishes_coverage() {
    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("declare the row subscription");
    first_sync(&mut conn, &script).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a"])));

    conn.add_share_key(
        &mint(None),
        &CapabilitySubject::new(connetto_core::test_support::share_link("b")),
    )
    .await
    .expect("add a key");
    step_or_idle(&mut conn).await;
    assert_eq!(replacement(&script).keys.len(), 2);

    // The resend instruction and its begun snapshot land, then the answer,
    // and the snapshot's completion never does.
    script.say(resnapshot("s1"));
    pump(&mut conn, Duration::from_secs(5)).await;
    script.say(snapshot_begin("s1"));
    pump(&mut conn, Duration::from_secs(5)).await;
    let id = replacement(&script).request_id;
    script.say(IncomingFrame::Control(ControlMessage::ShareKeysReplaced(
        ShareKeysReplaced { request_id: id },
    )));
    let event = pump(&mut conn, Duration::from_secs(5)).await;
    assert!(
        matches!(event, ClientEvent::ShareKeysReplaced { .. }),
        "the answer is surfaced, got {event:?}"
    );
    assert_eq!(
        coverage(&mut conn),
        None,
        "the credit-gated snapshot keeps coverage unknown"
    );
}

/// A reconnect presents the accepted keys and waits for its replay before publishing coverage.
#[tokio::test]
async fn a_lost_connection_resends_the_unsettled_set() {
    let (mut conn, mut script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("declare the row subscription");
    first_sync(&mut conn, &script).await;

    conn.add_share_key(
        &mint(None),
        &CapabilitySubject::new(connetto_core::test_support::share_link("b")),
    )
    .await
    .expect("add a key");
    step_or_idle(&mut conn).await;
    let first = replacement(&script);

    script.close().await.expect("the script closes");
    let event = pump(&mut conn, Duration::from_secs(5)).await;
    assert!(
        matches!(event, ClientEvent::Closed),
        "the close is announced, got {event:?}"
    );

    let second = Script::default();
    second.say(ack());
    conn.attach(second.clone())
        .await
        .expect("the redial handshakes");
    let handshake = second.handshakes().last().cloned().expect("handshake sent");
    let mut expected = first.keys;
    expected.insert(0, Grant::new("user:a86364c9-602b-594c-ab4e-7def2fb4ccb0"));
    assert_eq!(handshake.grants, expected);
    assert_eq!(coverage(&mut conn), None);
    second.say(snapshot_end("s1"));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a", "b"])));
}

/// A metered replacement keeps the desired set, arms the server's delay on
/// the key timer, and resends the whole set once it elapses.
#[tokio::test]
async fn a_rate_limited_replacement_arms_its_delay_and_keeps_its_set() {
    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("declare the row subscription");
    first_sync(&mut conn, &script).await;

    conn.add_share_key(
        &mint(None),
        &CapabilitySubject::new(connetto_core::test_support::share_link("b")),
    )
    .await
    .expect("add a key");
    step_or_idle(&mut conn).await;
    let first = replacement(&script);

    script.say(IncomingFrame::Control(ControlMessage::RateLimited(
        RateLimited {
            related_to: Some(first.request_id.clone()),
            retry_after_ms: 300,
        },
    )));
    let event = pump(&mut conn, Duration::from_secs(5)).await;
    assert!(
        matches!(event, ClientEvent::RateLimited { .. }),
        "the metering is surfaced, got {event:?}"
    );
    let timer = conn
        .share_key_timer()
        .expect("the delay arms the key timer");
    assert!(
        timer.wait() <= Duration::from_millis(300),
        "the timer holds the server's delay, got {:?}",
        timer.wait()
    );
    assert_eq!(script.replacements().len(), 1, "nothing retries early");

    tokio::time::sleep(Duration::from_millis(400)).await;
    step_or_idle(&mut conn).await;
    let resent = replacement(&script);
    assert_ne!(resent.request_id, first.request_id, "a fresh request id");
    assert_eq!(resent.keys, first.keys, "the desired set is preserved");
    assert!(
        conn.share_key_timer()
            .expect("replacement answer deadline")
            .wait()
            >= Duration::from_secs(20),
        "the expired retry delay cannot keep the pump waking immediately",
    );

    script.say(IncomingFrame::Control(ControlMessage::ShareKeysReplaced(
        ShareKeysReplaced {
            request_id: resent.request_id,
        },
    )));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a", "b"])));
}

/// A completed sync of a caller holding no key commits the known empty set,
/// and a later handshake presents it, which is what keeps the catch-up plain.
#[tokio::test]
async fn a_known_empty_checkpoint_is_presented_on_the_next_handshake() {
    let (mut conn, script) = client(Vec::new()).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("declare the row subscription");
    first_sync(&mut conn, &script).await;
    assert_eq!(coverage(&mut conn), Some(known(&[])));

    conn.disconnect();
    let second = Script::default();
    second.say(ack());
    conn.attach(second.clone())
        .await
        .expect("the redial handshakes");
    let handshake = second
        .handshakes()
        .last()
        .cloned()
        .expect("the handshake was sent");
    assert_eq!(
        handshake.last_cursor,
        Some(Cursor::from(CURSOR.to_vec())),
        "the resume cursor travels"
    );
    assert_eq!(
        handshake.cursor_subjects,
        Some(Vec::<connetto_core::auth::ShareLinkKey>::new()),
        "the known empty set is distinct from unknown"
    );
    assert_eq!(
        coverage(&mut conn),
        None,
        "replay keeps durable coverage unknown"
    );
    second.say(snapshot_end("s1"));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert_eq!(coverage(&mut conn), Some(known(&[])));
}

/// A change that restores the starting set still sends a replacement, because
/// the change itself, not the set, is what the generation counts.
#[tokio::test]
async fn a_change_back_to_the_starting_set_still_replaces() {
    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("declare the row subscription");
    first_sync(&mut conn, &script).await;

    conn.add_share_key(
        &mint(None),
        &CapabilitySubject::new(connetto_core::test_support::share_link("b")),
    )
    .await
    .expect("add a key");
    step_or_idle(&mut conn).await;
    settle(&mut conn, &script).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a", "b"])));

    conn.remove_share_key(&CapabilitySubject::new(
        connetto_core::test_support::share_link("b"),
    ))
    .await
    .expect("remove the key");
    step_or_idle(&mut conn).await;
    let resent = replacement(&script);
    assert_eq!(resent.keys.len(), 1, "the restored set is sent whole");

    settle(&mut conn, &script).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a"])));
}

/// One owed resend keeps coverage unknown while a sibling's has settled, and
/// the replay fence is what lets the last settlement publish.
#[tokio::test]
async fn coverage_waits_for_every_owed_resend() {
    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("declare the first subscription");
    conn.subscribe("s2", "SELECT id, owner FROM notes")
        .await
        .expect("declare the second subscription");

    // The first resend completes while the second is still owed.
    script.say(resnapshot("s1"));
    pump(&mut conn, Duration::from_secs(5)).await;
    script.say(snapshot_begin("s1"));
    pump(&mut conn, Duration::from_secs(5)).await;
    script.say(snapshot_end("s1"));
    let event = pump(&mut conn, Duration::from_secs(5)).await;
    assert!(
        matches!(event, ClientEvent::SnapshotEnd { .. }),
        "the first settlement lands, got {event:?}"
    );
    assert_eq!(coverage(&mut conn), None, "the second resend is still owed");

    script.say(resnapshot("s2"));
    pump(&mut conn, Duration::from_secs(5)).await;
    script.say(snapshot_begin("s2"));
    pump(&mut conn, Duration::from_secs(5)).await;
    script.say(snapshot_end("s2"));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a"])));
}

#[tokio::test]
async fn an_application_ping_reports_a_failed_send() {
    let (mut conn, script) = client(Vec::new()).await;
    script.hang_up();

    let error = conn.ping(42).await.expect_err("the socket is gone");
    assert!(
        matches!(&error, connetto_client::ClientError::Transport(detail)
            if detail == "the scripted socket is gone"),
        "{error}"
    );
    assert_eq!(script.pings(), vec![42]);
}

/// A computed declaration rests its bootstrap behind an ordered fence, and
/// the matching Pong is what lets coverage publish.
#[tokio::test]
async fn a_computed_declaration_is_fenced_before_publication() {
    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("declare rows");
    first_sync(&mut conn, &script).await;
    conn.subscribe_spec(
        "agg",
        SubscriptionSpec::new("SELECT COUNT(*) FROM notes").with_shape(SubscriptionShape::Scalar),
    )
    .await
    .expect("declare the computed subscription");

    // The synchronous bootstrap arrives, and the fence goes with it.
    bootstrap_aggregate(&mut conn, &script).await;
    let nonce = script.pings().first().copied().expect("the fence is sent");
    assert!(matches!(
        conn.ping(nonce).await,
        Err(connetto_client::ClientError::Protocol(_))
    ));
    let application_nonce = (1_u64 << 63) - 1;
    conn.ping(application_nonce)
        .await
        .expect("send an application ping");
    assert_eq!(script.pings(), vec![nonce, application_nonce]);
    script.say(pong(application_nonce));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert_eq!(
        coverage(&mut conn),
        None,
        "the unfenced bootstrap keeps coverage unknown"
    );

    script.say(pong(nonce));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a"])));
}

/// An authorization resend persists unknown coverage before it clears a row,
/// and the replacement settlement re-publishes the set it covered.
#[tokio::test]
async fn an_authorization_resync_persists_unknown_before_clearing() {
    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("declare the row subscription");
    first_sync(&mut conn, &script).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a"])));

    script.say(resnapshot("s1"));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert_eq!(
        coverage(&mut conn),
        None,
        "unknown is persisted before the rows move"
    );

    script.say(snapshot_begin("s1"));
    pump(&mut conn, Duration::from_secs(5)).await;
    script.say(snapshot_end("s1"));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a"])));
}

/// A grant already past its expiry leaves the desired set on the first pass
/// and is absent from the replacement the connection sends.
#[tokio::test]
async fn an_expired_key_is_dropped_before_the_first_replacement() {
    let live = mint(None);
    let dead = mint(Some(1));
    let (mut conn, script) = client(vec![
        (live.clone(), "a".to_owned()),
        (dead, "gone".to_owned()),
    ])
    .await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("declare the row subscription");
    first_sync(&mut conn, &script).await;

    // The expired grant was dropped by the first pass, so the replacement
    // presents the live grant alone and settles the generation.
    step_or_idle(&mut conn).await;
    let sent = replacement(&script);
    assert_eq!(
        sent.keys,
        vec![live],
        "the expired grant is not presented again"
    );
    settle(&mut conn, &script).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a"])));
}

#[cfg(feature = "native-transport")]
#[tokio::test]
async fn a_rejected_secret_write_sends_no_replacement_and_preserves_local_access() {
    use connetto_client::{
        ClientError, MemoryRefreshStore, ShareKeyFuture, ShareKeySet, ShareKeyStore,
    };

    struct RefusingStore {
        inner: MemoryRefreshStore,
        refuse: Arc<AtomicBool>,
    }

    impl ShareKeyStore for RefusingStore {
        type Error = ClientError;

        fn load<'a>(
            &'a self,
            record: &'a str,
        ) -> ShareKeyFuture<'a, Option<ShareKeySet>, ClientError> {
            ShareKeyStore::load(&self.inner, record)
        }

        fn save<'a>(
            &'a self,
            record: &'a str,
            set: &'a ShareKeySet,
        ) -> ShareKeyFuture<'a, (), ClientError> {
            if self.refuse.load(Ordering::Acquire) {
                Box::pin(ready(Err(ClientError::Auth(
                    "secret write refused".to_owned(),
                ))))
            } else {
                ShareKeyStore::save(&self.inner, record, set)
            }
        }

        fn clear<'a>(&'a self, record: &'a str) -> ShareKeyFuture<'a, (), ClientError> {
            ShareKeyStore::clear(&self.inner, record)
        }

        fn protection(&self) -> connetto_core::custody::Custody {
            ShareKeyStore::protection(&self.inner)
        }
    }

    let credential = super::support::held("tester");
    let keys = super::support::key_store(&credential).await;
    let directory = tempfile::tempdir().expect("replica directory");
    let refuse = Arc::new(AtomicBool::new(false));
    let mut conn = ClientBuilder::new(schema(), super::support::NeverDial::<Script>::default())
        .with_share_keys([(
            mint(None),
            CapabilitySubject::new(connetto_core::test_support::share_link("a")),
        )])
        .signed_in(credential)
        .durable(
            connetto_client::DataDir::new(directory.path().to_path_buf()),
            keys,
            RefusingStore {
                inner: MemoryRefreshStore::default(),
                refuse: Arc::clone(&refuse),
            },
        )
        .open_driven()
        .await
        .expect("open durable replica");
    let script = Script::default();
    script.say(ack());
    conn.attach(script.clone()).await.expect("attach");
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("subscribe");
    first_sync(&mut conn, &script).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a"])));

    refuse.store(true, Ordering::Release);
    assert!(matches!(
        conn.add_share_key(
            &mint(None),
            &CapabilitySubject::new(connetto_core::test_support::share_link("b"))
        )
        .await,
        Err(ClientError::Auth(_))
    ));
    step_or_idle(&mut conn).await;
    assert!(
        script.replacements().is_empty(),
        "a rejected change sends no replacement"
    );

    refuse.store(false, Ordering::Release);
    conn.add_share_key(
        &mint(None),
        &CapabilitySubject::new(connetto_core::test_support::share_link("c")),
    )
    .await
    .expect("accept another subject");
    step_or_idle(&mut conn).await;
    assert_eq!(replacement(&script).keys, vec![mint(None), mint(None)]);
    assert_eq!(
        diesel::select(current_link_ids())
            .get_result::<Option<String>>(conn.conn())
            .expect("read accepted subjects"),
        connetto_core::auth::ShareLinkKey::link_ids(&[
            CapabilitySubject::new(connetto_core::test_support::share_link("a")),
            CapabilitySubject::new(connetto_core::test_support::share_link("c"))
        ]),
    );
}

diesel::define_sql_function! {
    fn current_link_ids() -> diesel::sql_types::Nullable<diesel::sql_types::Text>;
}

#[tokio::test]
async fn a_failed_coverage_write_must_be_retried_before_accepting_a_key() {
    use diesel::connection::SimpleConnection as _;

    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("subscribe");
    first_sync(&mut conn, &script).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a"])));
    conn.conn()
        .batch_execute(
            "CREATE TRIGGER refuse_coverage BEFORE UPDATE ON _connetto_meta \
         WHEN NEW.cursor_subjects IS NULL \
         BEGIN SELECT RAISE(ABORT, 'coverage refused'); END;",
        )
        .expect("refuse the metadata write");
    let subject = CapabilitySubject::new(connetto_core::test_support::share_link("b"));
    assert!(matches!(
        conn.add_share_key(&mint(None), &subject).await,
        Err(connetto_client::ClientError::Protocol(_))
    ));
    conn.conn()
        .batch_execute("DROP TRIGGER refuse_coverage")
        .expect("allow metadata writes");
    conn.add_share_key(&mint(None), &subject)
        .await
        .expect("accept the key after recovery");
    assert_eq!(
        coverage(&mut conn),
        None,
        "unknown is durable before the key is accepted"
    );
}

#[tokio::test]
async fn expiry_retries_failed_coverage_before_replacing_the_held_set() {
    use diesel::connection::SimpleConnection as _;

    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("wall clock")
        .as_secs()
        + 2;
    let (mut conn, script) = client(vec![(
        mint(Some(i64::try_from(expires).expect("expiry fits"))),
        "a".to_owned(),
    )])
    .await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("subscribe");
    first_sync(&mut conn, &script).await;
    conn.conn()
        .batch_execute(
            "CREATE TRIGGER refuse_expiry BEFORE UPDATE ON _connetto_meta \
         WHEN NEW.cursor_subjects IS NULL \
         BEGIN SELECT RAISE(ABORT, 'coverage refused'); END;",
        )
        .expect("refuse the metadata write");
    tokio::time::sleep(
        conn.share_key_timer().expect("expiry timer").wait() + Duration::from_millis(20),
    )
    .await;
    assert!(conn.process_share_keys(true).await.is_err());
    conn.conn()
        .batch_execute("DROP TRIGGER refuse_expiry")
        .expect("allow metadata writes");
    assert!(
        conn.process_share_keys(true)
            .await
            .expect("retry the expiry")
    );
    assert_eq!(
        diesel::select(current_link_ids())
            .get_result::<Option<String>>(conn.conn())
            .expect("read subjects")
            .unwrap_or_default(),
        "",
    );
    assert_eq!(coverage(&mut conn), None);
    step_or_idle(&mut conn).await;
    assert_eq!(replacement(&script).keys, [] as [Grant; 0]);
}

#[tokio::test]
async fn offline_changes_present_only_the_accepted_set_on_the_next_handshake() {
    let removed = Grant::new("opaque-removed");
    let retained = Grant::new("opaque-retained");
    let (mut conn, script) = client(vec![(removed, "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("subscribe");
    first_sync(&mut conn, &script).await;
    conn.disconnect();
    conn.remove_share_key(&CapabilitySubject::new(
        connetto_core::test_support::share_link("a"),
    ))
    .await
    .expect("remove offline");
    conn.add_share_key(
        &retained,
        &CapabilitySubject::new(connetto_core::test_support::share_link("b")),
    )
    .await
    .expect("add offline");

    let next = Script::default();
    next.say(ack());
    tokio::time::timeout(Duration::from_secs(5), conn.attach(next.clone()))
        .await
        .expect("bounded handshake")
        .expect("attach");
    let handshake = next.handshakes().last().cloned().expect("handshake sent");
    assert_eq!(
        handshake.grants,
        vec![
            Grant::new("user:a86364c9-602b-594c-ab4e-7def2fb4ccb0"),
            retained
        ]
    );
    assert_eq!(handshake.last_cursor, Some(Cursor::from(CURSOR.to_vec())));
    assert_eq!(handshake.cursor_subjects, None);
    assert_eq!(coverage(&mut conn), None);
    next.say(snapshot_end("s1"));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert_eq!(coverage(&mut conn), Some(known(&["b"])));
}

/// The declared columns of the `agg` count, sent at its registration.
fn aggregate_columns() -> IncomingFrame {
    IncomingFrame::Control(ControlMessage::AggregateColumns(AggregateColumns {
        sub_id: "agg".to_owned(),
        columns: vec![ColumnType::Integer],
    }))
}

/// The `agg` count's first answer.
fn aggregate_bootstrap() -> IncomingFrame {
    IncomingFrame::Control(ControlMessage::AggregateUpdate(AggregateUpdate {
        sub_id: "agg".to_owned(),
        change: AggregateChange::Replace {
            rows: vec![vec![SqliteValue::Integer(3)]],
        },
    }))
}

/// Deliver the `agg` count's registration, its columns then its first
/// answer, one pump step each.
async fn bootstrap_aggregate(conn: &mut ConnettoConnection<Script>, script: &Script) {
    script.say(aggregate_columns());
    script.say(aggregate_bootstrap());
    pump(conn, Duration::from_secs(5)).await;
    pump(conn, Duration::from_secs(5)).await;
}

#[tokio::test]
async fn a_replacement_answer_does_not_settle_a_later_computed_declaration() {
    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("subscribe rows");
    first_sync(&mut conn, &script).await;
    conn.add_share_key(
        &mint(None),
        &CapabilitySubject::new(connetto_core::test_support::share_link("b")),
    )
    .await
    .expect("add");
    step_or_idle(&mut conn).await;
    let request_id = replacement(&script).request_id;
    conn.subscribe_spec(
        "agg",
        SubscriptionSpec::new("SELECT COUNT(*) FROM notes").with_shape(SubscriptionShape::Scalar),
    )
    .await
    .expect("subscribe computed");
    step_or_idle(&mut conn).await;
    let nonce = *script.pings().last().expect("declaration fence sent");
    script.say(IncomingFrame::Control(ControlMessage::ShareKeysReplaced(
        ShareKeysReplaced { request_id },
    )));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert_eq!(coverage(&mut conn), None);
    bootstrap_aggregate(&mut conn, &script).await;
    assert_eq!(coverage(&mut conn), None);
    script.say(pong(nonce));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a", "b"])));
}

#[tokio::test]
async fn refused_computed_declarations_keep_coverage_unknown_until_retired() {
    for response in [
        ControlMessage::NonFatalError(connetto_core::messages::NonFatalError {
            related_to: Some("agg".to_owned()),
            detail: "subscription refused".to_owned(),
        }),
        ControlMessage::RateLimited(RateLimited {
            related_to: Some("agg".to_owned()),
            retry_after_ms: 100,
        }),
    ] {
        let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
        conn.subscribe("s1", "SELECT * FROM notes")
            .await
            .expect("subscribe rows");
        first_sync(&mut conn, &script).await;
        conn.subscribe_spec(
            "agg",
            SubscriptionSpec::new("SELECT COUNT(*) FROM notes")
                .with_shape(SubscriptionShape::Scalar),
        )
        .await
        .expect("subscribe computed");
        script.say(IncomingFrame::Control(response));
        pump(&mut conn, Duration::from_secs(5)).await;
        let nonce = *script.pings().last().expect("declaration fence sent");
        script.say(pong(nonce));
        pump(&mut conn, Duration::from_secs(5)).await;
        assert_eq!(coverage(&mut conn), None);
        conn.unsubscribe("agg")
            .await
            .expect("retire the refused declaration");
        step_or_idle(&mut conn).await;
        assert_eq!(coverage(&mut conn), Some(known(&["a"])));
    }
}

#[tokio::test]
async fn an_elapsed_retry_waits_for_the_declaration_fence_without_spinning() {
    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("subscribe rows");
    first_sync(&mut conn, &script).await;
    conn.add_share_key(
        &mint(None),
        &CapabilitySubject::new(connetto_core::test_support::share_link("b")),
    )
    .await
    .expect("add a key");
    step_or_idle(&mut conn).await;
    let first = replacement(&script);
    script.say(IncomingFrame::Control(ControlMessage::RateLimited(
        RateLimited {
            related_to: Some(first.request_id.clone()),
            retry_after_ms: 300,
        },
    )));
    pump(&mut conn, Duration::from_secs(5)).await;
    conn.subscribe_spec(
        "agg",
        SubscriptionSpec::new("SELECT COUNT(*) FROM notes").with_shape(SubscriptionShape::Scalar),
    )
    .await
    .expect("subscribe computed");
    bootstrap_aggregate(&mut conn, &script).await;
    let nonce = *script.pings().last().expect("declaration fence");
    tokio::time::sleep(
        conn.share_key_timer().expect("retry timer").wait() + Duration::from_millis(20),
    )
    .await;
    conn.process_share_keys(true)
        .await
        .expect("process elapsed retry");
    assert!(
        conn.share_key_timer().expect("fence deadline").wait() >= Duration::from_secs(20),
        "an elapsed retry must wait for the outstanding fence"
    );
    assert_eq!(script.replacements().len(), 1);
    script.say(pong(nonce));
    pump(&mut conn, Duration::from_secs(5)).await;
    step_or_idle(&mut conn).await;
    let retried = replacement(&script);
    assert_ne!(retried.request_id, first.request_id);
    assert_eq!(retried.keys, first.keys);
    assert_eq!(script.replacements().len(), 2);
}

#[tokio::test]
async fn refused_row_declarations_keep_coverage_unknown_until_retired() {
    for response in [
        ControlMessage::NonFatalError(connetto_core::messages::NonFatalError {
            related_to: Some("refused".to_owned()),
            detail: "subscription refused".to_owned(),
        }),
        ControlMessage::RateLimited(RateLimited {
            related_to: Some("refused".to_owned()),
            retry_after_ms: 100,
        }),
    ] {
        let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
        conn.subscribe("s1", "SELECT * FROM notes")
            .await
            .expect("subscribe rows");
        first_sync(&mut conn, &script).await;
        conn.subscribe("refused", "SELECT id FROM notes")
            .await
            .expect("declare another query");
        script.say(IncomingFrame::Control(response));
        pump(&mut conn, Duration::from_secs(5)).await;
        assert_eq!(coverage(&mut conn), None);
        conn.unsubscribe("refused")
            .await
            .expect("retire refused query");
        step_or_idle(&mut conn).await;
        assert_eq!(coverage(&mut conn), Some(known(&["a"])));
    }
}

#[tokio::test]
async fn unrelated_replacement_answers_cannot_settle_the_current_generation() {
    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("subscribe rows");
    first_sync(&mut conn, &script).await;
    for with_request in [false, true] {
        if with_request {
            conn.add_share_key(
                &mint(None),
                &CapabilitySubject::new(connetto_core::test_support::share_link("b")),
            )
            .await
            .expect("add a key");
            step_or_idle(&mut conn).await;
        }
        script.say(IncomingFrame::Control(ControlMessage::ShareKeysReplaced(
            ShareKeysReplaced {
                request_id: "foreign-replacement".to_owned(),
            },
        )));
        let result = tokio::time::timeout(Duration::from_secs(5), conn.pump_one())
            .await
            .expect("bounded foreign answer");
        assert!(matches!(
            result,
            Err(connetto_client::ClientError::Protocol(_))
        ));
        assert_eq!(
            coverage(&mut conn),
            if with_request {
                None
            } else {
                Some(known(&["a"]))
            }
        );
    }
    settle(&mut conn, &script).await;
    assert_eq!(coverage(&mut conn), Some(known(&["a", "b"])));
    assert_eq!(script.replacements().len(), 1);
}

#[tokio::test]
async fn identical_additions_and_absent_removals_preserve_completed_coverage() {
    let held = mint(None);
    let (mut conn, script) = client(vec![(held.clone(), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("subscribe rows");
    first_sync(&mut conn, &script).await;
    conn.add_share_key(
        &held,
        &CapabilitySubject::new(connetto_core::test_support::share_link("a")),
    )
    .await
    .expect("add an identical pair");
    conn.remove_share_key(&CapabilitySubject::new(
        connetto_core::test_support::share_link("absent"),
    ))
    .await
    .expect("remove an absent subject");
    step_or_idle(&mut conn).await;
    assert_eq!(script.replacements(), Vec::new());
    assert_eq!(coverage(&mut conn), Some(known(&["a"])));
}

async fn unanswered_request_disconnects(computed: bool) {
    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("subscribe rows");
    first_sync(&mut conn, &script).await;
    if computed {
        conn.subscribe_spec(
            "agg",
            SubscriptionSpec::new("SELECT COUNT(*) FROM notes")
                .with_shape(SubscriptionShape::Scalar),
        )
        .await
        .expect("subscribe computed");
    } else {
        conn.add_share_key(
            &mint(None),
            &CapabilitySubject::new(connetto_core::test_support::share_link("b")),
        )
        .await
        .expect("add a key");
    }
    step_or_idle(&mut conn).await;
    assert_eq!(coverage(&mut conn), None);
    let timer = conn.share_key_timer().expect("answer deadline");
    tokio::time::timeout(Duration::from_secs(35), async {
        tokio::time::sleep(timer.wait() + Duration::from_millis(20)).await;
        conn.process_share_keys(true)
            .await
            .expect("process unanswered request");
    })
    .await
    .expect("bounded request timeout");
    assert!(matches!(
        conn.ping(42).await,
        Err(connetto_client::ClientError::NotConnected)
    ));
    assert_eq!(coverage(&mut conn), None);
    step_or_idle(&mut conn).await;
    assert_eq!(coverage(&mut conn), None);
    let next = Script::default();
    next.say(ack());
    tokio::time::timeout(Duration::from_secs(5), conn.attach(next.clone()))
        .await
        .expect("bounded reattach")
        .expect("reattach after timeout");
    assert_eq!(
        next.handshakes()
            .last()
            .expect("resume handshake")
            .cursor_subjects,
        None
    );
}

#[tokio::test]
async fn unanswered_replacements_and_fences_disconnect_without_publishing_coverage() {
    tokio::join!(
        unanswered_request_disconnects(false),
        unanswered_request_disconnects(true)
    );
}

#[tokio::test]
async fn expiry_preempts_a_rate_limit_without_retrying_the_replacement_early() {
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("wall clock")
        .as_secs()
        + 3;
    let expiring = mint(Some(i64::try_from(expires).expect("expiry fits")));
    let retained = Grant::new("retained");
    let (mut conn, script) = client(vec![(expiring, "a".to_owned())]).await;
    conn.subscribe("s1", "SELECT * FROM notes")
        .await
        .expect("subscribe rows");
    first_sync(&mut conn, &script).await;
    conn.add_share_key(
        &retained,
        &CapabilitySubject::new(connetto_core::test_support::share_link("b")),
    )
    .await
    .expect("add retained key");
    step_or_idle(&mut conn).await;
    let first = replacement(&script);
    script.say(IncomingFrame::Control(ControlMessage::RateLimited(
        RateLimited {
            related_to: Some(first.request_id),
            retry_after_ms: 5000,
        },
    )));
    pump(&mut conn, Duration::from_secs(5)).await;
    let timer = conn.share_key_timer().expect("expiry before retry");
    assert!(timer.wait() <= Duration::from_secs(3));
    tokio::time::sleep(timer.wait() + Duration::from_millis(20)).await;
    assert!(
        conn.process_share_keys(true)
            .await
            .expect("expire held key")
    );
    assert_eq!(
        diesel::select(current_link_ids())
            .get_result::<Option<String>>(conn.conn())
            .expect("read live subjects"),
        Some(serde_json::to_string(&[connetto_core::test_support::share_link("b")]).unwrap()),
    );
    step_or_idle(&mut conn).await;
    assert_eq!(script.replacements().len(), 1);
    let retry = conn.share_key_timer().expect("remaining retry delay");
    tokio::time::sleep(retry.wait() + Duration::from_millis(20)).await;
    conn.process_share_keys(true)
        .await
        .expect("process retry deadline");
    step_or_idle(&mut conn).await;
    assert_eq!(replacement(&script).keys, vec![retained]);
    assert_eq!(script.replacements().len(), 2);
}

/// The pump enforces an expiry-triggered replacement deadline without an external wake.
#[tokio::test]
async fn the_pump_closes_the_wire_on_an_unanswered_expiry_deadline() {
    let expires = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("wall clock")
        .as_secs()
        + 3;
    let expiring = mint(Some(i64::try_from(expires).expect("expiry fits")));
    let (transport, mut server) = connetto_server::loopback();
    let answer = async {
        let frame = tokio::time::timeout(Duration::from_secs(10), server.recv())
            .await
            .expect("the handshake arrives within its bound")
            .expect("receive the handshake");
        assert!(matches!(
            frame,
            Some(IncomingFrame::Control(ControlMessage::Handshake(_)))
        ));
        server
            .send_control(ControlMessage::HandshakeAck(HandshakeAck {
                connection_id: "deadline-pump".to_owned(),
                session_token: "deadline-pump".to_owned(),
                resume_token: "deadline-pump".to_owned(),
                current_cursor: Cursor::new(Vec::new()),
                schema_version: Some(schema().version()),
                sunset_at_secs: None,
                courier: false,
                push: false,
                durable: false,
                initial_credits: 64,
                writer: Some(WriterGrant {
                    number: 7,
                    frontier: 0,
                }),
            }))
            .await
            .expect("answer the handshake");
    };
    let mut conn = ClientBuilder::new(
        schema(),
        super::support::NeverDial::<connetto_server::LoopbackTransport>::default(),
    )
    .with_share_keys([(
        expiring,
        CapabilitySubject::new(connetto_core::test_support::share_link("a")),
    )])
    .signed_in(super::support::held("tester"))
    .open_driven()
    .expect("open the memory replica");
    let (attached, ()) = tokio::join!(conn.attach(transport), answer);
    attached.expect("attach the primary wire");
    let (client, pump) = ConnettoClient::with_pump(conn);
    let pump = tokio::spawn(pump);
    let frame = tokio::time::timeout(Duration::from_secs(15), server.recv())
        .await
        .expect("expiry sends its replacement within its bound")
        .expect("receive the replacement");
    let Some(IncomingFrame::Control(ControlMessage::ReplaceShareKeys(request))) = frame else {
        panic!("expiry must send a share-key replacement");
    };
    // No client call or server frame may wake the pump during this wait.
    let started = std::time::Instant::now();
    let closed = matches!(
        tokio::time::timeout(Duration::from_secs(35), server.recv()).await,
        Ok(Ok(None))
    );
    eprintln!(
        "share-key-deadline request_id={} wire_closed={} observed_ms={}",
        request.request_id,
        closed,
        started.elapsed().as_millis()
    );
    assert!(closed, "the pump must enforce the unanswered deadline");
    tokio::time::timeout(Duration::from_secs(10), client.close())
        .await
        .expect("close the retained client");
    tokio::time::timeout(Duration::from_secs(10), pump)
        .await
        .expect("the pump terminates")
        .expect("the pump does not panic");
}

/// A sibling's snapshot ending first stamps a resume cursor, and the replica
/// still reads as not synced while another initial snapshot owes its rows, so
/// a row missing from it is undelivered rather than gone (R79 decision 18).
#[tokio::test]
async fn a_replica_reads_as_synced_only_once_every_initial_snapshot_ends() {
    let (mut conn, script) = client(vec![(mint(None), "a".to_owned())]).await;
    for sub_id in ["s1", "s2"] {
        conn.subscribe(sub_id, "SELECT * FROM notes")
            .await
            .expect("declare the row subscription");
    }
    for frame in [
        snapshot_begin("s1"),
        snapshot_begin("s2"),
        snapshot_end("s2"),
    ] {
        script.say(frame);
        pump(&mut conn, Duration::from_secs(5)).await;
    }
    assert!(
        !conn.has_synced(),
        "s1's snapshot is still open, so its rows are not yet delivered"
    );
    script.say(snapshot_end("s1"));
    pump(&mut conn, Duration::from_secs(5)).await;
    assert!(conn.has_synced(), "every initial snapshot ended");
}
