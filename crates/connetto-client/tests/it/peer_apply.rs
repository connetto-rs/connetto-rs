//! The peer apply (R77 decisions 3 to 6, 8 and 13).
//!
//! Two replicas in one process: an author device whose writes are captured
//! under its own pending queue, and a receiver that applies the author's
//! entries through the policy views with the author bound. The author's
//! changesets are read straight out of its durable queue, so every body is
//! the bytes a real capture carries.

use std::time::Duration;

use connetto_client::peer::{HeldState, PeerApplyOutcome, PeerRefusal};
use connetto_client::provisional::ProvisionalState;
use connetto_client::{ClientBuilder, ClientEvent, ConnettoConnection, KeyValue, SyncSchema};
use connetto_core::Major;
use connetto_core::exchange::{ManifestRow, RetractCause, Retraction};
use connetto_core::messages::{
    BulkMessage, ControlMessage, FullResyncReason, FullResyncRequired, LivePatch, SnapshotBegin,
    SnapshotEnd, SnapshotPatch,
};
use connetto_core::traits::IncomingFrame;
use diesel::connection::SimpleConnection;
use diesel::prelude::*;
use sqlite_diff_rs::{ChangeSet, DiffOps, Insert, SimpleTable, Value};

use super::peer_support::{
    _connetto_peer_entry, author, board_rows, captured, cursor_byte, drain_quiet, held_entries,
    hold_cursor, insert_order, manifest, order_rows, orders, orders_patch, orders_payload,
    provenance_of, pump_to, receiver, receiver_holding, receiver_with_roles, stored_entries,
    write_board,
};
use connetto_test_harness::ids::user;

use super::support::{self, Script};

/// The author replica's schema: the same tables, no policies, so its own
/// writes capture whatever it chooses, a `notes` table the receiver's build
/// does not declare, and the `vocabulary` a shared receiver keeps in its store.
const PLAIN_DDL: &str = "CREATE TABLE orders (id INTEGER PRIMARY KEY, owner BLOB NOT NULL, \
                          status TEXT NOT NULL); \
                          CREATE TABLE boards (id INTEGER PRIMARY KEY, label TEXT NOT NULL); \
                          CREATE TABLE shares (id INTEGER PRIMARY KEY, link_namespace_id BLOB NOT NULL, \
                          link_id BLOB NOT NULL); \
                          CREATE TABLE pairs (a INTEGER NOT NULL, b INTEGER NOT NULL, \
                          label TEXT NOT NULL, PRIMARY KEY (b, a)); \
                          CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL); \
                          CREATE TABLE vocabulary (id INTEGER PRIMARY KEY, label TEXT NOT NULL);";

/// The receiver replica's source: the same tables behind translated
/// policies, so a peer apply is judged as the author.
const POLICY_SCHEMA: &str = "-- connetto:major 1\n \
                             CREATE TABLE orders (id INTEGER PRIMARY KEY, owner UUID NOT NULL, \
                             status TEXT NOT NULL); \
                             CREATE TABLE boards (id INTEGER PRIMARY KEY, label TEXT NOT NULL); \
                             CREATE TABLE shares (id INTEGER PRIMARY KEY, link_namespace_id UUID NOT NULL, \
                             link_id UUID NOT NULL); \
                             CREATE TABLE pairs (a INTEGER NOT NULL, b INTEGER NOT NULL, \
                             label TEXT NOT NULL, PRIMARY KEY (b, a)); \
                             ALTER TABLE orders ENABLE ROW LEVEL SECURITY; \
                             ALTER TABLE boards ENABLE ROW LEVEL SECURITY; \
                             ALTER TABLE shares ENABLE ROW LEVEL SECURITY; \
                             ALTER TABLE pairs ENABLE ROW LEVEL SECURITY;";

/// Every person reads `orders` but writes only rows they own, so the receiver
/// sees an author's rows. `boards` admits every person, so two authors can
/// collide on one row, and the generated bot cap still holds a bot to its
/// list. `shares` admits a row through its share link.
/// `pairs` is open, its key declared in the other order than its columns.
const POLICIES: &str = "CREATE POLICY orders_read ON orders FOR SELECT USING (true); \
                        CREATE POLICY orders_insert ON orders FOR INSERT \
                        WITH CHECK (owner = NULLIF(current_setting('app.user_id', true), '')::uuid); \
                        CREATE POLICY orders_update ON orders FOR UPDATE \
                        USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid) \
                        WITH CHECK (owner = NULLIF(current_setting('app.user_id', true), '')::uuid); \
                        CREATE POLICY orders_delete ON orders FOR DELETE \
                        USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid); \
                        CREATE POLICY boards_open ON boards FOR ALL USING (true) WITH CHECK (true); \
                        CREATE POLICY pairs_open ON pairs FOR ALL USING (true) WITH CHECK (true); \
                        CREATE POLICY shares_read ON shares FOR SELECT USING (true); \
                        CREATE POLICY shares_insert ON shares FOR INSERT WITH CHECK \
                        ((link_namespace_id, link_id) IN \
                        (SELECT namespace_id, id FROM jsonb_to_recordset(NULLIF(current_setting('app.link_ids', true), '')::jsonb) \
                        AS held_link(namespace_id uuid, id uuid)));";

/// Update one order's owner and status through the connection's capture.
fn update_order<T>(conn: &mut ConnettoConnection<T>, id: i64, owner: &str, status: &str)
where
    T: connetto_core::traits::Transport,
    T::Error: core::fmt::Display,
{
    diesel::update(orders::table.filter(orders::id.eq(id)))
        .set((orders::owner.eq(user(owner)), orders::status.eq(status)))
        .execute(conn.conn())
        .expect("update the order");
}

/// Delete one order through the connection's capture.
fn delete_order<T>(conn: &mut ConnettoConnection<T>, id: i64)
where
    T: connetto_core::traits::Transport,
    T::Error: core::fmt::Display,
{
    diesel::delete(orders::table.filter(orders::id.eq(id)))
        .execute(conn.conn())
        .expect("delete the order");
}

/// How many entries the receiver's own queue still holds.
fn pending_count<T>(conn: &mut ConnettoConnection<T>) -> i64
where
    T: connetto_core::traits::Transport,
    T::Error: core::fmt::Display,
{
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        count: i64,
    }
    let row: Count = diesel::sql_query("SELECT COUNT(*) AS count FROM _connetto_pending")
        .get_result(conn.conn())
        .expect("count the pending entries");
    row.count
}

/// A policy-passing author write lands, records its provenance, and raises
/// `ProvisionalApplied`.
#[tokio::test]
async fn a_policy_passing_author_write_lands() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;

    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    let out = recv
        .apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the entry");
    match &out {
        PeerApplyOutcome::Applied { rows } => {
            assert_eq!(rows.len(), 1);
            let record = &rows[0];
            assert_eq!(record.table, "orders");
            assert_eq!(record.key, vec![KeyValue::Int(1)]);
            assert_eq!(record.author, "author-a".as_bytes());
            assert_eq!(record.seq, 7);
            assert_eq!(
                record.account,
                connetto_test_harness::ids::user("peer-anna")
            );
            assert_eq!(record.state, ProvisionalState::Provisional);
        }
        other => panic!("the entry should apply, it {other:?}"),
    }
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "open".to_owned())]
    );
    let record = recv
        .provenance("orders", &[KeyValue::Int(1)])
        .expect("read the provenance")
        .expect("the row holds provenance");
    assert_eq!(record.author, "author-a".as_bytes());
    assert_eq!(record.seq, 7);
    let event = pump_to(&mut recv, |event| {
        matches!(event, ClientEvent::ProvisionalApplied { .. })
    })
    .await;
    match event {
        ClientEvent::ProvisionalApplied { author, seq, rows } => {
            assert_eq!(author, "author-a".as_bytes());
            assert_eq!(seq, 7);
            assert_eq!(rows.len(), 1);
        }
        other => panic!("the wrong event surfaced: {other:?}"),
    }
}

/// A write the author's identity may not make is refused whole: nothing of
/// the entry lands and `PeerWriteRefused` names its rows.
#[tokio::test]
async fn a_write_the_author_may_not_make_is_refused_whole() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| {
            insert_order(conn, 1, "peer-anna", "open");
            insert_order(conn, 2, "mallory", "open");
        }],
    )
    .await;

    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    let out = recv
        .apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the entry");
    match &out {
        PeerApplyOutcome::Refused { cause, rows } => {
            assert_eq!(*cause, PeerRefusal::Policy);
            assert_eq!(rows.len(), 2, "both ops are named: {rows:?}");
            for id in [1, 2] {
                assert!(
                    rows.contains(&("orders".to_owned(), vec![KeyValue::Int(id)])),
                    "order {id} is named: {rows:?}"
                );
            }
        }
        other => panic!("the entry should refuse, it {other:?}"),
    }
    // Neither op landed, the first one's among them.
    assert_eq!(order_rows(&mut recv), Vec::new());
    assert_eq!(
        recv.provisional_rows().expect("read the records"),
        Vec::new()
    );
    let event = pump_to(&mut recv, |event| {
        matches!(event, ClientEvent::PeerWriteRefused { .. })
    })
    .await;
    match event {
        ClientEvent::PeerWriteRefused { author, seq, .. } => {
            assert_eq!(author, "author-a".as_bytes());
            assert_eq!(seq, 7);
        }
        other => panic!("the wrong event surfaced: {other:?}"),
    }
}

/// A table whose `stamp` the kinds may not insert, defaulted to `fresh`.
const STAMPED_DDL: &str = "CREATE TABLE stamped (id INTEGER PRIMARY KEY, label TEXT NOT NULL, \
                           stamp TEXT NOT NULL DEFAULT 'fresh');";

/// The receiver's `stamped`, open to every person.
const STAMPED_SCHEMA: &str = "-- connetto:major 1\n \
                              CREATE TABLE stamped (id INTEGER PRIMARY KEY, label TEXT NOT NULL, \
                              stamp TEXT NOT NULL DEFAULT 'fresh'); \
                              ALTER TABLE stamped ENABLE ROW LEVEL SECURITY;";

/// Every person reads and writes every `stamped` row.
const STAMPED_POLICIES: &str =
    "CREATE POLICY stamped_open ON stamped FOR ALL USING (true) WITH CHECK (true);";

/// Insert one `stamped` row through the connection's capture, every column
/// named.
fn insert_stamped<T>(conn: &mut ConnettoConnection<T>, id: i64, label: &str, stamp: &str)
where
    T: connetto_core::traits::Transport,
    T::Error: core::fmt::Display,
{
    diesel::sql_query("INSERT INTO stamped (id, label, stamp) VALUES (?, ?, ?)")
        .bind::<diesel::sql_types::BigInt, _>(id)
        .bind::<diesel::sql_types::Text, _>(label)
        .bind::<diesel::sql_types::Text, _>(stamp)
        .execute(conn.conn())
        .expect("insert the stamped row");
}

/// The receiver's `stamped` rows, id order.
fn stamped_rows<T>(conn: &mut ConnettoConnection<T>) -> Vec<(i64, String, String)>
where
    T: connetto_core::traits::Transport,
    T::Error: core::fmt::Display,
{
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        id: i64,
        #[diesel(sql_type = diesel::sql_types::Text)]
        label: String,
        #[diesel(sql_type = diesel::sql_types::Text)]
        stamp: String,
    }
    diesel::sql_query("SELECT id, label, stamp FROM stamped ORDER BY id")
        .load::<Row>(conn.conn())
        .expect("read the stamped rows")
        .into_iter()
        .map(|row| (row.id, row.label, row.stamp))
        .collect()
}

/// A peer insert leaves out the columns the receiver's kind may not insert,
/// so the row takes their defaults. It lands when the author sent those
/// defaults and is refused when it sent anything else.
#[tokio::test]
async fn a_column_the_kind_may_not_insert_lands_only_at_its_default() {
    let [defaulted, forged] = captured(
        STAMPED_DDL,
        [
            &|conn| {
                insert_stamped(conn, 1, "one", "fresh");
            },
            &|conn| {
                insert_stamped(conn, 2, "two", "forged");
            },
        ],
    )
    .await;
    let roles = format!(
        "{}\nREVOKE INSERT ON stamped FROM anon, authenticated, bot_installation, bot, delegated;\n\
         GRANT INSERT (id, label) ON stamped TO anon, authenticated, bot_installation, bot, delegated;",
        connetto_test_harness::FIXTURE_ROLES
    );
    let (mut recv, _) = receiver_with_roles(STAMPED_SCHEMA, STAMPED_POLICIES, &roles).await;
    let a = author("author-a", "peer-anna", Some("*"));

    let out = recv
        .apply_peer_entry(&a, &manifest(7, &defaulted), &defaulted)
        .expect("apply the defaulted entry");
    assert!(
        matches!(out, PeerApplyOutcome::Applied { .. }),
        "the defaulted insert should land, it {out:?}"
    );
    let out = recv
        .apply_peer_entry(&a, &manifest(8, &forged), &forged)
        .expect("apply the forged entry");
    match &out {
        PeerApplyOutcome::Refused { cause, rows } => {
            assert_eq!(*cause, PeerRefusal::Policy);
            assert_eq!(rows, &vec![("stamped".to_owned(), vec![KeyValue::Int(2)])]);
        }
        other => panic!("the forged insert should refuse, it {other:?}"),
    }
    assert_eq!(
        stamped_rows(&mut recv),
        vec![(1, "one".to_owned(), "fresh".to_owned())]
    );
}

/// A table whose `kind`, declared ahead of `label`, SQLite computes.
const KINDED_DDL: &str = "CREATE TABLE kinded (id INTEGER PRIMARY KEY, \
                          kind TEXT NOT NULL GENERATED ALWAYS AS ('ownable') STORED, \
                          label TEXT NOT NULL);";

/// The receiver's `kinded`, open to every person.
const KINDED_SCHEMA: &str = "-- connetto:major 1\n \
                             CREATE TABLE kinded (id INTEGER PRIMARY KEY, \
                             kind TEXT NOT NULL GENERATED ALWAYS AS ('ownable') STORED, \
                             label TEXT NOT NULL); \
                             ALTER TABLE kinded ENABLE ROW LEVEL SECURITY;";

/// Every person reads and writes every `kinded` row.
const KINDED_POLICIES: &str =
    "CREATE POLICY kinded_open ON kinded FOR ALL USING (true) WITH CHECK (true);";

/// A capture carries no generated column, so a peer insert lays its values
/// over the columns after one in their own order and the receiver computes
/// the generated value again.
#[tokio::test]
async fn a_generated_column_the_capture_leaves_out_is_computed_again() {
    #[derive(diesel::QueryableByName)]
    struct Row {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        id: i64,
        #[diesel(sql_type = diesel::sql_types::Text)]
        kind: String,
        #[diesel(sql_type = diesel::sql_types::Text)]
        label: String,
    }
    let [body] = captured(
        KINDED_DDL,
        [&|conn| {
            diesel::sql_query("INSERT INTO kinded (id, label) VALUES (1, 'one')")
                .execute(conn.conn())
                .expect("insert the kinded row");
        }],
    )
    .await;
    let (mut recv, _) = receiver(KINDED_SCHEMA, KINDED_POLICIES).await;

    let out = recv
        .apply_peer_entry(
            &author("author-a", "peer-anna", Some("*")),
            &manifest(7, &body),
            &body,
        )
        .expect("apply the entry");
    assert!(
        matches!(out, PeerApplyOutcome::Applied { .. }),
        "the insert should land, it {out:?}"
    );
    let rows: Vec<(i64, String, String)> =
        diesel::sql_query("SELECT id, kind, label FROM kinded ORDER BY id")
            .load::<Row>(recv.conn())
            .expect("read the kinded rows")
            .into_iter()
            .map(|row| (row.id, row.kind, row.label))
            .collect();
    assert_eq!(rows, vec![(1, "ownable".to_owned(), "one".to_owned())]);
}

/// A bot author is held to the bot list its certificate carries, and a
/// certificate that carries none fails closed.
#[tokio::test]
async fn a_bot_author_is_judged_by_its_certificate_bot_list() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| write_board(conn, 1, "from a bot", true)],
    )
    .await;
    let row = || manifest(7, &body);

    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let allowed = author("bot-a", "bot-a", Some("boards:insert,boards:read"));
    let out = recv
        .apply_peer_entry(&allowed, &row(), &body)
        .expect("apply the entry");
    assert!(
        matches!(out, PeerApplyOutcome::Applied { .. }),
        "the list grants the insert"
    );
    assert_eq!(board_rows(&mut recv), vec![(1, "from a bot".to_owned())]);

    for list in [Some("boards:read"), None] {
        let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
        let out = recv
            .apply_peer_entry(&author("bot-a", "bot-a", list), &row(), &body)
            .expect("apply the entry");
        assert!(
            matches!(
                out,
                PeerApplyOutcome::Refused {
                    cause: PeerRefusal::Policy,
                    ..
                }
            ),
            "{list:?} refuses the insert"
        );
        assert_eq!(board_rows(&mut recv), Vec::new());
    }
}

/// A key the receiver's own unsent write holds keeps the receiver's value,
/// the author is recorded displaced, and the rest of the entry applies.
/// `queued` says whether the receiver's write was pushed into its queue
/// first or still sits in the outbox, which the apply queues itself.
async fn receiver_owned_key_keeps_the_receiver_value(queued: bool) {
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    insert_order(&mut recv, 2, "r77", "mine");
    if queued {
        recv.flush().await.expect("queue the receiver's write");
    }

    let [body] = captured(
        PLAIN_DDL,
        [&|conn| {
            insert_order(conn, 2, "peer-anna", "theirs");
            insert_order(conn, 3, "peer-anna", "theirs");
        }],
    )
    .await;

    let a = author("author-a", "peer-anna", Some("*"));
    let out = recv
        .apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the entry");
    assert!(matches!(out, PeerApplyOutcome::Applied { .. }));
    assert_eq!(
        order_rows(&mut recv),
        vec![
            (2, user("r77"), "mine".to_owned()),
            (3, user("peer-anna"), "theirs".to_owned()),
        ]
    );
    let rows = recv.provisional_rows().expect("read the records");
    let held =
        provenance_of(&rows, "orders", &[KeyValue::Int(2)]).expect("the held key holds a record");
    assert_eq!(held.seq, 1, "the record names the receiver's queued write");
    assert_eq!(held.displaced_author, Some("author-a".as_bytes().to_vec()));
    assert_eq!(held.displaced_seq, Some(7));
    assert_eq!(held.state, ProvisionalState::Provisional);
    let landed =
        provenance_of(&rows, "orders", &[KeyValue::Int(3)]).expect("the other key holds a record");
    assert_eq!(landed.author, "author-a".as_bytes());
    assert_eq!(landed.displaced_author, None);
    assert_eq!(
        pending_count(&mut recv),
        1,
        "the receiver's write is queued once, and the author's ops are not"
    );
}

#[tokio::test]
async fn a_receiver_owned_key_keeps_the_receiver_value() {
    receiver_owned_key_keeps_the_receiver_value(true).await;
}

#[tokio::test]
async fn a_receiver_write_still_in_the_outbox_keeps_its_key() {
    receiver_owned_key_keeps_the_receiver_value(false).await;
}

/// A second author over a first author's provisional row records the first
/// as displaced, and retracting the second restores the first's value and
/// provenance from the first's stored entry.
#[tokio::test]
async fn a_second_author_displaces_the_first_and_a_retraction_restores_it() {
    let [first, second] = captured(
        PLAIN_DDL,
        [&|conn| write_board(conn, 1, "anna's", true), &|conn| {
            write_board(conn, 1, "bob's", false);
        }],
    )
    .await;

    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    let b = author("author-b", "peer-bob", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &first), &first)
        .expect("apply the first entry");
    recv.apply_peer_entry(&b, &manifest(8, &second), &second)
        .expect("apply the second entry");
    assert_eq!(board_rows(&mut recv), vec![(1, "bob's".to_owned())]);
    let rows = recv.provisional_rows().expect("read the records");
    let record = provenance_of(&rows, "boards", &[KeyValue::Int(1)]).expect("a record");
    assert_eq!(record.author, "author-b".as_bytes());
    assert_eq!(record.seq, 8);
    assert_eq!(
        record.displaced_author,
        Some("author-a".as_bytes().to_vec())
    );
    assert_eq!(record.displaced_seq, Some(7));

    recv.retract_peer_entry(
        &b.key_id,
        &Retraction {
            seq: 8,
            cause: RetractCause::Conflict,
        },
    )
    .expect("retract the second entry");
    assert_eq!(
        board_rows(&mut recv),
        vec![(1, "anna's".to_owned())],
        "the inversion restores the first author's value"
    );
    let rows = recv.provisional_rows().expect("read the records");
    let record = provenance_of(&rows, "boards", &[KeyValue::Int(1)])
        .expect("the first author's provenance is restored");
    assert_eq!(record.author, "author-a".as_bytes());
    assert_eq!(record.seq, 7);
    assert_eq!(
        record.account,
        connetto_test_harness::ids::user("peer-anna")
    );
    assert_eq!(record.state, ProvisionalState::Provisional);
    assert_eq!(record.displaced_author, None);
    // The retraction took its entry and left the first author's.
    let entries = stored_entries(&mut recv);
    assert_eq!(entries, vec![("author-a".as_bytes().to_vec(), 7)]);
    let event = pump_to(&mut recv, |event| {
        matches!(event, ClientEvent::ProvisionalRetracted { .. })
    })
    .await;
    match event {
        ClientEvent::ProvisionalRetracted {
            author,
            seq,
            cause,
            rows,
        } => {
            assert_eq!(author, "author-b".as_bytes());
            assert_eq!(seq, 8);
            assert_eq!(cause, RetractCause::Conflict);
            assert_eq!(rows, vec![("boards".to_owned(), vec![KeyValue::Int(1)])]);
        }
        other => panic!("the wrong event surfaced: {other:?}"),
    }
}

/// Retraction inverts a stored delete from the changeset's old values,
/// raises `ProvisionalRetracted` with its cause, and the provisional delete's
/// record outlives the row it describes.
#[tokio::test]
async fn a_retraction_inverts_a_delete_and_names_its_cause() {
    let [inserted, deleted] = captured(
        PLAIN_DDL,
        [
            &|conn| insert_order(conn, 1, "peer-anna", "open"),
            &|conn| delete_order(conn, 1),
        ],
    )
    .await;

    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &inserted), &inserted)
        .expect("apply the insert");
    recv.apply_peer_entry(&a, &manifest(9, &deleted), &deleted)
        .expect("apply the delete");
    assert_eq!(order_rows(&mut recv), Vec::new());
    // The delete's record stays, so a retraction can restore the row.
    let rows = recv.provisional_rows().expect("read the records");
    let record = provenance_of(&rows, "orders", &[KeyValue::Int(1)]).expect("the delete's record");
    assert_eq!(record.author, "author-a".as_bytes());
    assert_eq!(record.seq, 9);

    recv.retract_peer_entry(
        &a.key_id,
        &Retraction {
            seq: 9,
            cause: RetractCause::Abandoned,
        },
    )
    .expect("retract the delete");
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "open".to_owned())],
        "the inversion restores the deleted row"
    );
    let rows = recv.provisional_rows().expect("read the records");
    assert!(
        provenance_of(&rows, "orders", &[KeyValue::Int(1)]).is_none(),
        "the inverted key keeps no record"
    );
    let entries = stored_entries(&mut recv);
    assert_eq!(entries, vec![("author-a".as_bytes().to_vec(), 7)]);
    let event = pump_to(&mut recv, |event| {
        matches!(event, ClientEvent::ProvisionalRetracted { .. })
    })
    .await;
    match event {
        ClientEvent::ProvisionalRetracted {
            author, seq, cause, ..
        } => {
            assert_eq!(author, "author-a".as_bytes());
            assert_eq!(seq, 9);
            assert_eq!(cause, RetractCause::Abandoned);
        }
        other => panic!("the wrong event surfaced: {other:?}"),
    }
}

/// The displaced author's retraction inverts nothing, no record naming it
/// being left, and the holder's retraction then stands its inversion back,
/// the displaced entry being gone the key keeps no record; a retraction of
/// an entry the receiver never stored raises nothing.
#[tokio::test]
async fn a_retraction_with_the_displaced_entry_gone_keeps_no_record() {
    let [first, second] = captured(
        PLAIN_DDL,
        [&|conn| write_board(conn, 1, "anna's", true), &|conn| {
            write_board(conn, 1, "bob's", false);
        }],
    )
    .await;

    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    let b = author("author-b", "peer-bob", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &first), &first)
        .expect("apply the first entry");
    recv.apply_peer_entry(&b, &manifest(8, &second), &second)
        .expect("apply the second entry");
    // The key's record names the second entry, the first author displaced,
    // so the first author's retraction inverts nothing and raises nothing.
    recv.retract_peer_entry(
        &a.key_id,
        &Retraction {
            seq: 7,
            cause: RetractCause::Abandoned,
        },
    )
    .expect("retract the first entry");
    let quiet = drain_quiet(&mut recv, Duration::from_millis(50)).await;
    assert!(
        !quiet
            .iter()
            .any(|event| matches!(event, ClientEvent::ProvisionalRetracted { .. })),
        "the displaced author's retraction inverts nothing"
    );
    // The holder's retraction inverts the update, the row standing back to
    // the first author's value, and the displaced entry being gone the key
    // keeps no record.
    recv.retract_peer_entry(
        &b.key_id,
        &Retraction {
            seq: 8,
            cause: RetractCause::Abandoned,
        },
    )
    .expect("retract the second entry");
    assert_eq!(
        board_rows(&mut recv),
        vec![(1, "anna's".to_owned())],
        "the inversion stands the first author's row back"
    );
    let rows = recv.provisional_rows().expect("read the records");
    assert!(
        provenance_of(&rows, "boards", &[KeyValue::Int(1)]).is_none(),
        "the inverted key keeps no record"
    );
    let event = pump_to(&mut recv, |event| {
        matches!(event, ClientEvent::ProvisionalRetracted { .. })
    })
    .await;
    match event {
        ClientEvent::ProvisionalRetracted {
            author,
            seq,
            cause,
            rows,
        } => {
            assert_eq!(author, "author-b".as_bytes());
            assert_eq!(seq, 8);
            assert_eq!(cause, RetractCause::Abandoned);
            assert_eq!(rows, vec![("boards".to_owned(), vec![KeyValue::Int(1)])]);
        }
        other => panic!("the wrong event surfaced: {other:?}"),
    }
    // A retraction of an entry the receiver never stored does nothing and
    // raises nothing.
    recv.retract_peer_entry(
        &a.key_id,
        &Retraction {
            seq: 7,
            cause: RetractCause::Abandoned,
        },
    )
    .expect("retract the first entry again");
    let quiet = drain_quiet(&mut recv, Duration::from_millis(50)).await;
    assert!(
        !quiet
            .iter()
            .any(|event| matches!(event, ClientEvent::ProvisionalRetracted { .. })),
        "a missing entry raises nothing"
    );
}

/// A body whose digest disagrees with the manifest row is refused, and an
/// entry captured under another major is skipped without an event.
#[tokio::test]
async fn a_digest_mismatch_is_refused_and_another_major_is_skipped() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;
    let a = author("author-a", "peer-anna", Some("*"));

    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let mut row = manifest(7, &body);
    row.digest[0] ^= 0xFF;
    let out = recv
        .apply_peer_entry(&a, &row, &body)
        .expect("apply the entry");
    assert!(matches!(
        out,
        PeerApplyOutcome::Refused {
            cause: PeerRefusal::DigestMismatch,
            ..
        }
    ));
    assert_eq!(order_rows(&mut recv), Vec::new());
    let entries = stored_entries(&mut recv);
    assert_eq!(entries, Vec::new());

    let row = ManifestRow {
        major: Major::new(2).expect("major 2"),
        ..manifest(7, &body)
    };
    let out = recv
        .apply_peer_entry(&a, &row, &body)
        .expect("apply the entry");
    assert!(matches!(out, PeerApplyOutcome::Skipped));
    assert_eq!(order_rows(&mut recv), Vec::new());
    let quiet = drain_quiet(&mut recv, Duration::from_millis(50)).await;
    assert!(
        !quiet.iter().any(|event| {
            matches!(
                event,
                ClientEvent::ProvisionalApplied { .. } | ClientEvent::PeerWriteRefused { .. }
            )
        }),
        "a skipped entry raises nothing"
    );
}

/// The outbox never records a peer write, so a push queues nothing as the
/// receiver's own.
#[tokio::test]
async fn a_peer_write_never_enters_the_receiver_queue() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;

    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the entry");
    assert_eq!(
        recv.push().await.expect("push what the outbox holds"),
        None,
        "the outbox held nothing to push"
    );
    assert_eq!(pending_count(&mut recv), 0);
    assert_eq!(recv.unsynced().len(), 0);
}

/// Adjudication at a frontier moves the frontier's records to adjudicated
/// and retains the entries at or below it, leaving a newer entry alone.
#[tokio::test]
async fn adjudication_at_a_frontier_moves_records_and_retains_entries() {
    let [first, second] = captured(
        PLAIN_DDL,
        [
            &|conn| insert_order(conn, 1, "peer-anna", "open"),
            &|conn| update_order(conn, 1, "peer-anna", "closed"),
        ],
    )
    .await;

    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    hold_cursor(&mut recv, &a.key_id);
    recv.apply_peer_entry(&a, &manifest(7, &first), &first)
        .expect("apply the first entry");
    recv.apply_peer_entry(&a, &manifest(8, &second), &second)
        .expect("apply the second entry");

    // A frontier below the newest entry adjudicates it only.
    recv.adjudicate_peer_frontier(&a.key_id, 7)
        .expect("adjudicate at 7");
    let rows = recv.provisional_rows().expect("read the records");
    let record = provenance_of(&rows, "orders", &[KeyValue::Int(1)]).expect("the record");
    assert_eq!(record.author, "author-a".as_bytes());
    assert_eq!(
        record.seq, 8,
        "the newer entry's record still awaits a verdict"
    );
    assert_eq!(record.state, ProvisionalState::Provisional);
    let entries = stored_entries(&mut recv);
    assert_eq!(entries, vec![("author-a".as_bytes().to_vec(), 8)]);

    recv.adjudicate_peer_frontier(&a.key_id, 8)
        .expect("adjudicate at 8");
    let rows = recv.provisional_rows().expect("read the records");
    let record = provenance_of(&rows, "orders", &[KeyValue::Int(1)]).expect("the record");
    assert_eq!(record.state, ProvisionalState::Adjudicated);
    assert_eq!(
        held_entries(&mut recv),
        vec![
            ("author-a".as_bytes().to_vec(), 7, HeldState::Retained),
            ("author-a".as_bytes().to_vec(), 8, HeldState::Retained),
        ]
    );
    // The rows stay: adjudication hands them to ordinary coverage.
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "closed".to_owned())]
    );
}

/// Serve subscription `a` a snapshot of `rows` ending at `cursor`, and pump
/// until its end lands.
async fn deliver_snapshot(
    recv: &mut ConnettoConnection<Script>,
    server: &Script,
    rows: &[(i64, &str, &str)],
    cursor: u8,
) {
    server.say(IncomingFrame::Control(ControlMessage::SnapshotBegin(
        SnapshotBegin {
            sub_id: "a".to_owned(),
        },
    )));
    server.say(IncomingFrame::Bulk(BulkMessage::SnapshotPatch(
        SnapshotPatch::new("a".to_owned(), orders_payload(rows)),
    )));
    server.say(IncomingFrame::Control(ControlMessage::SnapshotEnd(
        SnapshotEnd {
            sub_id: "a".to_owned(),
            cursor: cursor_byte(cursor),
        },
    )));
    pump_to(
        recv,
        |event| matches!(event, ClientEvent::SnapshotEnd { sub_id, .. } if sub_id == "a"),
    )
    .await;
}

/// A full resync keeps the rows while its replacement streams. At the
/// replacement's end the pass takes what nothing holds, and the re-apply
/// brings the peer entries back with provenance, ahead of the receiver's
/// own unsent writes.
#[tokio::test]
async fn a_resync_reapplies_stored_entries_ahead_of_the_pending_writes() {
    let (mut recv, server) = receiver(POLICY_SCHEMA, POLICIES).await;
    recv.subscribe("a", "SELECT * FROM orders")
        .await
        .expect("subscribe");
    deliver_snapshot(&mut recv, &server, &[(9, "r77", "kept")], 1).await;

    // The receiver's own unsent write, held ahead of the peer apply.
    insert_order(&mut recv, 2, "r77", "mine");
    recv.flush().await.expect("queue the receiver's write");

    let [first, second] = captured(
        PLAIN_DDL,
        [
            &|conn| {
                insert_order(conn, 1, "peer-anna", "open");
                insert_order(conn, 2, "peer-anna", "theirs");
            },
            &|conn| insert_order(conn, 3, "peer-bob", "open"),
        ],
    )
    .await;

    let a = author("author-a", "peer-anna", Some("*"));
    let b = author("author-b", "peer-bob", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &first), &first)
        .expect("apply the first entry");
    recv.apply_peer_entry(&b, &manifest(8, &second), &second)
        .expect("apply the second entry");
    let positions: Vec<i64> = _connetto_peer_entry::table
        .select(_connetto_peer_entry::position)
        .load(recv.conn())
        .expect("read the positions");
    assert_eq!(positions, vec![1, 2]);

    // The rows stay on screen while the replacement streams.
    server.say(IncomingFrame::Control(ControlMessage::FullResyncRequired(
        FullResyncRequired {
            sub_id: "a".to_owned(),
            reason: FullResyncReason::CursorBeyondHistory,
        },
    )));
    pump_to(&mut recv, |event| {
        matches!(event, ClientEvent::FullResync { .. })
    })
    .await;
    assert_eq!(
        order_rows(&mut recv),
        vec![
            (1, user("peer-anna"), "open".to_owned()),
            (2, user("r77"), "mine".to_owned()),
            (3, user("peer-bob"), "open".to_owned()),
            (9, user("r77"), "kept".to_owned()),
        ]
    );

    // The replacement snapshot, empty, then the re-apply at its end.
    deliver_snapshot(&mut recv, &server, &[], 2).await;
    pump_to(&mut recv, |event| {
        matches!(event, ClientEvent::ProvisionalApplied { .. })
    })
    .await;

    // The peer rows are back with provenance, the receiver's own write back
    // on top of the key the peer entry also claimed.
    assert_eq!(
        order_rows(&mut recv),
        vec![
            (1, user("peer-anna"), "open".to_owned()),
            (2, user("r77"), "mine".to_owned()),
            (3, user("peer-bob"), "open".to_owned()),
        ]
    );
    let rows = recv.provisional_rows().expect("read the records");
    let one =
        provenance_of(&rows, "orders", &[KeyValue::Int(1)]).expect("the first entry's record");
    assert_eq!(one.author, "author-a".as_bytes());
    assert_eq!(one.seq, 7);
    let two = provenance_of(&rows, "orders", &[KeyValue::Int(2)]).expect("the held key's record");
    assert_eq!(two.displaced_author, Some("author-a".as_bytes().to_vec()));
    assert_eq!(two.displaced_seq, Some(7));
    let three =
        provenance_of(&rows, "orders", &[KeyValue::Int(3)]).expect("the second entry's record");
    assert_eq!(three.author, "author-b".as_bytes());
    assert_eq!(three.seq, 8);
    // The re-apply kept each entry's position.
    let entries: Vec<(Vec<u8>, i64, i64)> = _connetto_peer_entry::table
        .select((
            _connetto_peer_entry::author,
            _connetto_peer_entry::seq,
            _connetto_peer_entry::position,
        ))
        .order(_connetto_peer_entry::position.asc())
        .load(recv.conn())
        .expect("read the entries");
    assert_eq!(
        entries,
        vec![
            ("author-a".as_bytes().to_vec(), 7, 1),
            ("author-b".as_bytes().to_vec(), 8, 2),
        ]
    );
    // The receiver's own un-acked write never left its queue.
    assert_eq!(pending_count(&mut recv), 1);
}

/// Overwrite every stored entry's body with `body`.
fn rewrite_stored_bodies<T>(conn: &mut ConnettoConnection<T>, body: &[u8])
where
    T: connetto_core::traits::Transport,
    T::Error: core::fmt::Display,
{
    diesel::sql_query("UPDATE _connetto_peer_entry SET changeset = ?")
        .bind::<diesel::sql_types::Binary, _>(body)
        .execute(conn.conn())
        .expect("rewrite the stored bodies");
}

/// Retracting a provisional insert takes the row away with its record and
/// its entry, and names the row in `ProvisionalRetracted`.
#[tokio::test]
async fn a_retraction_of_an_insert_takes_the_row_away() {
    let bodies = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &bodies[0]), &bodies[0])
        .expect("apply the insert");
    recv.retract_peer_entry(
        &a.key_id,
        &Retraction {
            seq: 7,
            cause: RetractCause::Abandoned,
        },
    )
    .expect("retract the insert");
    assert_eq!(order_rows(&mut recv), Vec::new());
    assert_eq!(
        recv.provisional_rows().expect("read the records"),
        Vec::new()
    );
    assert_eq!(stored_entries(&mut recv), Vec::new());
    let event = pump_to(&mut recv, |event| {
        matches!(event, ClientEvent::ProvisionalRetracted { .. })
    })
    .await;
    let ClientEvent::ProvisionalRetracted { rows, .. } = event else {
        unreachable!("pump_to returns the event it matched");
    };
    assert_eq!(rows, vec![("orders".to_owned(), vec![KeyValue::Int(1)])]);
}

/// The receiver's source for an `orders` table each person reads and
/// writes only their own rows of.
const OWNED_ORDERS_SCHEMA: &str = "-- connetto:major 1\n \
                                   CREATE TABLE orders (id INTEGER PRIMARY KEY, \
                                   owner UUID NOT NULL, status TEXT NOT NULL); \
                                   ALTER TABLE orders ENABLE ROW LEVEL SECURITY;";

/// Each person reads and writes only the orders they own.
const OWNED_ORDERS_POLICIES: &str = "CREATE POLICY orders_owned ON orders \
                                     USING (owner = NULLIF(current_setting('app.user_id', true), '')::uuid) \
                                     WITH CHECK (owner = NULLIF(current_setting('app.user_id', true), '')::uuid);";

/// A retraction of a person's insert takes the row away on a receiver that
/// cannot read it, since the author's own policies judged the insert.
#[tokio::test]
async fn a_retraction_takes_away_a_row_the_receiver_cannot_read() {
    #[derive(diesel::QueryableByName)]
    struct Count {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        count: i64,
    }
    /// The rows the backing table stores, whoever may read them.
    fn stored_orders<T>(conn: &mut ConnettoConnection<T>) -> i64
    where
        T: connetto_core::traits::Transport,
        T::Error: core::fmt::Display,
    {
        diesel::sql_query("SELECT COUNT(*) AS count FROM orders_rls")
            .get_result::<Count>(conn.conn())
            .expect("count the stored orders")
            .count
    }

    let [body] = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;
    let (mut recv, _) = receiver(OWNED_ORDERS_SCHEMA, OWNED_ORDERS_POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    let outcome = recv
        .apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the insert");
    assert!(
        matches!(outcome, PeerApplyOutcome::Applied { .. }),
        "the author may insert its own order: {outcome:?}"
    );
    assert_eq!(stored_orders(&mut recv), 1, "the author's order lands");
    recv.retract_peer_entry(
        &a.key_id,
        &Retraction {
            seq: 7,
            cause: RetractCause::Abandoned,
        },
    )
    .expect("retract the insert");
    assert_eq!(stored_orders(&mut recv), 0, "the retraction takes it away");
    assert_eq!(
        recv.provisional_rows().expect("read the records"),
        Vec::new()
    );
    assert_eq!(stored_entries(&mut recv), Vec::new());
}

/// An author may neither update nor delete a row another person owns, and
/// the owner's row and record stand as they were.
#[tokio::test]
async fn an_update_or_delete_of_another_owners_row_is_refused() {
    let updated = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-bob", "open"), &|conn| {
            update_order(conn, 1, "peer-bob", "taken");
        }],
    )
    .await;
    // The delete is captured off the row as the receiver holds it, so only
    // the policy stands between it and the row.
    let deleted = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-bob", "open"), &|conn| {
            delete_order(conn, 1);
        }],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let anna = author("author-a", "peer-anna", Some("*"));
    let bob = author("author-b", "peer-bob", Some("*"));
    recv.apply_peer_entry(&bob, &manifest(4, &updated[0]), &updated[0])
        .expect("apply bob's insert");
    for (seq, body) in [(7, &updated[1]), (8, &deleted[1])] {
        let out = recv
            .apply_peer_entry(&anna, &manifest(seq, body), body)
            .expect("apply anna's entry");
        assert!(
            matches!(
                out,
                PeerApplyOutcome::Refused {
                    cause: PeerRefusal::Policy,
                    ..
                }
            ),
            "anna's entry {seq} is refused, it {out:?}"
        );
        assert_eq!(
            order_rows(&mut recv),
            vec![(1, user("peer-bob"), "open".to_owned())]
        );
        let rows = recv.provisional_rows().expect("read the records");
        let record = provenance_of(&rows, "orders", &[KeyValue::Int(1)]).expect("bob's record");
        assert_eq!(record.author, "author-b".as_bytes());
    }
    assert_eq!(
        stored_entries(&mut recv),
        vec![("author-b".as_bytes().to_vec(), 4)]
    );
}

/// A delete of a row the receiver never held is refused, since nothing it
/// holds stands behind it.
#[tokio::test]
async fn a_delete_of_a_row_the_receiver_never_held_is_refused() {
    let bodies = captured(
        PLAIN_DDL,
        [
            &|conn| insert_order(conn, 1, "peer-anna", "open"),
            &|conn| delete_order(conn, 1),
        ],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    let out = recv
        .apply_peer_entry(&a, &manifest(8, &bodies[1]), &bodies[1])
        .expect("apply the delete");
    assert!(
        matches!(
            out,
            PeerApplyOutcome::Refused {
                cause: PeerRefusal::Policy,
                ..
            }
        ),
        "the delete is refused, it {out:?}"
    );
    assert_eq!(stored_entries(&mut recv), Vec::new());
}

/// An entry naming a table this build does not declare fails the apply, and
/// nothing of it lands.
#[tokio::test]
async fn an_entry_naming_a_table_the_receiver_lacks_fails_whole() {
    let bodies = captured(
        PLAIN_DDL,
        [&|conn| {
            insert_order(conn, 1, "peer-anna", "open");
            conn.conn()
                .batch_execute("INSERT INTO notes (id, body) VALUES (1, 'x')")
                .expect("insert the note");
        }],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    let err = recv
        .apply_peer_entry(&a, &manifest(7, &bodies[0]), &bodies[0])
        .expect_err("the receiver has no notes table");
    assert!(
        err.to_string().contains("notes"),
        "the failure names it: {err}"
    );
    assert_eq!(order_rows(&mut recv), Vec::new());
    assert_eq!(
        recv.provisional_rows().expect("read the records"),
        Vec::new()
    );
    assert_eq!(stored_entries(&mut recv), Vec::new());
}

/// A body that is not a captured changeset fails the apply before anything
/// runs, whether it does not parse or is a patchset.
#[tokio::test]
async fn a_body_that_is_no_captured_changeset_fails_the_apply() {
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    let patch = orders_patch(&[(1, "peer-anna", "open")]);
    for (body, says) in [
        (b"not a changeset".to_vec(), "parsing a peer entry"),
        (patch, "must be a captured changeset"),
    ] {
        let err = recv
            .apply_peer_entry(&a, &manifest(7, &body), &body)
            .expect_err("the body is no changeset");
        assert!(err.to_string().contains(says), "{says}: {err}");
    }
    assert_eq!(order_rows(&mut recv), Vec::new());
    assert_eq!(stored_entries(&mut recv), Vec::new());
}

/// A stored entry whose body is no captured changeset fails its retraction,
/// leaving the row, its record and the entry in place.
#[tokio::test]
async fn a_stored_body_that_is_no_captured_changeset_fails_the_retraction() {
    let bodies = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &bodies[0]), &bodies[0])
        .expect("apply the insert");
    let retraction = Retraction {
        seq: 7,
        cause: RetractCause::Abandoned,
    };
    for (body, says) in [
        (b"not a changeset".to_vec(), "parsing a stored peer entry"),
        (
            orders_patch(&[(1, "peer-anna", "open")]),
            "must be a captured changeset",
        ),
    ] {
        rewrite_stored_bodies(&mut recv, &body);
        let err = recv
            .retract_peer_entry(&a.key_id, &retraction)
            .expect_err("the stored body is no changeset");
        assert!(err.to_string().contains(says), "{says}: {err}");
        assert_eq!(
            order_rows(&mut recv),
            vec![(1, user("peer-anna"), "open".to_owned())]
        );
        assert_eq!(recv.provisional_rows().expect("read the records").len(), 1);
        assert_eq!(
            stored_entries(&mut recv),
            vec![("author-a".as_bytes().to_vec(), 7)]
        );
    }
}

/// An entry whose bookkeeping cannot be written fails the apply and rolls
/// its rows back, and the same entry applies once the store takes writes.
#[tokio::test]
async fn a_failed_entry_write_rolls_the_apply_back() {
    let bodies = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    recv.conn()
        .batch_execute(
            "CREATE TEMP TRIGGER refuse_entry BEFORE INSERT ON main._connetto_peer_entry \
             BEGIN SELECT RAISE(ABORT, 'the entry store is full'); END;",
        )
        .expect("refuse the entry write");
    let a = author("author-a", "peer-anna", Some("*"));
    let row = manifest(7, &bodies[0]);
    let err = recv
        .apply_peer_entry(&a, &row, &bodies[0])
        .expect_err("the entry cannot be stored");
    assert!(
        err.to_string().contains("the entry store is full"),
        "the failure is the store's: {err}"
    );
    assert_eq!(order_rows(&mut recv), Vec::new());
    assert_eq!(
        recv.provisional_rows().expect("read the records"),
        Vec::new()
    );

    recv.conn()
        .batch_execute("DROP TRIGGER refuse_entry")
        .expect("take entry writes again");
    let out = recv
        .apply_peer_entry(&a, &row, &bodies[0])
        .expect("apply the entry");
    assert!(matches!(out, PeerApplyOutcome::Applied { .. }), "{out:?}");
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "open".to_owned())]
    );
}

/// A retraction or an adjudication whose entry cannot be deleted fails and
/// leaves the row, its provisional record and the entry as they were.
#[tokio::test]
async fn a_verdict_whose_entry_cannot_go_changes_nothing() {
    let bodies = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &bodies[0]), &bodies[0])
        .expect("apply the insert");
    recv.conn()
        .batch_execute(
            "CREATE TEMP TRIGGER keep_entry BEFORE DELETE ON main._connetto_peer_entry \
             BEGIN SELECT RAISE(ABORT, 'the entries are pinned'); END;",
        )
        .expect("pin the entries");
    let retracted = recv.retract_peer_entry(
        &a.key_id,
        &Retraction {
            seq: 7,
            cause: RetractCause::Abandoned,
        },
    );
    let adjudicated = recv.adjudicate_peer_frontier(&a.key_id, 7);
    for (verdict, result) in [("retraction", retracted), ("adjudication", adjudicated)] {
        let err = result.expect_err("the entry cannot go");
        assert!(
            err.to_string().contains("the entries are pinned"),
            "the {verdict} fails on the store: {err}"
        );
    }
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "open".to_owned())]
    );
    let rows = recv.provisional_rows().expect("read the records");
    let record = provenance_of(&rows, "orders", &[KeyValue::Int(1)]).expect("the record");
    assert_eq!(record.state, ProvisionalState::Provisional);
    assert_eq!(
        stored_entries(&mut recv),
        vec![("author-a".as_bytes().to_vec(), 7)]
    );
}

/// A provisional holding the store refuses to write or delete fails the
/// apply, the retraction, the adjudication and a server write's
/// confirmation alike, each leaving the rows, the records and the entries
/// as they were.
#[tokio::test]
async fn a_holding_the_store_refuses_fails_every_peer_step() {
    let [order, board] = captured(
        PLAIN_DDL,
        [
            &|conn| insert_order(conn, 1, "peer-anna", "open"),
            &|conn| write_board(conn, 1, "anna's", true),
        ],
    )
    .await;
    let (mut recv, server) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &order), &order)
        .expect("apply the insert");
    recv.conn()
        .batch_execute(
            "CREATE TEMP TRIGGER keep_holdings_in BEFORE INSERT ON main._connetto_holding \
             BEGIN SELECT RAISE(ABORT, 'the holdings are pinned'); END; \
             CREATE TEMP TRIGGER keep_holdings_out BEFORE DELETE ON main._connetto_holding \
             BEGIN SELECT RAISE(ABORT, 'the holdings are pinned'); END;",
        )
        .expect("pin the holdings");
    let applied = recv
        .apply_peer_entry(&a, &manifest(8, &board), &board)
        .map(|_| ());
    let retracted = recv.retract_peer_entry(
        &a.key_id,
        &Retraction {
            seq: 7,
            cause: RetractCause::Abandoned,
        },
    );
    let adjudicated = recv.adjudicate_peer_frontier(&a.key_id, 7);
    server.say(IncomingFrame::Bulk(BulkMessage::LivePatch(LivePatch::new(
        "ended".to_owned(),
        cursor_byte(1),
        orders_payload(&[(1, "peer-anna", "open")]),
    ))));
    // The first apply's notice is queued ahead of the patch.
    let confirmed = loop {
        match recv.pump_one().await {
            Ok(ClientEvent::LivePatch { .. }) => break Ok(()),
            Ok(ClientEvent::Closed) => panic!("closed before the patch"),
            Ok(_) => {}
            Err(err) => break Err(err),
        }
    };
    for (step, result) in [
        ("apply", applied),
        ("retraction", retracted),
        ("adjudication", adjudicated),
        ("confirmation", confirmed),
    ] {
        let err = result.expect_err("the holding cannot change");
        assert!(
            err.to_string().contains("the holdings are pinned"),
            "the {step} fails on the store: {err}"
        );
    }
    assert_eq!(board_rows(&mut recv), Vec::new());
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "open".to_owned())]
    );
    let rows = recv.provisional_rows().expect("read the records");
    let record = provenance_of(&rows, "orders", &[KeyValue::Int(1)]).expect("the record");
    assert_eq!(record.state, ProvisionalState::Provisional);
    assert_eq!(
        stored_entries(&mut recv),
        vec![("author-a".as_bytes().to_vec(), 7)]
    );
}

/// A provisional record the store refuses to write fails the apply, the
/// retraction and the adjudication alike, and each leaves the rows, the
/// records and the entries as they were.
#[tokio::test]
async fn a_record_the_store_refuses_fails_the_apply_and_the_verdicts() {
    let bodies = captured(
        PLAIN_DDL,
        [
            &|conn| insert_order(conn, 1, "peer-anna", "open"),
            &|conn| write_board(conn, 1, "anna's", true),
        ],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &bodies[0]), &bodies[0])
        .expect("apply the insert");
    recv.conn()
        .batch_execute(
            "CREATE TEMP TRIGGER keep_records_in BEFORE INSERT ON main._connetto_provisional \
             BEGIN SELECT RAISE(ABORT, 'the records are pinned'); END; \
             CREATE TEMP TRIGGER keep_records_as BEFORE UPDATE ON main._connetto_provisional \
             BEGIN SELECT RAISE(ABORT, 'the records are pinned'); END; \
             CREATE TEMP TRIGGER keep_records_out BEFORE DELETE ON main._connetto_provisional \
             BEGIN SELECT RAISE(ABORT, 'the records are pinned'); END;",
        )
        .expect("pin the records");
    let applied = recv
        .apply_peer_entry(&a, &manifest(8, &bodies[1]), &bodies[1])
        .map(|_| ());
    let retracted = recv.retract_peer_entry(
        &a.key_id,
        &Retraction {
            seq: 7,
            cause: RetractCause::Abandoned,
        },
    );
    let adjudicated = recv.adjudicate_peer_frontier(&a.key_id, 7);
    for (step, result) in [
        ("apply", applied),
        ("retraction", retracted),
        ("adjudication", adjudicated),
    ] {
        let err = result.expect_err("the record cannot be written");
        assert!(
            err.to_string().contains("the records are pinned"),
            "the {step} fails on the store: {err}"
        );
    }
    assert_eq!(board_rows(&mut recv), Vec::new());
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "open".to_owned())]
    );
    let rows = recv.provisional_rows().expect("read the records");
    let record = provenance_of(&rows, "orders", &[KeyValue::Int(1)]).expect("the record");
    assert_eq!(record.state, ProvisionalState::Provisional);
    assert_eq!(
        stored_entries(&mut recv),
        vec![("author-a".as_bytes().to_vec(), 7)]
    );
}

/// Retracting an update puts back the columns it changed and leaves the
/// ones it did not touch.
#[tokio::test]
async fn a_retraction_of_an_update_restores_the_changed_columns() {
    let bodies = captured(
        PLAIN_DDL,
        [
            &|conn| insert_order(conn, 1, "peer-anna", "open"),
            &|conn| update_order(conn, 1, "peer-anna", "closed"),
        ],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    for (seq, body) in [(7, &bodies[0]), (8, &bodies[1])] {
        recv.apply_peer_entry(&a, &manifest(seq, body), body)
            .expect("apply the entry");
    }
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "closed".to_owned())]
    );
    recv.retract_peer_entry(
        &a.key_id,
        &Retraction {
            seq: 8,
            cause: RetractCause::Conflict,
        },
    )
    .expect("retract the update");
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "open".to_owned())]
    );
    assert_eq!(
        stored_entries(&mut recv),
        vec![("author-a".as_bytes().to_vec(), 7)]
    );
}

/// Bookkeeping the replica cannot read fails each peer step, never taken
/// for an entry or a record that is absent: a retraction does not pass for
/// one of an entry never stored, and the rows stay as they were.
#[tokio::test]
async fn unreadable_bookkeeping_fails_every_peer_step() {
    let bodies = captured(
        PLAIN_DDL,
        [
            &|conn| insert_order(conn, 1, "peer-anna", "open"),
            &|conn| write_board(conn, 1, "anna's", true),
        ],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &bodies[0]), &bodies[0])
        .expect("apply the insert");
    let retraction = Retraction {
        seq: 7,
        cause: RetractCause::Abandoned,
    };
    let second = manifest(8, &bodies[1]);
    for table in ["_connetto_peer_entry", "_connetto_provisional"] {
        recv.conn()
            .batch_execute(&format!("ALTER TABLE {table} RENAME TO _connetto_hidden"))
            .expect("hide the bookkeeping");
        let applied = recv.apply_peer_entry(&a, &second, &bodies[1]).map(|_| ());
        let retracted = recv.retract_peer_entry(&a.key_id, &retraction);
        let adjudicated = recv.adjudicate_peer_frontier(&a.key_id, 7);
        for (step, result) in [
            ("apply", applied),
            ("retraction", retracted),
            ("adjudication", adjudicated),
        ] {
            let err = result.expect_err("the bookkeeping cannot be read");
            assert!(
                err.to_string().contains(table),
                "the {step} names {table}: {err}"
            );
        }
        recv.conn()
            .batch_execute(&format!("ALTER TABLE _connetto_hidden RENAME TO {table}"))
            .expect("restore the bookkeeping");
        assert_eq!(board_rows(&mut recv), Vec::new());
        assert_eq!(
            order_rows(&mut recv),
            vec![(1, user("peer-anna"), "open".to_owned())]
        );
    }
    assert_eq!(
        stored_entries(&mut recv),
        vec![("author-a".as_bytes().to_vec(), 7)]
    );
}

/// The replica's `pairs`, as `(a, b, label)` in `a` order.
fn pair_rows<T>(conn: &mut ConnettoConnection<T>) -> Vec<(i64, i64, String)>
where
    T: connetto_core::traits::Transport,
    T::Error: core::fmt::Display,
{
    #[derive(diesel::QueryableByName)]
    struct Pair {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        a: i64,
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        b: i64,
        #[diesel(sql_type = diesel::sql_types::Text)]
        label: String,
    }
    diesel::sql_query("SELECT a, b, label FROM pairs ORDER BY a")
        .load::<Pair>(conn.conn())
        .expect("read the pairs")
        .into_iter()
        .map(|pair| (pair.a, pair.b, pair.label))
        .collect()
}

/// A key declared in another order than its columns is recorded in key
/// order, so the typed read finds it, and the receiver's own unsent write on
/// such a key still keeps its value.
#[tokio::test]
async fn a_key_declared_out_of_column_order_is_held_in_key_order() {
    let bodies = captured(
        PLAIN_DDL,
        [&|conn| {
            conn.conn()
                .batch_execute(
                    "INSERT INTO pairs (a, b, label) VALUES (1, 2, 'theirs'), (3, 4, 'theirs')",
                )
                .expect("insert the pairs");
        }],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    recv.conn()
        .batch_execute("INSERT INTO pairs (a, b, label) VALUES (1, 2, 'mine')")
        .expect("the receiver's own write");
    let a = author("author-a", "peer-anna", Some("*"));
    let out = recv
        .apply_peer_entry(&a, &manifest(7, &bodies[0]), &bodies[0])
        .expect("apply the entry");
    assert!(matches!(out, PeerApplyOutcome::Applied { .. }), "{out:?}");
    assert_eq!(
        pair_rows(&mut recv),
        vec![(1, 2, "mine".to_owned()), (3, 4, "theirs".to_owned())]
    );
    let landed = recv
        .provenance("pairs", &[KeyValue::Int(4), KeyValue::Int(3)])
        .expect("read the provenance")
        .expect("the landed row holds a record under its key order");
    assert_eq!(landed.author, "author-a".as_bytes());
    let held = recv
        .provenance("pairs", &[KeyValue::Int(2), KeyValue::Int(1)])
        .expect("read the provenance")
        .expect("the held row holds a record under its key order");
    assert_eq!(held.displaced_author, Some("author-a".as_bytes().to_vec()));
    recv.tidy().expect("tidy");
    assert_eq!(
        pair_rows(&mut recv),
        vec![(1, 2, "mine".to_owned()), (3, 4, "theirs".to_owned())],
        "the provisional row's holding names its key in key order, so the pass keeps it"
    );
}

/// An entry with an op that names its row by no key is refused whole, the
/// keyed ops beside it landing nothing either.
#[tokio::test]
async fn an_entry_with_an_unkeyed_op_is_refused_whole() {
    let keyed = SimpleTable::new("orders", &[("id", ""), ("owner", ""), ("status", "")], &[0]);
    let unkeyed = SimpleTable::new("boards", &[("id", ""), ("label", "")], &[]);
    let body = ChangeSet::<SimpleTable, String, Vec<u8>>::new()
        .insert(
            Insert::from(keyed)
                .set(0, Value::Integer(1))
                .expect("id")
                .set(
                    1,
                    Value::Blob(AsRef::<[u8; 16]>::as_ref(&user("peer-anna")).to_vec()),
                )
                .expect("owner")
                .set(2, Value::Text("open".to_owned()))
                .expect("status"),
        )
        .insert(
            Insert::from(unkeyed)
                .set(0, Value::Integer(1))
                .expect("id")
                .set(1, Value::Text("anna's".to_owned()))
                .expect("label"),
        )
        .build();
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    let out = recv
        .apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the entry");
    assert_eq!(
        out,
        PeerApplyOutcome::Refused {
            cause: PeerRefusal::Unkeyed,
            rows: vec![("orders".to_owned(), vec![KeyValue::Int(1)])],
        }
    );
    assert_eq!(order_rows(&mut recv), Vec::new());
    assert_eq!(board_rows(&mut recv), Vec::new());
    assert_eq!(stored_entries(&mut recv), Vec::new());
}

/// A retraction whose undo the store skips, as a guard may silently, fails
/// whole, leaving the row, its record and the entry as they were and raising
/// nothing, and the same retraction goes through once the store takes it.
#[tokio::test]
async fn a_refused_undo_fails_the_retraction_whole() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the insert");
    let backing: String = diesel::select(diesel::dsl::sql::<diesel::sql_types::Text>(
        "(SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'orders_%')",
    ))
    .get_result(recv.conn())
    .expect("name the backing table");
    recv.conn()
        .batch_execute(&format!(
            "CREATE TEMP TRIGGER keep_orders BEFORE DELETE ON main.{backing} \
             BEGIN SELECT RAISE(IGNORE); END;"
        ))
        .expect("keep the order");
    let retraction = Retraction {
        seq: 7,
        cause: RetractCause::Abandoned,
    };
    let err = recv
        .retract_peer_entry(&a.key_id, &retraction)
        .expect_err("the undo is refused");
    assert!(
        err.to_string().contains("refused putting back"),
        "the failure names the refused undo: {err}"
    );
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "open".to_owned())]
    );
    let rows = recv.provisional_rows().expect("read the records");
    let record = provenance_of(&rows, "orders", &[KeyValue::Int(1)]).expect("the record");
    assert_eq!(record.author, "author-a".as_bytes());
    assert_eq!(record.state, ProvisionalState::Provisional);
    assert_eq!(
        stored_entries(&mut recv),
        vec![("author-a".as_bytes().to_vec(), 7)]
    );
    let quiet = drain_quiet(&mut recv, Duration::from_millis(50)).await;
    assert!(
        !quiet
            .iter()
            .any(|event| matches!(event, ClientEvent::ProvisionalRetracted { .. })),
        "a failed retraction raises nothing"
    );

    recv.conn()
        .batch_execute("DROP TRIGGER keep_orders")
        .expect("take the undo again");
    recv.retract_peer_entry(&a.key_id, &retraction)
        .expect("retract the insert");
    assert_eq!(order_rows(&mut recv), Vec::new());
    assert_eq!(stored_entries(&mut recv), Vec::new());
}

/// The ids of the replica's `shares` rows, comma separated, `None` when it
/// holds none.
fn share_ids<T>(conn: &mut ConnettoConnection<T>) -> Option<String>
where
    T: connetto_core::traits::Transport,
    T::Error: core::fmt::Display,
{
    diesel::select(diesel::dsl::sql::<
        diesel::sql_types::Nullable<diesel::sql_types::Text>,
    >("(SELECT group_concat(id) FROM shares)"))
    .get_result(conn.conn())
    .expect("read the shares")
}

diesel::table! {
    shares (id) {
        id -> Integer,
        link_namespace_id -> rosetta_uuid::sql_types::Uuid,
        link_id -> rosetta_uuid::sql_types::Uuid,
    }
}

/// An author is judged holding no share keys, never the receiver's, and the
/// receiver's own key admits its writes again once the apply is over.
#[tokio::test]
async fn an_author_is_judged_without_the_receivers_share_keys() {
    let link = connetto_core::test_support::share_link("key:a");
    let bodies = captured(
        PLAIN_DDL,
        [&|conn| {
            diesel::insert_into(shares::table)
                .values((
                    shares::id.eq(1),
                    shares::link_namespace_id.eq(link.namespace_id),
                    shares::link_id.eq(link.id),
                ))
                .execute(conn.conn())
                .expect("insert the share");
        }],
    )
    .await;
    let (mut recv, _) = receiver_holding(POLICY_SCHEMA, POLICIES, Some(("grant-a", "key:a"))).await;
    let a = author("author-a", "peer-anna", Some("*"));
    let out = recv
        .apply_peer_entry(&a, &manifest(7, &bodies[0]), &bodies[0])
        .expect("apply the entry");
    assert!(
        matches!(
            out,
            PeerApplyOutcome::Refused {
                cause: PeerRefusal::Policy,
                ..
            }
        ),
        "the author holds no key:a, it {out:?}"
    );
    assert_eq!(share_ids(&mut recv), None);
    diesel::insert_into(shares::table)
        .values((
            shares::id.eq(2),
            shares::link_namespace_id.eq(link.namespace_id),
            shares::link_id.eq(link.id),
        ))
        .execute(recv.conn())
        .expect("the receiver's own key admits its write");
    assert_eq!(share_ids(&mut recv), Some("2".to_owned()));
}

/// A stored entry under a major the build cannot express fails the resync's
/// re-apply and names the major.
#[tokio::test]
async fn a_stored_entry_under_no_expressible_major_fails_the_reapply() {
    let bodies = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;
    let (mut recv, server) = receiver(POLICY_SCHEMA, POLICIES).await;
    recv.subscribe("a", "SELECT * FROM orders")
        .await
        .expect("subscribe");
    deliver_snapshot(&mut recv, &server, &[], 1).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &bodies[0]), &bodies[0])
        .expect("apply the insert");
    recv.conn()
        .batch_execute("UPDATE _connetto_peer_entry SET major = 0")
        .expect("store a major no build expresses");

    server.say(IncomingFrame::Control(ControlMessage::FullResyncRequired(
        FullResyncRequired {
            sub_id: "a".to_owned(),
            reason: FullResyncReason::CursorBeyondHistory,
        },
    )));
    pump_to(&mut recv, |event| {
        matches!(event, ClientEvent::FullResync { .. })
    })
    .await;
    server.say(IncomingFrame::Control(ControlMessage::SnapshotBegin(
        SnapshotBegin {
            sub_id: "a".to_owned(),
        },
    )));
    server.say(IncomingFrame::Control(ControlMessage::SnapshotEnd(
        SnapshotEnd {
            sub_id: "a".to_owned(),
            cursor: cursor_byte(2),
        },
    )));
    let err = loop {
        match recv.pump_one().await {
            Ok(ClientEvent::Closed) => panic!("closed before the re-apply"),
            Ok(_) => {}
            Err(err) => break err,
        }
    };
    assert!(
        err.to_string().contains("major"),
        "the failure names the major: {err}"
    );
}

/// Serve a live patch of `rows` over `orders`, addressed to `sub_id`, and
/// pump until it lands.
async fn live_orders(
    recv: &mut ConnettoConnection<Script>,
    server: &Script,
    sub_id: &str,
    rows: &[(i64, &str, &str)],
    cursor: u8,
) {
    server.say(IncomingFrame::Bulk(BulkMessage::LivePatch(LivePatch::new(
        sub_id.to_owned(),
        cursor_byte(cursor),
        orders_payload(rows),
    ))));
    pump_to(recv, |event| matches!(event, ClientEvent::LivePatch { .. })).await;
}

/// A provisional row no subscription holds stays through every pass until
/// its verdict, and the pass after the verdict takes it, nothing else
/// holding it (R77 decision 14).
#[tokio::test]
async fn a_provisional_row_stays_until_its_verdict() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the insert");
    recv.tidy().expect("tidy");
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "open".to_owned())],
        "no subscription holds the row, its provisional record does"
    );
    recv.adjudicate_peer_frontier(&a.key_id, 7)
        .expect("adjudicate");
    recv.tidy().expect("tidy");
    assert_eq!(
        order_rows(&mut recv),
        Vec::new(),
        "the verdict releases the row to ordinary coverage, and nothing covers it"
    );
}

/// A server write confirms a provisional row and releases its holding, so a
/// write no live subscription takes leaves the row to the next pass.
#[tokio::test]
async fn a_confirmed_row_stays_only_while_a_subscription_holds_it() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;
    let (mut recv, server) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the insert");
    live_orders(&mut recv, &server, "ended", &[(1, "peer-anna", "open")], 1).await;
    assert_eq!(
        recv.provisional_rows().expect("read the records"),
        Vec::new()
    );
    recv.tidy().expect("tidy");
    assert_eq!(
        order_rows(&mut recv),
        Vec::new(),
        "the confirmation released the row, and the ended subscription took nothing"
    );
}

/// A cursor beyond history resyncs every subscription, and the rows its
/// replacement does not deliver back go, but a provisional row awaits its
/// verdict, as an unsent write does, and stays with its record (R11 Part B,
/// O10, R77 decision 13).
#[tokio::test]
async fn a_beyond_history_resync_keeps_a_provisional_row() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 2, "peer-anna", "open")],
    )
    .await;
    let (mut recv, server) = receiver(POLICY_SCHEMA, POLICIES).await;
    recv.subscribe("a", "SELECT * FROM orders")
        .await
        .expect("subscribe");
    deliver_snapshot(&mut recv, &server, &[(1, "r77", "x")], 1).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the insert");
    live_orders(&mut recv, &server, "ended", &[(3, "r77", "z")], 2).await;
    server.say(IncomingFrame::Control(ControlMessage::FullResyncRequired(
        FullResyncRequired {
            sub_id: "a".to_owned(),
            reason: FullResyncReason::CursorBeyondHistory,
        },
    )));
    pump_to(&mut recv, |event| {
        matches!(event, ClientEvent::FullResync { .. })
    })
    .await;
    deliver_snapshot(&mut recv, &server, &[(1, "r77", "x")], 3).await;
    assert_eq!(
        order_rows(&mut recv),
        vec![
            (1, user("r77"), "x".to_owned()),
            (2, user("peer-anna"), "open".to_owned()),
        ],
        "the unheld row 3 goes and the provisional row 2 stays"
    );
    assert_eq!(recv.provisional_rows().expect("read the records").len(), 1);
}

/// A provisional row outlives the subscription that delivered it, since its
/// holding is no subscription's.
#[tokio::test]
async fn a_provisional_row_outlives_its_subscription() {
    let [_, update] = captured(
        PLAIN_DDL,
        [
            &|conn| insert_order(conn, 9, "peer-anna", "kept"),
            &|conn| update_order(conn, 9, "peer-anna", "moved"),
        ],
    )
    .await;
    let (mut recv, server) = receiver(POLICY_SCHEMA, POLICIES).await;
    recv.subscribe("a", "SELECT * FROM orders")
        .await
        .expect("subscribe");
    deliver_snapshot(
        &mut recv,
        &server,
        &[(9, "peer-anna", "kept"), (8, "r77", "x")],
        1,
    )
    .await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &update), &update)
        .expect("apply the update");
    recv.unsubscribe("a").await.expect("unsubscribe");
    assert_eq!(
        order_rows(&mut recv),
        vec![(9, user("peer-anna"), "moved".to_owned())],
        "the ended subscription's row 8 goes, the provisional row 9 stays"
    );
}

/// A retraction that leaves a row with no record releases its holding, and
/// one that stands a displaced author's record back keeps it.
#[tokio::test]
async fn a_retraction_releases_only_a_key_left_without_a_record() {
    let [first, second] = captured(
        PLAIN_DDL,
        [&|conn| write_board(conn, 1, "anna's", true), &|conn| {
            write_board(conn, 1, "bob's", false);
        }],
    )
    .await;
    let (mut recv, _) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    let b = author("author-b", "peer-bob", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &first), &first)
        .expect("apply the first entry");
    recv.apply_peer_entry(&b, &manifest(8, &second), &second)
        .expect("apply the second entry");
    let retract = |seq| Retraction {
        seq,
        cause: RetractCause::Abandoned,
    };
    recv.retract_peer_entry(&b.key_id, &retract(8))
        .expect("retract the second entry");
    recv.tidy().expect("tidy");
    assert_eq!(
        board_rows(&mut recv),
        vec![(1, "anna's".to_owned())],
        "the first author's record stands back and keeps the row"
    );
    recv.adjudicate_peer_frontier(&a.key_id, 6)
        .expect("a frontier below the entry settles nothing");
    let [again] = captured(PLAIN_DDL, [&|conn| write_board(conn, 1, "bob's", true)]).await;
    recv.apply_peer_entry(&b, &manifest(9, &again), &again)
        .expect("apply a third entry over the first");
    recv.adjudicate_peer_frontier(&a.key_id, 7)
        .expect("the first author's entry goes");
    recv.retract_peer_entry(&b.key_id, &retract(9))
        .expect("retract the third entry");
    recv.tidy().expect("tidy");
    assert_eq!(
        board_rows(&mut recv),
        Vec::new(),
        "with the displaced entry gone the key keeps no record and no holding"
    );
}

/// A shared receiver: `vocabulary` lives in the store, open to every
/// person, and `orders` in `main` under its owner policy.
async fn shared_receiver() -> (ConnettoConnection<Script>, Script) {
    let script = Script::default();
    script.say(support::handshake_ack());
    let schema = SyncSchema::new(connetto_test_harness::bundle_sharing(
        connetto_translate::Documents::new(
            "-- connetto:major 1\n \
         CREATE TABLE orders (id INTEGER PRIMARY KEY, owner UUID NOT NULL, \
         status TEXT NOT NULL); \
         CREATE TABLE vocabulary (id INTEGER PRIMARY KEY, label TEXT NOT NULL); \
         ALTER TABLE orders ENABLE ROW LEVEL SECURITY; \
         ALTER TABLE vocabulary ENABLE ROW LEVEL SECURITY;",
            "CREATE POLICY orders_read ON orders FOR SELECT USING (true); \
         CREATE POLICY orders_insert ON orders FOR INSERT \
         WITH CHECK (owner = NULLIF(current_setting('app.user_id', true), '')::uuid); \
         CREATE POLICY vocabulary_open ON vocabulary FOR ALL USING (true) WITH CHECK (true);",
            connetto_test_harness::FIXTURE_ROLES,
            connetto_test_harness::FIXTURE_READER,
        ),
        &["vocabulary"],
    ));
    let conn = ClientBuilder::new(schema, support::Once::new(script.clone()))
        .signed_in(support::held("r77"))
        .connect_driven()
        .await
        .expect("connect");
    (conn, script)
}

/// The replica's vocabulary, id order.
fn vocabulary_rows<T>(conn: &mut ConnettoConnection<T>) -> Vec<(i64, String)>
where
    T: connetto_core::traits::Transport,
    T::Error: core::fmt::Display,
{
    #[derive(diesel::QueryableByName)]
    struct Word {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        id: i64,
        #[diesel(sql_type = diesel::sql_types::Text)]
        label: String,
    }
    diesel::sql_query("SELECT id, label FROM vocabulary ORDER BY id")
        .load::<Word>(conn.conn())
        .expect("read the vocabulary")
        .into_iter()
        .map(|word| (word.id, word.label))
        .collect()
}

/// An entry touching a shared table and a private one lands whole, the
/// shared row in the store, both held until their verdict, and none of it
/// enters the receiver's own queue (R77 decision 15).
#[tokio::test]
async fn a_peer_entry_reaches_a_shared_table_through_the_store() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| {
            insert_order(conn, 1, "peer-anna", "open");
            conn.conn()
                .batch_execute("INSERT INTO vocabulary (id, label) VALUES (5, 'peer-word')")
                .expect("insert the word");
        }],
    )
    .await;
    let (mut recv, _) = shared_receiver().await;
    let a = author("author-a", "peer-anna", Some("*"));
    let out = recv
        .apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the entry");
    assert!(matches!(out, PeerApplyOutcome::Applied { .. }), "{out:?}");
    assert_eq!(
        vocabulary_rows(&mut recv),
        vec![(5, "peer-word".to_owned())]
    );
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "open".to_owned())]
    );
    let records = recv.provisional_rows().expect("read the records");
    assert!(provenance_of(&records, "vocabulary", &[KeyValue::Int(5)]).is_some());
    assert!(provenance_of(&records, "orders", &[KeyValue::Int(1)]).is_some());
    assert_eq!(pending_count(&mut recv), 0);
    assert_eq!(
        recv.push().await.expect("push what the outbox holds"),
        None,
        "the outbox recorded none of the author's rows"
    );
    recv.tidy().expect("tidy");
    assert_eq!(
        vocabulary_rows(&mut recv),
        vec![(5, "peer-word".to_owned())]
    );

    recv.adjudicate_peer_frontier(&a.key_id, 7)
        .expect("adjudicate");
    recv.tidy().expect("tidy");
    assert_eq!(vocabulary_rows(&mut recv), Vec::new());
    assert_eq!(order_rows(&mut recv), Vec::new());
}

/// A retraction undoes a shared row in the store.
#[tokio::test]
async fn a_retraction_undoes_a_shared_row_in_the_store() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| {
            conn.conn()
                .batch_execute("INSERT INTO vocabulary (id, label) VALUES (5, 'peer-word')")
                .expect("insert the word");
        }],
    )
    .await;
    let (mut recv, _) = shared_receiver().await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the entry");
    recv.retract_peer_entry(
        &a.key_id,
        &Retraction {
            seq: 7,
            cause: RetractCause::Conflict,
        },
    )
    .expect("retract the entry");
    assert_eq!(vocabulary_rows(&mut recv), Vec::new());
    assert_eq!(
        recv.provisional_rows().expect("read the records"),
        Vec::new()
    );
}

/// Resync subscription `a` for `reason`, serve its replacement `rows`, and
/// collect every event up to the replacement's end and the re-apply after it.
async fn resync_orders(
    recv: &mut ConnettoConnection<Script>,
    server: &Script,
    reason: FullResyncReason,
    rows: &[(i64, &str, &str)],
    cursor: u8,
) -> Vec<ClientEvent> {
    server.say(IncomingFrame::Control(ControlMessage::FullResyncRequired(
        FullResyncRequired {
            sub_id: "a".to_owned(),
            reason,
        },
    )));
    server.say(IncomingFrame::Control(ControlMessage::SnapshotBegin(
        SnapshotBegin {
            sub_id: "a".to_owned(),
        },
    )));
    server.say(IncomingFrame::Bulk(BulkMessage::SnapshotPatch(
        SnapshotPatch::new("a".to_owned(), orders_payload(rows)),
    )));
    server.say(IncomingFrame::Control(ControlMessage::SnapshotEnd(
        SnapshotEnd {
            sub_id: "a".to_owned(),
            cursor: cursor_byte(cursor),
        },
    )));
    let mut seen = Vec::new();
    loop {
        let event = recv.pump_one().await.expect("pump");
        assert!(!matches!(event, ClientEvent::Closed), "closed early");
        let end = matches!(&event, ClientEvent::SnapshotEnd { sub_id, .. } if sub_id == "a");
        seen.push(event);
        if end {
            break;
        }
    }
    seen.extend(drain_quiet(recv, Duration::from_millis(50)).await);
    seen
}

/// A replacement snapshot that writes a provisional key is no verdict: the
/// record stays, no `ProvisionalConfirmed` is raised, and the re-apply at
/// the replacement's end puts the author's value back over the server's
/// (R77 decision 13).
async fn a_replacement_snapshot_is_no_verdict(reason: FullResyncReason) {
    // The insert gives the author the row its update changes, and the
    // receiver holds that row from the server instead.
    let [_, update] = captured(
        PLAIN_DDL,
        [
            &|conn| insert_order(conn, 1, "peer-anna", "open"),
            &|conn| update_order(conn, 1, "peer-anna", "taken"),
        ],
    )
    .await;
    let (mut recv, server) = receiver(POLICY_SCHEMA, POLICIES).await;
    recv.subscribe("a", "SELECT * FROM orders")
        .await
        .expect("subscribe");
    deliver_snapshot(&mut recv, &server, &[(1, "peer-anna", "open")], 1).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(8, &update), &update)
        .expect("apply the update");
    drain_quiet(&mut recv, Duration::from_millis(50)).await;

    let seen = resync_orders(
        &mut recv,
        &server,
        reason.clone(),
        &[(1, "peer-anna", "open")],
        2,
    )
    .await;
    assert!(
        !seen
            .iter()
            .any(|event| matches!(event, ClientEvent::ProvisionalConfirmed { .. })),
        "{reason:?}: the replacement confirmed nothing: {seen:?}"
    );
    assert_eq!(
        order_rows(&mut recv),
        vec![(1, user("peer-anna"), "taken".to_owned())],
        "{reason:?}: the author's value stands over the replacement's"
    );
    let rows = recv.provisional_rows().expect("read the records");
    let record = provenance_of(&rows, "orders", &[KeyValue::Int(1)]).expect("the record");
    assert_eq!(record.author, "author-a".as_bytes());
    assert_eq!(record.seq, 8);
    assert_eq!(record.state, ProvisionalState::Provisional);
}

#[tokio::test]
async fn an_authorization_change_replacement_is_no_verdict() {
    a_replacement_snapshot_is_no_verdict(FullResyncReason::AuthorizationChange).await;
}

#[tokio::test]
async fn a_beyond_history_replacement_is_no_verdict() {
    a_replacement_snapshot_is_no_verdict(FullResyncReason::CursorBeyondHistory).await;
}

#[tokio::test]
async fn a_truncate_replacement_is_no_verdict() {
    a_replacement_snapshot_is_no_verdict(FullResyncReason::TableTruncated {
        table: "orders".to_owned(),
    })
    .await;
}

/// A live patch is a verdict still: it clears the record and confirms it.
#[tokio::test]
async fn a_live_patch_confirms_a_provisional_row() {
    let [body] = captured(
        PLAIN_DDL,
        [&|conn| insert_order(conn, 1, "peer-anna", "open")],
    )
    .await;
    let (mut recv, server) = receiver(POLICY_SCHEMA, POLICIES).await;
    let a = author("author-a", "peer-anna", Some("*"));
    recv.apply_peer_entry(&a, &manifest(7, &body), &body)
        .expect("apply the insert");
    server.say(IncomingFrame::Bulk(BulkMessage::LivePatch(LivePatch::new(
        "ended".to_owned(),
        cursor_byte(1),
        orders_payload(&[(1, "peer-anna", "open")]),
    ))));
    let event = pump_to(&mut recv, |event| {
        matches!(event, ClientEvent::ProvisionalConfirmed { .. })
    })
    .await;
    let ClientEvent::ProvisionalConfirmed { rows } = event else {
        unreachable!("pump_to returns the event it matched");
    };
    assert_eq!(rows.len(), 1);
    assert_eq!(
        recv.provisional_rows().expect("read the records"),
        Vec::new()
    );
}
