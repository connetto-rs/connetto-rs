//! Shared storage, overlays, tab mirrors and device refusals under each
//! caller kind on the one replica schema.

use core::time::Duration;

use connetto_client::{ClientBuilder, ClientError, ClientEvent, ConnettoConnection, SyncSchema};
use connetto_core::CallerKind;
use connetto_core::messages::{ControlMessage, MutationReject, MutationRejectReason};
use connetto_core::schema::{SchemaBundle, SharedOverlay};
use connetto_core::traits::IncomingFrame;
use diesel::prelude::*;
use sqlite_diff_rs::{Insert, SimpleTable, Value};

use super::support::{self, NeverDial, Script};

const SCHEMA: &str = "-- connetto:major 1
CREATE TABLE actions (id BIGINT PRIMARY KEY);
CREATE TABLE coded (
    id BIGINT PRIMARY KEY,
    code TEXT,
    slug TEXT NOT NULL,
    UNIQUE NULLS NOT DISTINCT (code)
);
ALTER TABLE coded ENABLE ROW LEVEL SECURITY;
CREATE FUNCTION derive_coded() RETURNS TRIGGER LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO coded (id, code, slug) VALUES (NEW.id + 100, 'derived', 'public');
    RETURN NEW;
END $$;
CREATE TRIGGER actions_derive AFTER INSERT ON actions
FOR EACH ROW EXECUTE FUNCTION derive_coded();";

const POLICIES: &str = "
CREATE POLICY coded_read ON coded FOR SELECT
    TO anon, authenticated, bot_installation, delegated USING (true);
CREATE POLICY coded_read_public ON coded FOR SELECT TO bot USING (slug = 'public');
CREATE POLICY coded_insert ON coded FOR INSERT
    TO authenticated, bot_installation WITH CHECK (true);";

const GRANTS: &str = "
REVOKE ALL ON coded FROM anon, bot_installation, bot, delegated;
GRANT SELECT (id, slug) ON coded TO anon, bot_installation;
GRANT INSERT ON coded TO bot_installation;
GRANT SELECT ON coded TO bot;";

const BOUND: Duration = Duration::from_secs(10);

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

diesel::table! {
    connetto_shared.coded_rls_pg2sqlite_shared (id) {
        id -> BigInt,
    }
}

diesel::table! {
    main.coded_rls_pg2sqlite_overlay (id) {
        id -> BigInt,
    }
}

mod own {
    diesel::table! {
        main.coded_rls (id) {
            id -> BigInt,
        }
    }
}

/// What the grants and policies leave a kind of `coded`.
struct Access {
    /// The rows of [`served`] the kind reads, `None` when it reads no column.
    reads: Option<&'static [i64]>,
    reads_code: bool,
    writes: bool,
}

const fn access(kind: CallerKind) -> Access {
    match kind {
        CallerKind::Anon => Access {
            reads: Some(&[1, 2]),
            reads_code: false,
            writes: false,
        },
        CallerKind::Authenticated => Access {
            reads: Some(&[1, 2]),
            reads_code: true,
            writes: true,
        },
        CallerKind::BotInstallation => Access {
            reads: Some(&[1, 2]),
            reads_code: false,
            writes: true,
        },
        CallerKind::Bot => Access {
            reads: Some(&[1]),
            reads_code: true,
            writes: false,
        },
        CallerKind::Delegated => Access {
            reads: None,
            reads_code: false,
            writes: false,
        },
    }
}

fn bundle() -> SchemaBundle {
    let roles = format!("{}{GRANTS}", connetto_test_harness::FIXTURE_ROLES);
    connetto_test_harness::bundle_sharing(
        connetto_translate::Documents::new(
            SCHEMA,
            POLICIES,
            &roles,
            connetto_test_harness::FIXTURE_READER,
        ),
        &["coded"],
    )
}

fn schema(kind: CallerKind) -> SyncSchema {
    SyncSchema::new(bundle()).acting_as(kind)
}

/// A replica of `schema` attached to a scripted peer.
async fn open(schema: SyncSchema) -> (ConnettoConnection<Script>, Script) {
    let script = Script::default();
    script.say(support::handshake_ack());
    let mut connection = ClientBuilder::new(schema, NeverDial::<Script>::default())
        .open_driven()
        .expect("the replica opens");
    connection
        .attach(Script::clone(&script))
        .await
        .expect("the peer acknowledges the client");
    (connection, script)
}

/// The rows a server delivers `kind`, a column it may not read as `NULL`.
fn served(kind: CallerKind) -> Vec<Insert<SimpleTable, String, Vec<u8>>> {
    let table = SimpleTable::new("coded", &[("id", ""), ("code", ""), ("slug", "")], &[0]);
    [(1, "one", "public"), (2, "two", "private")]
        .into_iter()
        .map(|(id, code, slug)| {
            let code = if access(kind).reads_code {
                Value::Text(code.to_owned())
            } else {
                Value::Null
            };
            Insert::from(table.clone())
                .set(0, Value::Integer(id))
                .expect("set id")
                .set(1, code)
                .expect("set code")
                .set(2, Value::Text(slug.to_owned()))
                .expect("set slug")
        })
        .collect()
}

async fn pump_until(
    connection: &mut ConnettoConnection<Script>,
    matches: impl Fn(&ClientEvent) -> bool,
) {
    tokio::time::timeout(BOUND, async {
        loop {
            let event = connection.pump_one().await.expect("pump a frame");
            if matches(&event) {
                return;
            }
            assert!(!matches!(event, ClientEvent::Closed), "the peer hung up");
        }
    })
    .await
    .expect("the awaited event arrives in time");
}

fn identifiers(connection: &mut ConnettoConnection<Script>) -> Vec<i64> {
    coded::table
        .select(coded::id)
        .order(coded::id)
        .load(connection.conn())
        .expect("read coded")
}

fn refuses_coded<T: core::fmt::Debug>(outcome: &Result<T, ClientError>, kind: CallerKind) {
    assert!(
        matches!(
            outcome,
            Err(ClientError::NotGranted { table, kind: refused })
                if table == "coded" && *refused == kind
        ),
        "{kind:?}: {outcome:?}"
    );
}

/// Subscribe to `coded` as `kind`, apply what the server serves it and check
/// the rows the kind reads, or the refusal it gets.
async fn reads_what_its_role_may(
    connection: &mut ConnettoConnection<Script>,
    script: &Script,
    kind: CallerKind,
) {
    let access = access(kind);
    let subscribed = connection.subscribe("coded", "SELECT * FROM coded").await;
    let Some(expected) = access.reads else {
        refuses_coded(&subscribed, kind);
        return;
    };
    subscribed.unwrap_or_else(|error| panic!("{kind:?}: {error:?}"));
    support::serve(script, "coded", served(kind));
    pump_until(connection, |event| {
        matches!(event, ClientEvent::SnapshotEnd { .. })
    })
    .await;
    assert_eq!(identifiers(connection), expected, "{kind:?}");

    let naming_code = connection
        .subscribe("codes", "SELECT id, code FROM coded")
        .await;
    if access.reads_code {
        naming_code.unwrap_or_else(|error| panic!("{kind:?}: {error:?}"));
    } else {
        refuses_coded(&naming_code, kind);
    }
}

#[test]
fn the_fixture_shares_a_table_whose_unique_key_takes_a_role_marker() {
    let bundle = bundle();
    let replica = bundle.replica();
    assert_eq!(replica.shared_tables(), ["coded"]);
    let [marker] = replica.markers() else {
        panic!("one marker is expected: {:?}", replica.markers());
    };
    assert!(
        marker.contains("anon") && marker.contains("bot_installation"),
        "the key binds no role that cannot read code: {marker}"
    );
    let layout = replica.shared_layout().expect("the bundle shares coded");
    assert_eq!(
        layout
            .overlays()
            .iter()
            .map(SharedOverlay::logical)
            .collect::<Vec<_>>(),
        ["coded"]
    );
}

#[tokio::test]
async fn each_kind_reads_the_shared_store_as_its_role_may() {
    for kind in CallerKind::ALL {
        let (mut connection, script) = open(schema(kind)).await;
        reads_what_its_role_may(&mut connection, &script, kind).await;
        let stored: Vec<i64> = coded_rls_pg2sqlite_shared::table
            .select(coded_rls_pg2sqlite_shared::id)
            .order(coded_rls_pg2sqlite_shared::id)
            .load(connection.conn())
            .expect("read the shared backing table");
        let delivered: &[i64] = if access(kind).reads.is_some() {
            &[1, 2]
        } else {
            &[]
        };
        assert_eq!(stored, delivered, "{kind:?} stores every delivered row");
    }
}

#[tokio::test]
async fn each_kinds_tab_mirror_reads_and_refuses_as_its_worker_does() {
    for kind in CallerKind::ALL {
        let (mut connection, script) = open(schema(kind).relay_mirror()).await;
        reads_what_its_role_may(&mut connection, &script, kind).await;
        let stored: i64 = own::coded_rls::table
            .count()
            .get_result(connection.conn())
            .expect("a mirror keeps the shared table in its own database");
        assert_eq!(
            stored,
            if access(kind).reads.is_some() { 2 } else { 0 },
            "{kind:?}"
        );
    }
}

#[tokio::test]
async fn each_kind_writes_the_shared_table_only_as_its_role_may() {
    for kind in CallerKind::ALL {
        for mirror in [false, true] {
            let schema = schema(kind);
            let schema = if mirror {
                schema.relay_mirror()
            } else {
                schema
            };
            let (mut connection, _script) = open(schema).await;
            let written = connection.write(|connection| {
                diesel::insert_into(coded::table)
                    .values((
                        coded::id.eq(7),
                        coded::code.eq("seven"),
                        coded::slug.eq("public"),
                    ))
                    .execute(connection)
            });
            let queued = connection.push().await.expect("push");
            if access(kind).writes {
                written.unwrap_or_else(|error| panic!("{kind:?}: {error:?}"));
                assert_eq!(identifiers(&mut connection), [7], "{kind:?}");
                assert_eq!(queued, Some(1), "{kind:?}");
            } else {
                refuses_coded(&written, kind);
                assert_eq!(queued, None, "{kind:?} queues no refused write");
            }
        }
    }
}

fn overlaid(connection: &mut ConnettoConnection<Script>) -> Vec<i64> {
    coded_rls_pg2sqlite_overlay::table
        .select(coded_rls_pg2sqlite_overlay::id)
        .load(connection.conn())
        .expect("read the overlay")
}

fn acted(connection: &mut ConnettoConnection<Script>) -> Vec<i64> {
    actions::table
        .select(actions::id)
        .load(connection.conn())
        .expect("read actions")
}

/// A derived row of the shared table stays in the writer's overlay, uploads
/// nothing of its own and goes with the refused write that derived it. A kind
/// that reads the table and may not write it is refused on the device. One
/// holding no privilege on the table derives nothing there, and its action is
/// the server's to refuse.
#[tokio::test]
async fn each_kind_derives_into_its_own_overlay_as_its_role_may() {
    for kind in CallerKind::ALL {
        let access = access(kind);
        let (mut connection, script) = open(schema(kind)).await;
        let acting = connection.write(|connection| {
            diesel::insert_into(actions::table)
                .values(actions::id.eq(1))
                .execute(connection)
        });
        if access.reads.is_some() && !access.writes {
            refuses_coded(&acting, kind);
            assert_eq!(acted(&mut connection), [0_i64; 0], "{kind:?}");
            assert_eq!(overlaid(&mut connection), [0_i64; 0], "{kind:?}");
            assert_eq!(connection.push().await.expect("push"), None, "{kind:?}");
            continue;
        }
        acting.unwrap_or_else(|error| panic!("{kind:?}: {error:?}"));
        let derived: &[i64] = if access.writes { &[101] } else { &[] };
        assert_eq!(overlaid(&mut connection), derived, "{kind:?}");
        if access.writes {
            assert_eq!(identifiers(&mut connection), derived, "{kind:?}");
        }
        let stored: i64 = coded_rls_pg2sqlite_shared::table
            .count()
            .get_result(connection.conn())
            .expect("count the shared rows");
        assert_eq!(stored, 0, "{kind:?} derives no row into the shared store");
        let sequence = connection
            .push()
            .await
            .expect("push")
            .expect("the action is queued");
        assert_eq!(
            support::captured_tables(connection.conn(), sequence),
            ["actions_rls"],
            "{kind:?} uploads the action alone"
        );
        script.say(IncomingFrame::Control(ControlMessage::MutationReject(
            MutationReject {
                client_seq: sequence,
                reason: MutationRejectReason::Unauthorized,
            },
        )));
        pump_until(&mut connection, |event| {
            matches!(event, ClientEvent::MutationRejected { .. })
        })
        .await;
        assert_eq!(acted(&mut connection), [0_i64; 0], "{kind:?}");
        assert_eq!(overlaid(&mut connection), [0_i64; 0], "{kind:?}");
    }
}
