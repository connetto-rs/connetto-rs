//! PostgreSQL persistence for account and synchronization events.

use std::time::Duration;

use connetto_core::SessionId;
use connetto_core::test_support::share_link;
use connetto_schema::account_events;
use connetto_schema::authz_account_operation::AccountOperation;
use connetto_schema_sync::{connetto_sync_event_downloads, connetto_sync_events};
use connetto_server::audit::{
    AccountEventStore, AuthEvent, SyncEvent, SyncOp, SyncStore, pg_audit_hook,
};
use connetto_server::writer_schema::SettlePath;
use connetto_test_harness::server_fixture::with_user_url;
use connetto_test_harness::{Fixture, PUBLICATION, SLOT, engine_ddl, start_replication_on};
use diesel::prelude::*;
use diesel::sql_query;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use pg_walstream::{ColumnValue, EventType};
use rosetta_uuid::Uuid;
use subql::{CdcSource, PgStreamingCdcSource, PgStreamingConfig, SourceItem};

use super::audit_producers::{login, service, session_of};
use super::logging::{LogCapture, with_capture};

/// Serializes the tests that change what every writer of `account_events`
/// meets, a refusing trigger or the replication slot.
static PG_SERIAL: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

/// Every value the sync contract declares must survive Postgres.
///
/// The `operation` column is a Postgres enum rather than text precisely so a
/// value outside the set is rejected by the database, which only holds if both
/// ends agree on every label. A Rust variant whose label the type does not
/// declare fails on write, and one Postgres accepts but Rust cannot decode
/// fails on read, so the round trip is the assertion that keeps the two in
/// step.
#[tokio::test]
async fn every_audit_op_round_trips_through_postgres() {
    let fixture = Fixture::acquire().await;
    let mut conn = fixture.admin().get().await.expect("connection");
    for operation in [
        SyncOp::WriteForked,
        SyncOp::WriteRedelivered,
        SyncOp::WriteCouriered,
        SyncOp::DataDownloaded,
        SyncOp::DataErased,
        SyncOp::ContentCarried,
    ] {
        let session = SessionId::from_uuid(uuid::Uuid::new_v4());
        let event = SyncEvent::new(
            session,
            Some(connetto_test_harness::ids::user("alice")),
            operation,
        );
        let event = match operation {
            SyncOp::WriteForked | SyncOp::WriteRedelivered => {
                event.about_write(7, 1, SettlePath::Direct, SettlePath::Courier)
            }
            SyncOp::WriteCouriered => event
                .about_write(7, 1, SettlePath::Courier, SettlePath::Courier)
                .about_courier(connetto_test_harness::ids::user("bob")),
            SyncOp::DataDownloaded => event.about_download([12; 32], 4096),
            SyncOp::DataErased => event,
            SyncOp::ContentCarried => event
                .about_file(&[13; 32])
                .about_courier(connetto_test_harness::ids::user("bob")),
        };
        SyncStore::record(fixture.admin(), event)
            .await
            .expect("insert sync event");
        let read: SyncOp = connetto_sync_events::table
            .filter(connetto_sync_events::session_id.eq(Uuid::from(*session.as_uuid())))
            .select(connetto_sync_events::operation)
            .get_result(&mut conn)
            .await
            .expect("read sync operation");
        assert_eq!(read, operation);
    }
}

#[tokio::test]
async fn a_detail_on_an_event_without_details_is_refused_without_writing() {
    let fixture = Fixture::acquire().await;
    let session = SessionId::from_uuid(uuid::Uuid::new_v4());
    let mut event = SyncEvent::new(
        session,
        Some(connetto_test_harness::ids::user("alice")),
        SyncOp::DataErased,
    );
    event.writer = Some(7);
    let mut connection = fixture.admin().get().await.expect("connection");
    let result = SyncStore::insert(&mut connection, event).await;
    assert!(matches!(
        result,
        Err(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::CheckViolation,
            _
        ))
    ));
    let count = connetto_sync_events::table
        .filter(connetto_sync_events::session_id.eq(Uuid::from(*session.as_uuid())))
        .count()
        .get_result::<i64>(&mut connection)
        .await
        .expect("read events");
    assert_eq!(count, 0);
}

#[tokio::test]
async fn courier_receipts_are_visible_only_to_the_author_and_actual_courier() {
    let fixture = Fixture::acquire().await;
    let mut conn = fixture.admin().get().await.expect("connection");
    let author = connetto_test_harness::ids::user("alice");
    let courier = connetto_test_harness::ids::user("bob");
    let unrelated = connetto_test_harness::ids::user("mallory");
    for (op, writer, seq) in [
        (SyncOp::WriteCouriered, 7, 8),
        (SyncOp::WriteCouriered, 7, 8),
        (SyncOp::WriteCouriered, 7, 9),
        (SyncOp::WriteCouriered, 7, 10),
        (SyncOp::WriteCouriered, 17, 11),
        (SyncOp::WriteRedelivered, 7, 12),
    ] {
        let event = SyncEvent::new(SessionId::from_uuid(uuid::Uuid::new_v4()), Some(author), op);
        let event = if op == SyncOp::WriteCouriered {
            event
                .about_write(writer, seq, SettlePath::Courier, SettlePath::Courier)
                .about_courier(courier)
        } else {
            event.about_write(writer, seq, SettlePath::Direct, SettlePath::Courier)
        };
        SyncStore::record(fixture.admin(), event)
            .await
            .expect("insert audit event");
    }
    let requested = [8, 8, 9, 11, 12, 99];
    for viewer in [&author, &courier] {
        let mut receipts = SyncStore::courier_receipts(&mut conn, viewer, 7, &requested)
            .await
            .expect("read courier receipts");
        receipts.sort_unstable();
        assert_eq!(receipts, vec![8, 9]);
    }
    assert_eq!(
        SyncStore::courier_receipts(&mut conn, &author, 7, &[])
            .await
            .expect("read empty request"),
        [] as [i64; 0]
    );
    assert_eq!(
        SyncStore::courier_receipts(&mut conn, &unrelated, 7, &requested)
            .await
            .expect("read unrelated account"),
        [] as [i64; 0]
    );
}

/// A `permission_change` of `session` as `user` sees a change to `grants`.
fn permission_change(session: SessionId, user: &str) -> AuthEvent {
    AuthEvent::permission_change(
        session,
        Some(connetto_test_harness::ids::user(user)),
        "grants",
    )
}

/// A pool on the login `name`, created when missing, which holds
/// `account_auditor` exactly when `auditor` says so.
async fn login_pool(fixture: &Fixture, name: &str, auditor: bool) -> Pool<AsyncPgConnection> {
    fixture
        .exec(&format!(
            "DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{name}') \
             THEN CREATE ROLE {name} LOGIN PASSWORD '{name}'; END IF; END $$"
        ))
        .await;
    fixture
        .exec(&if auditor {
            format!("GRANT account_auditor TO {name} WITH INHERIT FALSE, SET TRUE")
        } else {
            format!("REVOKE account_auditor FROM {name}")
        })
        .await;
    connetto_test_harness::pool_for(&with_user_url(fixture.admin_url(), name, name)).await
}

/// The operation, session, user and affected row of an `account_events` row.
type Named = (
    AccountOperation,
    Option<Uuid>,
    Option<Uuid>,
    Option<String>,
    Option<Uuid>,
    Option<Uuid>,
);

/// The app, installation, operator, subject, provider, issuer and reason
/// columns, which none of connetto's own operations fill.
type Unnamed = (
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// The operation, affected row and subject of an `account_events` row.
type Affected = (
    AccountOperation,
    Option<String>,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
    Option<Uuid>,
);

/// [`Unnamed`] with every column empty.
const NOTHING_ELSE: Unnamed = (None, None, None, None, None, None, None, None, None, None);

/// Every column of the row `id` names but its identifier and time.
async fn columns(fixture: &Fixture, id: i64) -> (Named, Unnamed) {
    account_events::table
        .filter(account_events::id.eq(id))
        .select((
            (
                account_events::operation,
                account_events::session_id,
                account_events::user_id,
                account_events::table_name,
                account_events::row_namespace_id,
                account_events::row_id,
            ),
            (
                account_events::app_namespace_id,
                account_events::app_id,
                account_events::installation_namespace_id,
                account_events::installation_id,
                account_events::operator_id,
                account_events::subject_namespace_id,
                account_events::subject_id,
                account_events::provider,
                account_events::issuer,
                account_events::reason,
            ),
        ))
        .get_result(&mut fixture.admin().get().await.expect("connection"))
        .await
        .expect("read the recorded row")
}

/// The store writes through `authz.record_account_event` as
/// `account_auditor`, so a login holding only that role records both of
/// connetto's operations, each value in its own column.
#[tokio::test]
async fn a_recorded_event_lands_in_account_events_as_the_auditor() {
    let fixture = Fixture::acquire().await;
    let auditing = login_pool(&fixture, "auditing", true).await;
    let session = SessionId::from_uuid(uuid::Uuid::new_v4());
    let user = connetto_test_harness::ids::user("anna");
    let link = share_link("berlin");

    let changed = AccountEventStore::record(&auditing, &permission_change(session, "anna"))
        .await
        .expect("the auditor records a permission change");
    let minted = AccountEventStore::record(
        &auditing,
        &AuthEvent::capability_minted(session, Some(user), link),
    )
    .await
    .expect("the auditor records a mint");

    let session = Some(Uuid::from(*session.as_uuid()));
    assert_eq!(
        columns(&fixture, changed).await,
        (
            (
                AccountOperation::PermissionChange,
                session,
                Some(user),
                Some("grants".to_owned()),
                None,
                None,
            ),
            NOTHING_ELSE,
        )
    );
    assert_eq!(
        columns(&fixture, minted).await,
        (
            (
                AccountOperation::CapabilityMinted,
                session,
                Some(user),
                Some("share_links".to_owned()),
                Some(link.namespace_id),
                Some(link.id),
            ),
            NOTHING_ELSE,
        )
    );
}

#[tokio::test]
async fn an_explicit_audit_publication_member_streams_committed_rows() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    tokio::time::timeout(Duration::from_secs(30), async {
        start_replication_on(fixture.admin(), &["account_events"]).await;
        let catalog = connetto_test_harness::catalog(&engine_ddl(""));
        let config = PgStreamingConfig::new(fixture.admin_url(), SLOT, PUBLICATION);
        let mut source =
            PgStreamingCdcSource::connect(config, subql::PgDieselDatabase::clone(&catalog))
                .await
                .expect("connect to the audit publication");
        let session = SessionId::from_uuid(uuid::Uuid::new_v4());
        AccountEventStore::record(
            fixture.admin(),
            &permission_change(session, "audit-publication-reader"),
        )
        .await
        .expect("commit an account event");

        let relation = source
            .next_item()
            .await
            .expect("read the audit relation")
            .and_then(SourceItem::into_relation)
            .expect("the publication describes its audit table");
        assert_eq!(relation.table(), "account_events");
        let event = source
            .next_item()
            .await
            .expect("read the audit insert")
            .and_then(SourceItem::into_event)
            .expect("the audit row follows its relation");
        let EventType::Insert { table, data, .. } = &event.change().event_type else {
            panic!("the audit publication must deliver an insert");
        };
        assert_eq!(table.as_ref(), "account_events");
        assert_eq!(
            data.get("user_id").and_then(ColumnValue::as_str),
            Some(
                connetto_test_harness::ids::user("audit-publication-reader")
                    .to_string()
                    .as_str()
            )
        );
        assert_eq!(
            data.get("operation").and_then(ColumnValue::as_str),
            Some("permission_change")
        );
        assert_eq!(
            data.get("table_name").and_then(ColumnValue::as_str),
            Some("grants")
        );
        let session_text = session.to_string();
        assert_eq!(
            data.get("session_id").and_then(ColumnValue::as_str),
            Some(session_text.as_str())
        );
        let commit = source
            .next_item()
            .await
            .expect("read the audit commit")
            .and_then(SourceItem::into_commit)
            .expect("the audit insert belongs to a committed transaction");
        assert_eq!(commit.position().xid(), event.position().xid());
    })
    .await
    .expect("the explicit audit publication delivers its committed row");
}

/// A share mint names its link as the row and no subject, and core's logout
/// row names no row.
#[tokio::test]
async fn a_mint_names_its_link_and_a_logout_does_not() {
    let (authority, svc, fixture) = service().await;
    let pair = login(&svc, "alice").await;
    let session = session_of(&authority, &pair.access_token);
    let link = share_link("berlin");
    AccountEventStore::record(
        fixture.admin(),
        &AuthEvent::capability_minted(session, Some(pair.user_id), link),
    )
    .await
    .expect("record the mint");
    assert!(svc.logout(&pair.refresh_token).await.expect("logout"));

    let rows: Vec<Affected> = account_events::table
        .filter(account_events::session_id.eq(Uuid::from(*session.as_uuid())))
        .filter(account_events::operation.ne(AccountOperation::LoggedIn))
        .order(account_events::id)
        .select((
            account_events::operation,
            account_events::table_name,
            account_events::row_namespace_id,
            account_events::row_id,
            account_events::subject_namespace_id,
            account_events::subject_id,
        ))
        .load(&mut fixture.admin().get().await.expect("connection"))
        .await
        .expect("read the session's rows");
    assert_eq!(
        rows,
        [
            (
                AccountOperation::CapabilityMinted,
                Some("share_links".to_owned()),
                Some(link.namespace_id),
                Some(link.id),
                None,
                None,
            ),
            (AccountOperation::LoggedOut, None, None, None, None, None),
        ]
    );
    assert_eq!(
        AccountEventStore::minted_by(fixture.admin(), &[session])
            .await
            .expect("read minted links"),
        [connetto_server::MintedKey { session, link }],
    );
}

/// The `permission_change` rows of `sessions` that landed so far, read in the
/// order they were written, once `count` of them have landed. The hook writes
/// in the background, so this waits for them, at most thirty seconds.
async fn landed_sessions(
    pool: &Pool<AsyncPgConnection>,
    sessions: &[SessionId],
    count: usize,
) -> Vec<Uuid> {
    let wanted: Vec<Uuid> = sessions
        .iter()
        .map(|session| Uuid::from(*session.as_uuid()))
        .collect();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let landed: Vec<Option<Uuid>> = account_events::table
            .filter(account_events::session_id.eq_any(&wanted))
            .filter(account_events::operation.eq(AccountOperation::PermissionChange))
            .order(account_events::id)
            .select(account_events::session_id)
            .load(&mut pool.get().await.expect("connection"))
            .await
            .expect("read rows");
        if landed.len() >= count {
            return landed.into_iter().flatten().collect();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{} of {count} rows landed in time",
            landed.len()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The ready-made hook lands its rows in the order the server emitted them,
/// however many writes are in flight at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hook_lands_rows_in_the_order_they_were_emitted() {
    let fixture = Fixture::acquire().await;
    let hook = pg_audit_hook(fixture.admin().clone());

    let emitted: Vec<SessionId> = (0..64)
        .map(|_| SessionId::from_uuid(uuid::Uuid::new_v4()))
        .collect();
    for session in &emitted {
        hook(permission_change(*session, "anna"));
    }
    assert_eq!(
        landed_sessions(fixture.admin(), &emitted, emitted.len()).await,
        emitted
            .iter()
            .map(|session| Uuid::from(*session.as_uuid()))
            .collect::<Vec<_>>(),
        "the rows land in emission order"
    );
}

/// Whether the capture holds a warning carrying `message` about a
/// `permission_change` row.
fn told_about_a_change(capture: &LogCapture, message: &str) -> bool {
    capture
        .lines()
        .iter()
        .any(|line| line["message"] == message && line["op"] == "permission_change")
}

/// A row the pool cannot hand a connection for waits until it can, rather
/// than being dropped while the rows behind it land, and the wait is logged.
#[tokio::test]
async fn a_row_waits_for_a_connection_rather_than_being_dropped() {
    let fixture = Fixture::acquire().await;
    let manager =
        diesel_async::pooled_connection::AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            fixture.admin_url(),
        );
    let pool = Pool::builder()
        .max_size(1)
        .connection_timeout(Duration::from_millis(200))
        .build(manager)
        .await
        .expect("build the one-connection pool");
    let session = SessionId::from_uuid(uuid::Uuid::new_v4());
    let capture = with_capture(
        "a_row_waits_for_a_connection_rather_than_being_dropped",
        |capture| async move {
            let held = pool.get().await.expect("hold the only connection");
            let hook = pg_audit_hook(pool.clone());
            hook(permission_change(session, "anna"));
            // Long enough for the writer's ask to time out and be asked again.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            drop(held);
            capture
        },
    )
    .await;
    assert_eq!(
        landed_sessions(fixture.admin(), &[session], 1).await,
        vec![Uuid::from(*session.as_uuid())]
    );
    assert!(told_about_a_change(
        &capture,
        "audit row waiting for a connection"
    ));
}

/// A row whose insert fails is dropped and logged, and the rows behind it
/// still land.
#[tokio::test]
async fn a_row_that_cannot_be_inserted_is_dropped_and_the_next_lands() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let mallory = connetto_test_harness::ids::user("mallory");
    fixture
        .exec(&format!(
            "CREATE OR REPLACE FUNCTION refuse_mallory() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN IF NEW.user_id = '{mallory}' THEN RAISE EXCEPTION 'refused'; END IF; \
             RETURN NEW; END $$"
        ))
        .await;
    fixture
        .exec(
            "CREATE TRIGGER refuse_mallory BEFORE INSERT ON account_events \
             FOR EACH ROW EXECUTE FUNCTION refuse_mallory()",
        )
        .await;
    let refused = SessionId::from_uuid(uuid::Uuid::new_v4());
    let kept = SessionId::from_uuid(uuid::Uuid::new_v4());
    let admin = fixture.admin().clone();
    let (landed, capture) = with_capture(
        "a_row_that_cannot_be_inserted_is_dropped_and_the_next_lands",
        |capture| async move {
            let hook = pg_audit_hook(admin.clone());
            hook(permission_change(refused, "mallory"));
            hook(permission_change(kept, "anna"));
            (landed_sessions(&admin, &[refused, kept], 1).await, capture)
        },
    )
    .await;
    fixture
        .exec("DROP TRIGGER refuse_mallory ON account_events")
        .await;
    assert_eq!(landed, vec![Uuid::from(*kept.as_uuid())]);
    assert!(told_about_a_change(
        &capture,
        "audit row dropped, insert failed"
    ));
}

/// A writer whose login lost `account_auditor` after boot logs each row it
/// drops, rather than losing the rows unseen.
#[tokio::test]
async fn a_writer_without_the_auditor_role_logs_and_drops_the_row() {
    let fixture = Fixture::acquire().await;
    let unaudited = login_pool(&fixture, "unaudited", false).await;
    let session = SessionId::from_uuid(uuid::Uuid::new_v4());
    let told = with_capture(
        "a_writer_without_the_auditor_role_logs_and_drops_the_row",
        |capture| async move {
            let hook = pg_audit_hook(unaudited);
            hook(permission_change(session, "anna"));
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                if told_about_a_change(&capture, "audit row dropped, insert failed") {
                    return true;
                }
                if std::time::Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        },
    )
    .await;
    assert!(told, "the dropped row is logged");
    let landed: i64 = account_events::table
        .filter(account_events::session_id.eq(Uuid::from(*session.as_uuid())))
        .count()
        .get_result(&mut fixture.admin().get().await.expect("connection"))
        .await
        .expect("count the session's rows");
    assert_eq!(landed, 0, "the row was dropped");
}

/// A row handed to a hook whose writer has stopped, as when the runtime it
/// ran on shut down, is logged as dropped and never fails its producer.
#[test]
fn a_row_for_a_stopped_writer_is_logged_as_dropped() {
    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("a runtime")
    };
    let manager =
        diesel_async::pooled_connection::AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            "postgres://nobody@127.0.0.1:1/none",
        );
    // The writer's runtime shuts down once the hook is made, taking the
    // writer with it.
    let hook =
        runtime().block_on(async { pg_audit_hook(Pool::builder().build_unchecked(manager)) });
    let capture = runtime().block_on(with_capture(
        "a_row_for_a_stopped_writer_is_logged_as_dropped",
        |capture| async move {
            hook(permission_change(
                SessionId::from_uuid(uuid::Uuid::new_v4()),
                "anna",
            ));
            capture
        },
    ));
    assert!(told_about_a_change(
        &capture,
        "audit row dropped, the writer has stopped"
    ));
}

/// A download names the query list it ran and the archive's size, and a
/// staff request with no session behind it leaves the session empty and
/// names who acted.
#[tokio::test]
async fn a_download_names_its_scope_and_a_staff_row_names_who_acted() {
    type Row = (
        Option<Uuid>,
        Option<Uuid>,
        SyncOp,
        Option<Vec<u8>>,
        Option<i64>,
        Option<Uuid>,
    );
    let fixture = Fixture::acquire().await;
    let mut conn = fixture.admin().get().await.expect("connection");

    let session = SessionId::from_uuid(uuid::Uuid::new_v4());
    for event in [
        SyncEvent::new(
            session,
            Some(connetto_test_harness::ids::user("anna")),
            SyncOp::DataDownloaded,
        )
        .about_download([12; 32], 4096),
        SyncEvent::by_operator(
            connetto_test_harness::ids::user("anna"),
            SyncOp::DataErased,
            connetto_test_harness::ids::user("marco"),
        ),
    ] {
        SyncStore::record(fixture.admin(), event)
            .await
            .expect("insert");
    }

    let mut rows: Vec<Row> = diesel_async::RunQueryDsl::load(
        connetto_sync_events::table
            .left_join(
                connetto_sync_event_downloads::table
                    .on(connetto_sync_event_downloads::id.eq(connetto_sync_events::id)),
            )
            .select((
                connetto_sync_events::session_id,
                connetto_sync_events::user_id,
                connetto_sync_events::operation,
                connetto_sync_event_downloads::query_list_hash.nullable(),
                connetto_sync_event_downloads::archive_size.nullable(),
                connetto_sync_events::operator_id,
            )),
        &mut conn,
    )
    .await
    .expect("read rows");
    rows.sort_by_key(|row| row.4.is_none());
    assert_eq!(
        rows,
        vec![
            (
                Some(Uuid::from(*session.as_uuid())),
                Some(connetto_test_harness::ids::user("anna")),
                SyncOp::DataDownloaded,
                Some(vec![12; 32]),
                Some(4096),
                None,
            ),
            (
                None,
                Some(connetto_test_harness::ids::user("anna")),
                SyncOp::DataErased,
                None,
                None,
                Some(connetto_test_harness::ids::user("marco")),
            ),
        ]
    );
}

/// An awaited row that cannot be written fails its caller, where the hook
/// would only log it.
#[tokio::test]
async fn an_awaited_row_that_cannot_be_written_fails_the_caller() {
    let fixture = Fixture::acquire().await;
    let event = || {
        SyncEvent::by_operator(
            connetto_test_harness::ids::user("anna"),
            SyncOp::DataErased,
            connetto_test_harness::ids::user("marco"),
        )
    };

    SyncStore::record(fixture.admin(), event())
        .await
        .expect("the row is written while the table exists");
    let mut conn = fixture.admin().get().await.expect("connection");
    sql_query(
        "DROP TABLE connetto_sync_event_downloads, connetto_sync_event_writes, connetto_sync_events",
    )
    .execute(&mut conn)
    .await
    .expect("drop");
    assert!(
        SyncStore::record(fixture.admin(), event()).await.is_err(),
        "a row that cannot be written is an error"
    );
}
