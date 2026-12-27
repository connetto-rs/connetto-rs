//! PostgreSQL persistence for account and synchronization events.

use std::time::Duration;

use connetto_core::SessionId;
use connetto_schema_sync::{connetto_sync_event_downloads, connetto_sync_events};
use connetto_server::audit::{
    AUTH_OP_TYPE, AuthEvent, AuthOp, ConnettoAuditSchema, SyncEvent, SyncOp, SyncStore,
    pg_audit_hook,
};
use connetto_server::defaults::ConnettoDefaults;
use connetto_server::writer_schema::SettlePath;
use connetto_test_harness::{Fixture, PUBLICATION, SLOT, engine_ddl, start_replication_on};
use diesel::prelude::*;
use diesel::sql_query;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl};
use pg_walstream::{ColumnValue, EventType};
use subql::{CdcSource, PgStreamingCdcSource, PgStreamingConfig, SourceItem};

use super::logging::{LogCapture, with_capture};

/// Serializes these tests. Each drops and recreates the one `auth_events`
/// table and its enum type, so concurrent runs race on the DDL. Same treatment
/// `e2e.rs` gives the fixtures it shares.
static PG_SERIAL: std::sync::LazyLock<tokio::sync::Mutex<()>> =
    std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

// The default schema over `Id = String`, matching `authn_db.rs`.
use connetto_server::defaults::{ConnettoAudit, auth_events};

/// Recreates the reference audit enum and table.
async fn reset_audit_table(pool: &Pool<AsyncPgConnection>) {
    let mut conn = pool.get().await.expect("connection");
    for stmt in [
        "DROP TABLE IF EXISTS auth_events".to_owned(),
        format!("DROP TYPE IF EXISTS {AUTH_OP_TYPE}"),
    ] {
        sql_query(stmt).execute(&mut conn).await.expect("ddl");
    }
    connetto_test_harness::provision_audit(pool).await;
}

/// Every value the contract declares must survive Postgres.
///
/// The `op` column is a Postgres enum rather than text precisely so a value
/// outside the set is rejected by the database, which only holds if both ends
/// agree on every label. A Rust variant whose label the type does not declare
/// fails on write, and one Postgres accepts but Rust cannot decode fails on
/// read, so the round trip is the assertion that keeps the two in step.
#[tokio::test]
async fn every_audit_op_round_trips_through_postgres() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    reset_audit_table(fixture.admin()).await;
    let mut conn = fixture.admin().get().await.expect("connection");

    let all = [
        AuthOp::LoggedIn,
        AuthOp::LoggedOut,
        AuthOp::SessionRevoked,
        AuthOp::EndedByOwner,
        AuthOp::EndedAll,
        AuthOp::EndedOthers,
        AuthOp::EndedByBan,
        AuthOp::TokenReplayed,
        AuthOp::CapabilityMinted,
        AuthOp::PermissionChange,
        AuthOp::Banned,
        AuthOp::BanLifted,
    ];
    for op in all {
        let session = SessionId::from_uuid(uuid::Uuid::new_v4());
        diesel_async::RunQueryDsl::execute(
            ConnettoAudit::audit_insert(AuthEvent::new(
                session,
                Some(connetto_test_harness::ids::user("alice")),
                op,
            )),
            &mut conn,
        )
        .await
        .unwrap_or_else(|err| panic!("insert {}: {err}", op.label()));

        let read: AuthOp = diesel_async::RunQueryDsl::get_result(
            auth_events::table
                .filter(auth_events::session.eq(session))
                .select(auth_events::op),
            &mut conn,
        )
        .await
        .unwrap_or_else(|err| panic!("read back {}: {err}", op.label()));
        assert_eq!(read, op, "{} did not round trip", op.label());
    }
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
            .filter(
                connetto_sync_events::session_id.eq(rosetta_uuid::Uuid::from(*session.as_uuid())),
            )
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
        .filter(connetto_sync_events::session_id.eq(rosetta_uuid::Uuid::from(*session.as_uuid())))
        .count()
        .get_result::<i64>(&mut connection)
        .await
        .expect("read events");
    assert_eq!(count, 0);
}

#[tokio::test]
async fn courier_receipts_are_visible_only_to_the_author_and_actual_courier() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    reset_audit_table(fixture.admin()).await;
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

#[tokio::test]
async fn an_explicit_audit_publication_member_streams_committed_rows() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    tokio::time::timeout(Duration::from_secs(30), async {
        start_replication_on(fixture.admin(), &["auth_events"]).await;
        let catalog = connetto_test_harness::catalog(&engine_ddl(""));
        let config = PgStreamingConfig::new(fixture.admin_url(), SLOT, PUBLICATION);
        let mut source =
            PgStreamingCdcSource::connect(config, subql::PgDieselDatabase::clone(&catalog))
                .await
                .expect("connect to the audit publication");
        let session = SessionId::from_uuid(uuid::Uuid::new_v4());
        let mut conn = fixture.admin().get().await.expect("connection");
        diesel_async::RunQueryDsl::execute(
            ConnettoAudit::audit_insert(login(session, "audit-publication-reader")),
            &mut conn,
        )
        .await
        .expect("commit an audit event");

        let relation = source
            .next_item()
            .await
            .expect("read the audit relation")
            .and_then(SourceItem::into_relation)
            .expect("the publication describes its audit table");
        assert_eq!(relation.table(), "auth_events");
        let event = source
            .next_item()
            .await
            .expect("read the audit insert")
            .and_then(SourceItem::into_event)
            .expect("the audit row follows its relation");
        let EventType::Insert { table, data, .. } = &event.change().event_type else {
            panic!("the audit publication must deliver an insert");
        };
        assert_eq!(table.as_ref(), "auth_events");
        assert_eq!(
            data.get("user_id").and_then(ColumnValue::as_str),
            Some(
                connetto_test_harness::ids::user("audit-publication-reader")
                    .to_string()
                    .as_str()
            )
        );
        assert_eq!(
            data.get("op").and_then(ColumnValue::as_str),
            Some("logged_in")
        );
        let session_text = session.to_string();
        assert_eq!(
            data.get("session").and_then(ColumnValue::as_str),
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

/// A label Postgres does not declare must be refused rather than stored.
///
/// This is what the enum column buys over text, so it is asserted rather than
/// assumed.
#[tokio::test]
async fn an_undeclared_op_label_is_refused() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    reset_audit_table(fixture.admin()).await;
    let mut conn = fixture.admin().get().await.expect("connection");

    let refused = sql_query(format!(
        "INSERT INTO auth_events (session, op) VALUES ('{}', 'grant_rejected')",
        SessionId::from_uuid(uuid::Uuid::new_v4())
    ))
    .execute(&mut conn)
    .await;
    assert!(
        refused.is_err(),
        "a label outside the declared set must be refused by Postgres"
    );
}

/// A share mint records its link without naming a shared resource.
#[tokio::test]
async fn a_mint_names_its_link_and_a_logout_does_not() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    reset_audit_table(fixture.admin()).await;
    let mut conn = fixture.admin().get().await.expect("connection");

    let mint_session = SessionId::from_uuid(uuid::Uuid::new_v4());
    diesel_async::RunQueryDsl::execute(
        ConnettoAudit::audit_insert(
            AuthEvent::new(
                mint_session,
                Some(connetto_test_harness::ids::user("alice")),
                AuthOp::CapabilityMinted,
            )
            .about_key(super::share_link_fixture::FIRST),
        ),
        &mut conn,
    )
    .await
    .expect("insert mint");

    let logout_session = SessionId::from_uuid(uuid::Uuid::new_v4());
    diesel_async::RunQueryDsl::execute(
        ConnettoAudit::audit_insert(AuthEvent::new(
            logout_session,
            Some(connetto_test_harness::ids::user("alice")),
            AuthOp::LoggedOut,
        )),
        &mut conn,
    )
    .await
    .expect("insert logout");

    let (table_name, pk): (Option<String>, Option<uuid::Uuid>) =
        diesel_async::RunQueryDsl::get_result(
            auth_events::table
                .filter(auth_events::session.eq(mint_session))
                .select((auth_events::table_name, auth_events::pk)),
            &mut conn,
        )
        .await
        .expect("read mint");
    assert_eq!(table_name, None);
    let subject: Option<String> = diesel_async::RunQueryDsl::get_result(
        auth_events::table
            .filter(auth_events::session.eq(mint_session))
            .select(auth_events::subject),
        &mut conn,
    )
    .await
    .expect("read the minted key");
    assert_eq!(
        subject.as_deref(),
        Some(super::share_link_fixture::FIRST),
        "the mint names the key it minted"
    );
    assert_eq!(pk, None);
    let minted = ConnettoAudit::minted_by(&mut conn, vec![mint_session])
        .await
        .expect("read minted links");
    assert_eq!(
        minted,
        [connetto_server::MintedKey {
            session: mint_session,
            subject: super::share_link_fixture::FIRST.to_owned(),
        }],
    );

    let (table_name, pk): (Option<String>, Option<uuid::Uuid>) =
        diesel_async::RunQueryDsl::get_result(
            auth_events::table
                .filter(auth_events::session.eq(logout_session))
                .select((auth_events::table_name, auth_events::pk)),
            &mut conn,
        )
        .await
        .expect("read logout");
    assert_eq!(table_name, None, "a logout names no row");
    assert_eq!(pk, None, "a logout names no row");
}

/// A login names its provider and issuer on its own row, and a logout names
/// neither.
#[tokio::test]
async fn a_login_names_its_provider_and_a_logout_does_not() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    reset_audit_table(fixture.admin()).await;
    let mut conn = fixture.admin().get().await.expect("connection");

    let session = SessionId::from_uuid(uuid::Uuid::new_v4());
    for event in [
        AuthEvent::new(
            session,
            Some(connetto_test_harness::ids::user("alice")),
            AuthOp::LoggedIn,
        )
        .about_login("google", "https://accounts.google.com"),
        AuthEvent::new(
            session,
            Some(connetto_test_harness::ids::user("alice")),
            AuthOp::LoggedOut,
        ),
    ] {
        diesel_async::RunQueryDsl::execute(ConnettoAudit::audit_insert(event), &mut conn)
            .await
            .expect("insert");
    }

    let rows: Vec<(AuthOp, Option<String>, Option<String>)> = diesel_async::RunQueryDsl::load(
        auth_events::table
            .filter(auth_events::session.eq(session))
            .order(auth_events::at)
            .select((auth_events::op, auth_events::provider, auth_events::issuer)),
        &mut conn,
    )
    .await
    .expect("read back");
    let login = rows
        .iter()
        .find(|(op, _, _)| *op == AuthOp::LoggedIn)
        .expect("the login row");
    assert_eq!(login.1.as_deref(), Some("google"));
    assert_eq!(login.2.as_deref(), Some("https://accounts.google.com"));
    let logout = rows
        .iter()
        .find(|(op, _, _)| *op == AuthOp::LoggedOut)
        .expect("the logout row");
    assert_eq!((logout.1.as_deref(), logout.2.as_deref()), (None, None));
}

/// The database clock stamps the row, not the emitting process.
#[tokio::test]
async fn the_database_clock_stamps_the_row() {
    #[derive(QueryableByName)]
    struct Skew {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        secs: i64,
    }
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    reset_audit_table(fixture.admin()).await;
    let mut conn = fixture.admin().get().await.expect("connection");

    let session = SessionId::from_uuid(uuid::Uuid::new_v4());
    diesel_async::RunQueryDsl::execute(
        ConnettoAudit::audit_insert(AuthEvent::new(session, None, AuthOp::LoggedOut)),
        &mut conn,
    )
    .await
    .expect("insert");

    let skew: Skew = sql_query(format!(
        "SELECT CAST(EXTRACT(EPOCH FROM (now() - at)) AS BIGINT) AS secs \
         FROM auth_events WHERE session = '{session}'"
    ))
    .get_result(&mut conn)
    .await
    .expect("read stamp");
    assert!(
        skew.secs.abs() < 5,
        "the row is stamped by the database clock, skew {}s",
        skew.secs
    );
}

/// One login event for `session`, as `user` signs in.
fn login(session: SessionId, user: &str) -> AuthEvent {
    AuthEvent::new(
        session,
        Some(connetto_test_harness::ids::user(user)),
        AuthOp::LoggedIn,
    )
}

/// The sessions of the rows landed so far, read by time, once `count` of
/// them have landed. The hook writes in the background, so this waits for
/// them, at most thirty seconds.
async fn landed_sessions(pool: &Pool<AsyncPgConnection>, count: usize) -> Vec<Option<SessionId>> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let landed: Vec<Option<SessionId>> = {
            let mut conn = pool.get().await.expect("connection");
            diesel_async::RunQueryDsl::load(
                auth_events::table
                    .order(auth_events::at)
                    .select(auth_events::session),
                &mut conn,
            )
            .await
            .expect("read rows")
        };
        if landed.len() >= count {
            return landed;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "{} of {count} rows landed in time",
            landed.len()
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// The ready-made hook lands its rows in the order the server emitted them,
/// so a trail read by time never shows a logout ahead of its login, however
/// many writes are in flight at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hook_lands_rows_in_the_order_they_were_emitted() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    reset_audit_table(fixture.admin()).await;
    let hook = pg_audit_hook::<ConnettoDefaults>(fixture.admin().clone());

    let emitted: Vec<SessionId> = (0..64)
        .map(|_| SessionId::from_uuid(uuid::Uuid::new_v4()))
        .collect();
    for session in &emitted {
        hook(login(*session, "anna"));
    }
    assert_eq!(
        landed_sessions(fixture.admin(), emitted.len()).await,
        emitted.into_iter().map(Some).collect::<Vec<_>>(),
        "the rows land in emission order"
    );
}

/// Whether the capture holds a warning carrying `message` about a login row.
fn told_about_a_login(capture: &LogCapture, message: &str) -> bool {
    capture
        .lines()
        .iter()
        .any(|line| line["message"] == message && line["op"] == "logged_in")
}

/// A row the pool cannot hand a connection for waits until it can, rather
/// than being dropped while the rows behind it land, and the wait is logged.
#[tokio::test]
async fn a_row_waits_for_a_connection_rather_than_being_dropped() {
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    reset_audit_table(fixture.admin()).await;
    let manager =
        diesel_async::pooled_connection::AsyncDieselConnectionManager::<AsyncPgConnection>::new(
            fixture.admin_url(),
        );
    let pool = Pool::builder()
        .max_size(1)
        .connection_timeout(std::time::Duration::from_millis(200))
        .build(manager)
        .await
        .expect("build the one-connection pool");
    let session = SessionId::from_uuid(uuid::Uuid::new_v4());
    let capture = with_capture(
        "a_row_waits_for_a_connection_rather_than_being_dropped",
        |capture| async move {
            let held = pool.get().await.expect("hold the only connection");
            let hook = pg_audit_hook::<ConnettoDefaults>(pool.clone());
            hook(login(session, "anna"));
            // Long enough for the writer's ask to time out and be asked again.
            tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            drop(held);
            capture
        },
    )
    .await;
    assert_eq!(
        landed_sessions(fixture.admin(), 1).await,
        vec![Some(session)]
    );
    assert!(told_about_a_login(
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
    reset_audit_table(fixture.admin()).await;
    {
        let mut conn = fixture.admin().get().await.expect("connection");
        for statement in [
            "CREATE OR REPLACE FUNCTION refuse_mallory() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN IF NEW.user_id = '05b825f1-37bb-5b69-8b75-60f36a9b4b66' THEN RAISE EXCEPTION 'refused'; END IF; \
             RETURN NEW; END $$",
            "CREATE TRIGGER refuse_mallory BEFORE INSERT ON auth_events \
             FOR EACH ROW EXECUTE FUNCTION refuse_mallory()",
        ] {
            sql_query(statement)
                .execute(&mut conn)
                .await
                .expect("arm the refusal");
        }
    }
    let refused = SessionId::from_uuid(uuid::Uuid::new_v4());
    let kept = SessionId::from_uuid(uuid::Uuid::new_v4());
    let admin = fixture.admin().clone();
    let (landed, capture) = with_capture(
        "a_row_that_cannot_be_inserted_is_dropped_and_the_next_lands",
        |capture| async move {
            let hook = pg_audit_hook::<ConnettoDefaults>(admin.clone());
            hook(login(refused, "mallory"));
            hook(login(kept, "anna"));
            (landed_sessions(&admin, 1).await, capture)
        },
    )
    .await;
    assert_eq!(landed, vec![Some(kept)]);
    assert!(told_about_a_login(
        &capture,
        "audit row dropped, insert failed"
    ));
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
    let hook = runtime().block_on(async {
        pg_audit_hook::<ConnettoDefaults>(Pool::builder().build_unchecked(manager))
    });
    let capture = runtime().block_on(with_capture(
        "a_row_for_a_stopped_writer_is_logged_as_dropped",
        |capture| async move {
            hook(login(SessionId::from_uuid(uuid::Uuid::new_v4()), "anna"));
            capture
        },
    ));
    assert!(told_about_a_login(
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
        Option<rosetta_uuid::Uuid>,
        Option<rosetta_uuid::Uuid>,
        SyncOp,
        Option<Vec<u8>>,
        Option<i64>,
        Option<rosetta_uuid::Uuid>,
    );
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    reset_audit_table(fixture.admin()).await;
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
                Some(rosetta_uuid::Uuid::from(*session.as_uuid())),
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
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    reset_audit_table(fixture.admin()).await;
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
