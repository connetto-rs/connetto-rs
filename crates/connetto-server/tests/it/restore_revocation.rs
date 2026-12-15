//! Needs Docker: the fixture starts its own Postgres.
//!
//! A slot resuming past the reconnect log revokes every login session, the
//! sign of a restore that rewound the session store (R122). The first boot
//! records where the slot stood, so a backup taken before any change reached
//! the log still meets a slot past it once restored, and a running server
//! whose feed reconnects past its log revokes as a boot does.

use std::time::{Duration, Instant};

use connetto_test_harness::server_fixture::{PG_SERIAL, exec, mint_tokens, reset_fixture};
use connetto_test_harness::{Fixture, OPLOG_MAJOR, SLOT, isolated_session_keyring};
use diesel_async::AsyncPgConnection;
use diesel_async::pooled_connection::bb8::Pool;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use super::lifecycle::{admin_pool, builder_over, wait_ready};

/// How long a running server is given to reconnect its feed and revoke.
const REVOCATION_BOUND: Duration = Duration::from_secs(30);

/// A server serving on its own port until `stop` is sent.
struct Running {
    base: String,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
    _keys: tempfile::TempDir,
    _idp: connetto_test_harness::MockOauth,
}

impl Running {
    async fn boot(fixture: &Fixture) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind a listener");
        let port = listener.local_addr().expect("local address").port();
        let (builder, idp, keys) = builder_over(fixture, port).await;
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            builder
                .serve(listener, async move {
                    let _ = stopped.await;
                })
                .await
                .expect("the server serves");
        });
        let base = format!("http://127.0.0.1:{port}");
        wait_ready(&base).await;
        Self {
            base,
            stop,
            task,
            _keys: keys,
            _idp: idp,
        }
    }

    async fn shut(self) {
        let _ = self.stop.send(());
        self.task.await.expect("the server stops");
    }
}

/// What `/auth/refresh` answers `token`, and the token it rotated to.
async fn refresh(base: &str, token: &str) -> (u16, Option<String>) {
    let response = reqwest::Client::new()
        .post(format!("{base}/auth/refresh"))
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(serde_json::json!({ "refresh_token": token }).to_string())
        .send()
        .await
        .expect("POST /auth/refresh");
    let status = response.status().as_u16();
    let body: serde_json::Value = response.json().await.unwrap_or_default();
    (
        status,
        body["refresh_token"].as_str().map(ToOwned::to_owned),
    )
}

/// Copy every reconnect log table aside, what a backup taken now would hold of the log.
async fn back_up_the_log(pool: &Pool<AsyncPgConnection>) {
    exec(
        pool,
        &format!(
            "DO $$ DECLARE t TEXT; BEGIN \
               FOREACH t IN ARRAY ARRAY['connetto_oplog_entries', 'connetto_oplog_commits', \
                 'connetto_oplog_xids', 'connetto_oplog_refusals', 'connetto_oplog_rules'] LOOP \
                 EXECUTE format('DROP TABLE IF EXISTS %I', 'backup_' || t); \
                 EXECUTE format('CREATE TABLE %I AS SELECT * FROM %I WHERE major = {OPLOG_MAJOR}', 'backup_' || t, t); \
               END LOOP; \
             END $$"
        ),
    )
    .await;
}

/// Put back the log [`back_up_the_log`] copied, as restoring that backup would.
async fn restore_the_log(pool: &Pool<AsyncPgConnection>) {
    exec(
        pool,
        &format!(
            "DO $$ DECLARE t TEXT; BEGIN \
               FOREACH t IN ARRAY ARRAY['connetto_oplog_entries', 'connetto_oplog_commits', \
                 'connetto_oplog_xids', 'connetto_oplog_refusals', 'connetto_oplog_rules'] LOOP \
                 EXECUTE format('DELETE FROM %I WHERE major = {OPLOG_MAJOR}', t); \
                 EXECUTE format('INSERT INTO %I SELECT * FROM %I WHERE major = {OPLOG_MAJOR}', t, 'backup_' || t); \
                 EXECUTE format('DROP TABLE %I', 'backup_' || t); \
               END LOOP; \
             END $$"
        ),
    )
    .await;
}

/// A restore of a backup taken after people logged in and before any change
/// reached the log, made while the server was stopped, revokes every session
/// at the next boot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restore_of_a_backup_older_than_the_first_change_revokes_every_session() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let pool = admin_pool(&fixture).await;
    reset_fixture(&pool, &fixture).await;
    fixture.provision_auth_tables().await;

    let server = Running::boot(&fixture).await;
    back_up_the_log(&pool).await;
    let (_token, _user, refresh_token) = mint_tokens(&server.base, "milan").await;
    server.shut().await;

    // A restart with the slot where the log left it revokes nothing.
    let server = Running::boot(&fixture).await;
    let (status, rotated) = refresh(&server.base, &refresh_token).await;
    assert_eq!(status, 200, "an ordinary restart keeps every session");
    let rotated = rotated.expect("a rotated refresh token");
    server.shut().await;

    // The restored log ends where the backup found it, and the slot resumes
    // at the database's current position, past every change since.
    restore_the_log(&pool).await;
    exec(
        &pool,
        &format!("SELECT pg_replication_slot_advance('{SLOT}', pg_current_wal_lsn())"),
    )
    .await;

    let server = Running::boot(&fixture).await;
    let (status, _) = refresh(&server.base, &rotated).await;
    assert_eq!(
        status, 401,
        "the boot past the restored log revoked every session"
    );
    server.shut().await;
}

/// A running server whose feed reconnects to a slot recreated past its log
/// revokes every session without waiting for a boot.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_running_server_finding_the_slot_past_its_log_revokes_every_session() {
    let _keyring = isolated_session_keyring();
    let _serial = PG_SERIAL.lock().await;
    let fixture = Fixture::acquire().await;
    let pool = admin_pool(&fixture).await;
    reset_fixture(&pool, &fixture).await;
    fixture.provision_auth_tables().await;

    let server = Running::boot(&fixture).await;
    let (_token, _user, refresh_token) = mint_tokens(&server.base, "milan").await;

    // The feed is cut and its slot recreated at the current position, which
    // the login's own writes moved past what the log recorded.
    exec(
        &pool,
        &format!(
            "DO $$ DECLARE holder INT; BEGIN \
               SELECT active_pid INTO holder FROM pg_replication_slots WHERE slot_name = '{SLOT}'; \
               IF holder IS NOT NULL THEN PERFORM pg_terminate_backend(holder, 5000); END IF; \
               PERFORM pg_drop_replication_slot('{SLOT}'); \
             END $$"
        ),
    )
    .await;
    exec(
        &pool,
        &format!("SELECT pg_create_logical_replication_slot('{SLOT}', 'pgoutput')"),
    )
    .await;

    let deadline = Instant::now() + REVOCATION_BOUND;
    let mut token = refresh_token;
    loop {
        let (status, rotated) = refresh(&server.base, &token).await;
        if status == 401 {
            break;
        }
        assert_eq!(status, 200, "a live session refreshes until it is revoked");
        assert!(
            Instant::now() < deadline,
            "the reconnected feed never revoked the session"
        );
        token = rotated.expect("a rotated refresh token");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    server.shut().await;
}
