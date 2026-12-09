//! Device enrolment on a native client, end to end (R74 step 3, proof 1).
//!
//! A real keyring build signs in against the in-process auth router and a
//! containerised OIDC provider, then connects over a real WebSocket to an
//! in-process `SessionManager` whose handshake authority verifies the auth
//! service's tokens. Each scenario runs in a child process whose keyring
//! auto-detection resolves to sealed files on disk, so a desktop's D-Bus
//! Secret Service is never reached, and every wait runs against a deadline.
//!
//! Needs Docker, since the fixture starts its own Postgres and the login
//! walks a containerised provider.

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use connetto_client::{
    Auth, BrowserOpener, CertificateError, ClientEvent, EnrolmentOutcome, Keyring, KeyringAuth,
    KeyringKeyStore, KeyringStore, NativeClient, NativeClientBuilder, NativeDurable,
    REPLICA_PREFIX, SyncStatus, WipePart, device_key_record, replica_db_name,
};
use connetto_core::device_cert::{
    AttestationLevel, CertificateSerial, DeploymentId, DeviceCertificate, DeviceIssuer, KeyHome,
    KeyId, RootCa,
};
use connetto_core::messages::{EnrolRefusal, WriterAnswer, WriterOutcome, WriterRef};
use connetto_core::test_support::TestGrantChecker;
use connetto_core::traits::ReplicaKeyStore as _;
use connetto_core::traits::{HandshakeAuthority, RefreshTokenStore};
use connetto_server::device_cert::{DeviceCertConfig, DeviceEnrolment, EnrolmentStore};
use connetto_server::{
    AbuseConfig, AuthConfig, AuthHooks, AuthService, DbAuthStore, DefaultAuthHooks, DeviceEnrolled,
    GenericOidcProvider, HookError, HookFuture, ManagerBuilder, Materializer, PgReadConnector,
    PgSnapshotSource, ProviderRegistry, RedirectPolicy, RequestGuard, RuntimeWritableCatalog,
    SessionManager, ThrottleConfig, TierLimits, TokenAuthority, VerifiedClaims, WebSocketTransport,
    auth_router, loopback, pg_write_target,
};
use connetto_test_harness::native_client;
use connetto_test_harness::{Client, Fixture, MOCK_OAUTH_PROVIDER, MockOauth, RosterAuth};
use diesel::insert_into;
use diesel::prelude::*;
use openidconnect::reqwest;
use rcgen::{KeyPair, PKCS_ECDSA_P256_SHA256, PublicKeyData};
use tempfile::tempdir;

/// App ids the device-writer state phases sign in under, one per phase.
const APP_WD_TAIL_BIND: &str = "r75-wd-tail-bind";
const APP_WD_DEVICE_BIND: &str = "r75-wd-device-bind";
const APP_WD_FIRST_CERT: &str = "r75-wd-first-cert";
const APP_WD_TAIL_SETTLES: &str = "r75-wd-tail-settles";
const APP_WD_RETIRING: &str = "r75-wd-retiring";
const APP_WD_REVOKED: &str = "r75-wd-revoked";

/// The longest any bounded wait in a phase runs.
const BOUND: Duration = Duration::from_secs(60);
/// A day, the unit the issuer validity is spelled in.
const DAY: Duration = Duration::from_hours(24);

/// Names the phase a driver re-execs, so the child runs one scenario.
const PHASE: &str = "CONNETTO_R74_PHASE";

/// A one-table fixture schema the client and the server each name in their own
/// DDL, the way the suites that sync a table spell it.
const PG_DDL: &str = "-- connetto:major 1\nCREATE TABLE devices (id INT PRIMARY KEY, label TEXT);";
// `IF NOT EXISTS` because `connect` replays the caller's DDL on every open.
const SQLITE_DDL: &str = "CREATE TABLE IF NOT EXISTS devices (id INTEGER PRIMARY KEY, label TEXT);";

/// A manager whose computed subscriptions read through connetto's connector.
type Manager = SessionManager<PgSnapshotSource, RosterAuth, EnrolmentSchema, PgReadConnector>;

/// One keyring service per scenario, so a shared store never crosses two.
const APP_ENROL: &str = "r74-enrolment";
const APP_RENEW: &str = "r74-renewal";
const APP_REISSUE: &str = "r74-reissue";
const APP_CAP: &str = "r74-cap";
const APP_REVOKE: &str = "r74-revoke";
const APP_REVOKE_RETRY: &str = "r105-revoke-retry";
const APP_REVOKE_CRASHED: &str = "r105-revoke-crashed";
const APP_NONE: &str = "r74-no-issuer";
const APP_RESTART: &str = "r74-restart";
const APP_OFFLINE: &str = "r74-offline";
const APP_FORGET: &str = "r74-forget";
const APP_PHONE: &str = "r74-phone";
const APP_LAPTOP: &str = "r74-laptop";
const APP_LEARNED: &str = "r74-learned";
const APP_UNTRUSTED: &str = "r74-untrusted";
const APP_NO_ROOTS: &str = "r74-no-roots";
const APP_ROTATION: &str = "r74-rotation";
const APP_CLOCK_BEHIND: &str = "r74-clock-behind";
const APP_CLOCK_AHEAD: &str = "r74-clock-ahead";
const APP_ATTESTATION: &str = "r74-attestation";
const APP_LOST_KEY: &str = "r74-lost-key";
const APP_ADOPTED: &str = "pushup-adopted";
#[cfg(feature = "peer")]
const APP_PEER_A: &str = "r76-peer-a";
#[cfg(feature = "peer")]
const APP_PEER_B: &str = "r76-peer-b";
#[cfg(feature = "peer")]
const APP_PEER_C: &str = "r76-peer-c";

mod schema {
    #[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    pub struct Descriptor {
        pub name: String,
        pub city: String,
    }

    connetto_server::connetto_schema! {
        pub struct EnrolmentSchema;

        audit_row_key: uuid::Uuid => diesel::sql_types::Uuid,
        audit_ddl: connetto_server::connetto_audit_ddl!("UUID"),
        device_descriptor: Descriptor {
            name: diesel::sql_types::Text,
            city: diesel::sql_types::Text,
        },
    }
}

use schema::{Descriptor, EnrolmentSchema};

/// Re-run `phase` in a child process whose keyring auto-detection resolves to
/// sealed files, and fail this test, with the child's output, unless it
/// passes. The builder's `.keyring()` store is detected, never named, and a
/// desktop's D-Bus Secret Service dismisses headless, so the phase runs where
/// detection settles on files.
fn run_phase(phase: &str) {
    let dir = tempdir().expect("tempdir");
    let credentials = dir.path().join("credentials");
    let state = dir.path().join("state");
    std::fs::create_dir_all(&credentials).expect("credentials");
    std::fs::create_dir_all(&state).expect("state");
    std::fs::write(credentials.join("connetto.wrap-key"), [1u8; 32]).expect("wrap key");
    let output = Command::new(std::env::current_exe().expect("the test binary"))
        .args([
            "enrolment::enrolment_phase",
            "--exact",
            "--ignored",
            "--nocapture",
        ])
        .env_remove("CREDENTIALS_DIRECTORY")
        .env_remove("STATE_DIRECTORY")
        .env("CREDENTIALS_DIRECTORY", credentials)
        .env("STATE_DIRECTORY", state)
        .env(PHASE, phase)
        .output()
        .expect("spawn the phase");
    assert!(
        output.status.success(),
        "the {phase} phase failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The phase the drivers re-exec, run in a child with the sealed-file keyring
/// env. Run alone it does nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a phase the enrolment drivers run in a child process"]
async fn enrolment_phase() {
    let Ok(phase) = std::env::var(PHASE) else {
        return;
    };
    match phase.as_str() {
        "first" => Box::pin(first_connect()).await,
        "application-refused" => Box::pin(application_refused()).await,
        "renewal" => Box::pin(renewal()).await,
        "reissue" => Box::pin(reissue()).await,
        "cap" => Box::pin(cap()).await,
        "revoke" => Box::pin(revoke()).await,
        "revoke-retry" => Box::pin(revoke_retry()).await,
        "revoke-crashed" => Box::pin(revoke_crashed()).await,
        "spectator" => Box::pin(spectator()).await,
        "restart" => Box::pin(restart()).await,
        "offline" => Box::pin(offline()).await,
        "forget" => Box::pin(forget()).await,
        "report" => Box::pin(report()).await,
        "learned" => Box::pin(learned_at_connect()).await,
        "untrusted" => Box::pin(untrusted()).await,
        "no-roots" => Box::pin(no_roots()).await,
        "rotation" => Box::pin(rotation_withdraws()).await,
        "clock-behind" => Box::pin(clock_behind()).await,
        "clock-ahead" => Box::pin(clock_ahead()).await,
        "attestation" => Box::pin(attestation()).await,
        "lost-key" => Box::pin(lost_key()).await,
        "adopted" => Box::pin(adopted()).await,
        #[cfg(feature = "peer")]
        "peer" => Box::pin(peer_report()).await,
        "wd-tail-bind" => Box::pin(wd_tail_bind()).await,
        "wd-device-bind" => Box::pin(wd_device_bind()).await,
        "wd-first-cert" => Box::pin(wd_first_cert()).await,
        "wd-tail-settles" => Box::pin(wd_tail_settles()).await,
        "wd-retiring" => Box::pin(wd_retiring()).await,
        "wd-revoked" => Box::pin(wd_revoked()).await,
        other => panic!("unknown enrolment phase {other:?}"),
    }
}

/// An issuer valid for a year and a month from now, under a fresh root.
///
/// The key is made with the suite's own `rcgen` and the issuer loads it from
/// PKCS #8 bytes, so the suite's key pair never crosses the crate boundary as
/// a `KeyPair` value.
fn issuer() -> DeviceIssuer {
    let (root, cert, key) = authority();
    DeviceIssuer::from_pkcs8(cert.clone(), key, root).expect("load")
}

/// The one root, issuer certificate and issuer key of this process.
fn authority() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    &rotation().0
}

/// The process's fixture bytes: the root, its first issuer and that issuer's
/// key, a second issuer and key under the same root, and a list the root
/// signed revoking the first issuer.
struct Rotation((Vec<u8>, Vec<u8>, Vec<u8>), (Vec<u8>, Vec<u8>), Vec<u8>);

static ROTATION: std::sync::LazyLock<Rotation> = std::sync::LazyLock::new(|| {
    let now = SystemTime::now();
    let root = RootCa::create(
        DeploymentId::from_uuid(uuid::Uuid::from_u128(0x5eed)),
        now - DAY,
        3650 * DAY,
    )
    .expect("root");
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("issuer key");
    let cert = root
        .sign_issuer(
            &key.subject_public_key_info(),
            now - DAY,
            395 * DAY,
            CertificateSerial::new([1; 16]).expect("the serial is positive"),
        )
        .expect("issuer");
    let next_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("next issuer key");
    let next_cert = root
        .sign_issuer(
            &next_key.subject_public_key_info(),
            now - DAY,
            395 * DAY,
            CertificateSerial::new([2; 16]).expect("the serial is positive"),
        )
        .expect("next issuer");
    let root_list = root
        .sign_list(
            1,
            &[connetto_core::device_cert::Revoked {
                serial: connetto_core::device_cert::certificate_serial(&cert).expect("serial"),
                at: now,
            }],
            now,
            now + 395 * DAY,
        )
        .expect("the root revokes the first issuer");
    Rotation(
        (root.certificate().to_vec(), cert, key.serialize_der()),
        (next_cert, next_key.serialize_der()),
        root_list,
    )
});

fn rotation() -> &'static Rotation {
    &ROTATION
}

/// The second issuer of [`rotation`].
fn next_issuer() -> DeviceIssuer {
    let Rotation((root, _, _), (cert, key), _) = rotation();
    DeviceIssuer::from_pkcs8(cert.clone(), key, root).expect("load")
}

/// The deployment root the builds ship.
fn root() -> Vec<u8> {
    authority().0.clone()
}

/// Serve the auth router with one containerised provider, returning the base
/// URL, the service and the provider guard.
async fn spawn_auth(fixture: &Fixture) -> (String, Arc<AuthService<EnrolmentSchema>>, MockOauth) {
    spawn_auth_with(fixture, Arc::new(DefaultAuthHooks)).await
}

/// Serve the provider login with the supplied transactional hooks.
async fn spawn_auth_with(
    fixture: &Fixture,
    hooks: Arc<dyn AuthHooks<EnrolmentSchema>>,
) -> (String, Arc<AuthService<EnrolmentSchema>>, MockOauth) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the auth listener");
    let port = listener.local_addr().expect("address").port();
    let base = format!("http://127.0.0.1:{port}");
    let callback = format!("{base}/auth/callback");

    let idp = MockOauth::start().await;
    let provider = GenericOidcProvider::discover(
        idp.oidc_config(MOCK_OAUTH_PROVIDER, callback),
        reqwest::Client::new(),
    )
    .await
    .expect("discover the provider");

    fixture.provision_auth_tables().await;
    connetto_test_harness::stack::provision_enrolment_tables(fixture).await;
    fixture
        .exec("ALTER TABLE connetto_device_enrolments ADD COLUMN name TEXT NOT NULL DEFAULT '', ADD COLUMN city TEXT NOT NULL DEFAULT ''")
        .await;
    let config = AuthConfig::default();
    let service = Arc::new(AuthService::new(
        Arc::new(TokenAuthority::generate(&config).expect("token authority")),
        Arc::new(DbAuthStore::new(
            fixture.admin().clone(),
            config.refresh_lifetimes(),
            hooks,
        )),
        Arc::new(RequestGuard::default()),
    ));
    let mut registry = ProviderRegistry::new();
    registry.register(Arc::new(provider));
    let router = auth_router(
        Arc::clone(&service),
        Arc::new(registry),
        RedirectPolicy::default(),
        connetto_server::CookieSameSite::Strict,
    );
    tokio::spawn(async move {
        axum::serve(listener, router)
            .await
            .expect("serve the auth router");
    });
    (base, service, idp)
}

/// A manager whose handshake authority verifies `service`'s tokens.
fn manager(fixture: &Fixture, service: &Arc<AuthService<EnrolmentSchema>>) -> Arc<Manager> {
    let guard = Arc::new(RequestGuard::new(
        ThrottleConfig::default()
            .with_identified(TierLimits::identified().with_read_timeout(Duration::from_secs(30))),
        AbuseConfig::default(),
    ));
    let pool = fixture.admin().clone();
    let authority: Arc<dyn HandshakeAuthority> = Arc::new(service.handshake_authority());
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(PgReadConnector::with_session_setup(pool.clone()))
        .build()
        .expect("build materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    ManagerBuilder::new(
        materializer,
        PgSnapshotSource::from_ddl(pool.clone(), PG_DDL).expect("snapshot source"),
        // No RLS in the fixture DDL, so the snapshot never asks the policy.
        RosterAuth::granting_nobody(tables),
        authority,
        PgReadConnector::with_session_setup(pool.clone()),
        pg_write_target::<EnrolmentSchema>(pool, PG_DDL).expect("build write target"),
    )
    .with_guard(guard)
    .build()
}

/// Serve `manager` on a fresh loopback listener, each connection in a task
/// the guard owns, and return the address and the guard. Aborting the guard
/// drops the listener and ends every live session with it.
async fn spawn_server(
    manager: Arc<Manager>,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind the sync listener");
    let addr = listener.local_addr().expect("address");
    let server = tokio::spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let manager = Arc::clone(&manager);
                    sessions.spawn(async move {
                        let transport = WebSocketTransport::accept(stream).await.expect("ws accept");
                        let _ = manager.serve(transport).await;
                    });
                }
                Some(_) = sessions.join_next(), if !sessions.is_empty() => {}
            }
        }
        while sessions.join_next().await.is_some() {}
    });
    (addr, server)
}

/// Serve a manager with transactional device enrolment.
async fn sync_server(
    fixture: &Fixture,
    service: &Arc<AuthService<EnrolmentSchema>>,
    config: DeviceCertConfig,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let (addr, server, _) = sync_server_with_manager(fixture, service, config).await;
    (addr, server)
}

/// As [`sync_server`], also handing back the manager an operator revokes through.
async fn sync_server_with_manager(
    fixture: &Fixture,
    service: &Arc<AuthService<EnrolmentSchema>>,
    config: DeviceCertConfig,
) -> (
    std::net::SocketAddr,
    tokio::task::JoinHandle<()>,
    Arc<Manager>,
) {
    let manager = manager(fixture, service);
    assert!(
        manager
            .install_device_enrolment(Arc::new(DeviceEnrolment::new(config, Arc::clone(service))))
            .is_ok(),
        "installs once"
    );
    let (addr, server) = spawn_server(Arc::clone(&manager)).await;
    (addr, server, manager)
}

/// As [`sync_server`], issuing at the time `clock` reads, which stands in for
/// a device whose clock differs from the server's.
async fn skewed_server(
    fixture: &Fixture,
    service: &Arc<AuthService<EnrolmentSchema>>,
    clock: fn() -> SystemTime,
) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
    let manager = manager(fixture, service);
    let enrolment = DeviceEnrolment::new(DeviceCertConfig::new(issuer()), Arc::clone(service))
        .with_issue_clock(clock);
    assert!(
        manager
            .install_device_enrolment(Arc::new(enrolment))
            .is_ok(),
        "installs once"
    );
    spawn_server(manager).await
}

/// A fresh-login keyring sign-in as `subject`, the services named by `app_id`.
fn fresh_login(base: &str, app_id: &str, subject: &str) -> KeyringAuth {
    native_client::fresh_login(base, MOCK_OAUTH_PROVIDER, app_id, subject)
}

/// The silent sign-back-in the restart and re-enrolment phases use.
fn last_used(base: &str, app_id: &str) -> KeyringAuth {
    native_client::last_used(base, MOCK_OAUTH_PROVIDER, app_id)
}

/// The device key record the build's keyring keeps for `user_id`.
fn device_record(user_id: &rosetta_uuid::Uuid) -> String {
    device_key_record(&replica_db_name(REPLICA_PREFIX, user_id).expect("a user id serializes"))
}

/// A signed-in build over `addr`, the sign-in it names and the data directory
/// it keeps.
fn signed_in(
    addr: std::net::SocketAddr,
    sign_in: KeyringAuth,
    dir: &Path,
) -> NativeDurable<connetto_client::NativeTransport, (), Keyring, KeyringKeyStore> {
    native_client::signed_in(
        format!("ws://{addr}/"),
        super::support::bundle(SQLITE_DDL),
        sign_in,
        dir,
        vec![root()],
    )
    .with_device_descriptor(&Descriptor::default())
}

/// Await an event matching `is` within `deadline`, skipping every other event.
async fn next_event(
    events: &mut tokio::sync::broadcast::Receiver<ClientEvent>,
    deadline: Duration,
    is: impl Fn(&ClientEvent) -> bool,
) -> Option<ClientEvent> {
    native_client::next_event(events, deadline, is).await
}

/// Poll `device_certificate` until it holds a certificate, bounded by
/// `deadline`.
async fn wait_for_certificate(
    client: &NativeClient<connetto_client::NativeTransport>,
    deadline: Duration,
) -> Option<DeviceCertificate> {
    native_client::wait_for_certificate(client, deadline).await
}

/// Poll `device_certificate` until it holds a certificate whose key is not
/// `retired`, bounded by `deadline`. The enrolment task re-enrols a fresh key
/// after a retirement, so the first certificate held is the retired one and
/// the wait must not return it.
async fn wait_for_fresh_certificate(
    client: &NativeClient<connetto_client::NativeTransport>,
    retired: connetto_core::device_cert::KeyId,
    deadline: Duration,
) -> Option<DeviceCertificate> {
    let until = Instant::now() + deadline;
    loop {
        if let Some(cert) = client
            .device_certificate()
            .filter(|cert| cert.identity().key() != retired)
        {
            return Some(cert);
        }
        if Instant::now() >= until {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[derive(Debug, PartialEq)]
struct RecordedCertificate {
    user: rosetta_uuid::Uuid,
    key: KeyId,
    serial: Vec<u8>,
    issuer: KeyId,
    descriptor: Vec<u8>,
}

/// One issued certificate as Postgres holds it, with the account, the key, the
/// serial, the issuer, and the device's name and city.
type CertificateRow = (
    rosetta_uuid::Uuid,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    String,
    String,
);

/// Read issued certificates and their device descriptors from Postgres.
async fn records(fixture: &Fixture) -> Vec<RecordedCertificate> {
    use schema::{
        connetto_device_certificates as certificates, connetto_device_enrolments as devices,
    };

    let mut connection = fixture.admin().get().await.expect("admin connection");
    let query = certificates::table
        .inner_join(devices::table.on(devices::key_id.eq(certificates::key_id)))
        .order(certificates::expires_at.asc())
        .select((
            devices::user_id,
            devices::key_id,
            certificates::serial,
            certificates::issuer,
            devices::name,
            devices::city,
        ));
    let rows: Vec<CertificateRow> = diesel_async::RunQueryDsl::load(query, &mut *connection)
        .await
        .expect("read issued certificates");
    rows.into_iter()
        .map(
            |(user, key, serial, issuer, name, city)| RecordedCertificate {
                user,
                key: KeyId::from_bytes(key.try_into().expect("device key")),
                serial,
                issuer: KeyId::from_bytes(issuer.try_into().expect("issuer key")),
                descriptor: rmp_serde::to_vec_named(&Descriptor { name, city })
                    .expect("descriptor"),
            },
        )
        .collect()
}

/// Mark a key revoked without pushing a notification to its connected device.
async fn revoke_key(fixture: &Fixture, key: KeyId) {
    let mut connection = fixture.admin().get().await.expect("admin connection");
    let revoked = EnrolmentStore::<EnrolmentSchema>::default()
        .revoke(&mut connection, None, key, SystemTime::now())
        .await
        .expect("revoke the key");
    assert!(matches!(
        revoked,
        connetto_server::device_cert::Revocation::Revoked { .. }
    ));
}

/// The validity span a certificate holds. The issuer writes X.509 times at
/// whole seconds and floors both ends over one exact lifetime, so the span
/// equals the granted one.
fn span(cert: &DeviceCertificate) -> Duration {
    cert.not_after()
        .duration_since(cert.not_before())
        .expect("not_after follows not_before")
}

diesel::table! {
    devices (id) {
        id -> Integer,
        label -> Text,
    }
}

/// Capture one `devices` row through the client's shared connection, so the
/// writer takes it under whatever writer it is bound to.
async fn write_device_row(client: &NativeClient<connetto_client::NativeTransport>, id: i32) {
    client
        .client()
        .with_conn(|conn| {
            insert_into(devices::table)
                .values((devices::id.eq(id), devices::label.eq("row")))
                .execute(conn.conn())
                .expect("insert a device row")
        })
        .await
        .expect("the write is captured");
}

/// Poll the `devices` row `id` until it shows, bounded by `deadline`, and
/// return its label.
async fn wait_for_device_row(
    client: &NativeClient<connetto_client::NativeTransport>,
    id: i32,
    deadline: Duration,
) -> Option<String> {
    let until = Instant::now() + deadline;
    loop {
        let label = client
            .client()
            .with_conn(move |conn| {
                devices::table
                    .find(id)
                    .select(devices::label)
                    .first::<String>(conn.conn())
                    .optional()
                    .expect("read a device row")
            })
            .await
            .expect("the read runs");
        if label.is_some() || Instant::now() >= until {
            return label;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

diesel::table! {
    _connetto_writers (writer) {
        /// The server-issued writer number.
        writer -> diesel::sql_types::BigInt,
        /// The device key's id, absent for a number writer.
        device_key -> diesel::sql_types::Nullable<diesel::sql_types::Bytea>,
        /// The highest settled sequence, 0 when nothing settled.
        frontier -> diesel::sql_types::BigInt,
        /// When the writer retired.
        retired_at -> diesel::sql_types::Nullable<diesel::sql_types::Timestamptz>,
    }
}

diesel::table! {
    _connetto_settled (writer, seq) {
        /// The writer the entry settled under.
        writer -> diesel::sql_types::BigInt,
        /// The entry's sequence for that writer.
        seq -> diesel::sql_types::BigInt,
    }
}

/// Poll `unsynced` until it names at least one entry, bounded by `deadline`.
async fn wait_for_unsynced(
    client: &NativeClient<connetto_client::NativeTransport>,
    deadline: Duration,
) -> Option<Vec<connetto_client::UnsyncedWrite>> {
    let until = Instant::now() + deadline;
    loop {
        let entries = client
            .client()
            .unsynced()
            .await
            .ok()
            .filter(|entries| !entries.is_empty());
        if let Some(entries) = entries {
            return Some(entries);
        }
        if Instant::now() >= until {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Poll `unsynced` until it holds nothing, bounded by `deadline`.
async fn wait_for_unsynced_empty(
    client: &NativeClient<connetto_client::NativeTransport>,
    deadline: Duration,
) -> bool {
    native_client::wait_unsynced_empty(client, deadline).await
}

/// The device key the build holds, from its certificate.
fn key_id(client: &NativeClient<connetto_client::NativeTransport>) -> KeyId {
    client
        .device_certificate()
        .expect("the build holds a certificate")
        .identity()
        .key()
}

/// The applied frontier of the device writer `key`, or `None` when absent.
async fn device_frontier(fixture: &Fixture, key: &[u8; 32]) -> Option<i64> {
    let mut conn = fixture.admin().get().await.expect("an admin connection");
    let query = _connetto_writers::table
        .filter(_connetto_writers::device_key.eq(Some(key.to_vec())))
        .select(_connetto_writers::frontier);
    diesel_async::RunQueryDsl::first::<i64>(query, &mut *conn)
        .await
        .ok()
}

/// The writer number the server issued for the device writer `key`.
async fn device_writer_number(fixture: &Fixture, key: &[u8; 32]) -> Option<i64> {
    let mut conn = fixture.admin().get().await.expect("an admin connection");
    let query = _connetto_writers::table
        .filter(_connetto_writers::device_key.eq(Some(key.to_vec())))
        .select(_connetto_writers::writer);
    diesel_async::RunQueryDsl::first::<i64>(query, &mut *conn)
        .await
        .ok()
}

/// Whether the device writer `key` is marked retired.
async fn device_retired(fixture: &Fixture, key: &[u8; 32]) -> bool {
    let mut conn = fixture.admin().get().await.expect("an admin connection");
    let query = _connetto_writers::table
        .filter(_connetto_writers::device_key.eq(Some(key.to_vec())))
        .filter(_connetto_writers::retired_at.is_not_null())
        .select(_connetto_writers::writer);
    diesel_async::RunQueryDsl::first::<i64>(query, &mut *conn)
        .await
        .is_ok()
}

/// The settled sequences of the writer numbered `number`.
async fn settled_seqs(fixture: &Fixture, number: i64) -> Vec<i64> {
    let mut conn = fixture.admin().get().await.expect("an admin connection");
    let query = _connetto_settled::table
        .filter(_connetto_settled::writer.eq(number))
        .select(_connetto_settled::seq);
    diesel_async::RunQueryDsl::load::<i64>(query, &mut *conn)
        .await
        .expect("read the settled rows")
}

/// A manager whose handshake authority reads the subject out of the grant, so
/// a harness client signed in as the native account can retire its writer.
fn retiree_manager(fixture: &Fixture) -> Arc<Manager> {
    let guard = Arc::new(RequestGuard::new(
        ThrottleConfig::default()
            .with_identified(TierLimits::identified().with_read_timeout(Duration::from_secs(30))),
        AbuseConfig::default(),
    ));
    let pool = fixture.admin().clone();
    let authority: Arc<dyn HandshakeAuthority> = Arc::new(TestGrantChecker);
    let materializer = Materializer::builder(PG_DDL)
        .with_write_catalog(RuntimeWritableCatalog::default())
        .with_read_connector(PgReadConnector::with_session_setup(pool.clone()))
        .build()
        .expect("build the materializer");
    let tables = connetto_test_harness::served_tables(materializer.catalog());
    ManagerBuilder::new(
        materializer,
        PgSnapshotSource::from_ddl(pool.clone(), PG_DDL).expect("the snapshot source"),
        RosterAuth::granting_nobody(tables),
        authority,
        PgReadConnector::with_session_setup(pool.clone()),
        pg_write_target::<EnrolmentSchema>(pool, PG_DDL).expect("build the write target"),
    )
    .with_guard(guard)
    .build()
}

/// Retire the device writer `key` of the account `user_id` through a harness
/// client on a test-authority manager, the way an archive importer retires
/// the writer an archive was made under.
async fn retire_device(
    fixture: &Fixture,
    user_id: &rosetta_uuid::Uuid,
    key: [u8; 32],
) -> WriterAnswer {
    let (server_end, client_end) = loopback();
    let manager = retiree_manager(fixture);
    tokio::spawn(async move {
        let _ = manager.serve(server_end).await;
    });
    let mut client = Client::new(client_end);
    client
        .handshake_with("retiree", &format!("user:{user_id}"))
        .await;
    client
        .retire_writer("retire-1", WriterRef::Device(key))
        .await
}

/// A first connect enrols the device, and the server's record names the
/// certificate's key and carries the descriptor as sent.
#[test]
fn a_first_connect_enrols_and_records_the_descriptor() {
    run_phase("first");
}

async fn first_connect() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("a data directory");
    let descriptor = Descriptor {
        name: "pippo".into(),
        city: "Milan".into(),
    };

    let client = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_ENROL, "enrol-user"),
            dir.path(),
        )
        .with_device_descriptor(&descriptor)
        .connect(),
    )
    .await
    .expect("the signed-in build connects");

    let mut decisions = client
        .watch_enrolment()
        .expect("device identity is installed");
    let connection = {
        let decision = tokio::time::timeout(BOUND, decisions.wait_for(Option::is_some))
            .await
            .expect("enrolment completes")
            .expect("the enrolment task stays alive");
        let decision = decision.as_ref().expect("a completed decision");
        assert!(matches!(&decision.outcome, Ok(EnrolmentOutcome::Enrolled)));
        decision.connection
    };
    assert_eq!(client.client().connection_number().await, Some(connection));
    let cert = client
        .device_certificate()
        .expect("the decision kept its certificate");
    let session = client
        .session()
        .expect("a provider build reports its session");
    let records = records(&fixture).await;
    assert_eq!(records.len(), 1, "one certificate is issued");
    assert_eq!(&records[0].user, session.user_id());
    assert_eq!(records[0].key, cert.identity().key());
    assert_eq!(&records[0].serial[..], cert.serial());
    assert_eq!(
        records[0].descriptor,
        rmp_serde::to_vec_named(&descriptor).expect("serializes")
    );
    assert_eq!(&cert.identity().account(), session.user_id());
    assert_eq!(
        client.device_key_home(),
        Some(KeyHome::Software),
        "a Linux build without a key chip reports its software key"
    );
    client.close().await;
}

struct RefuseEnrolment;

impl AuthHooks<EnrolmentSchema> for RefuseEnrolment {
    fn user_for<'a>(
        &'a self,
        transaction: &'a mut diesel_async::AsyncPgConnection,
        claims: &'a VerifiedClaims,
    ) -> HookFuture<'a, rosetta_uuid::Uuid> {
        <DefaultAuthHooks as AuthHooks<EnrolmentSchema>>::user_for(
            &DefaultAuthHooks,
            transaction,
            claims,
        )
    }

    fn device_enrolled<'a>(
        &'a self,
        _transaction: &'a mut diesel_async::AsyncPgConnection,
        _enrolled: &'a DeviceEnrolled<'a, ()>,
    ) -> HookFuture<'a, ()> {
        Box::pin(async { Err(HookError::Refused("device registration is closed".into())) })
    }
}

/// An application refusal reaches the client with its reason.
#[test]
fn a_refused_enrolment_carries_the_application_reason() {
    run_phase("application-refused");
}

/// Request enrolment against a refusing transactional hook.
async fn application_refused() {
    let fixture = Fixture::acquire().await;
    let (base, service, _provider) = spawn_auth_with(&fixture, Arc::new(RefuseEnrolment)).await;
    let (address, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let directory = tempdir().expect("a data directory");
    let (client, pump) = Box::pin(
        signed_in(
            address,
            fresh_login(&base, "auth-hooks-refused", "enrol-user"),
            directory.path(),
        )
        .connect_with_pump(),
    )
    .await
    .expect("the signed-in build connects");
    let mut events = client.client().events();
    tokio::spawn(pump);
    assert!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::SyncStatus(SyncStatus::Connected)
        ))
        .await
        .is_some()
    );
    let refusal =
        tokio::time::timeout(BOUND, client.reissue_certificate(Duration::from_secs(3600)))
            .await
            .expect("the enrolment request answers");
    assert!(matches!(
        refusal,
        Err(CertificateError::ApplicationRefused { reason })
            if reason == "device registration is closed"
    ));
    assert!(client.device_certificate().is_none());
    assert_eq!(records(&fixture).await.len(), 0, "no certificate recorded");
    client.close().await;
}

/// Past half-life the client renews on its own, at the stored lifetime, and
/// the server records the new serial under the same key.
#[test]
fn a_renewal_past_half_life_replaces_the_certificate() {
    run_phase("renewal");
}

async fn renewal() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("a data directory");
    let lifetime = Duration::from_secs(4);

    let client = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_RENEW, "enrol-user"),
            dir.path(),
        )
        .with_certificate_lifetime(lifetime)
        .connect(),
    )
    .await
    .expect("the signed-in build connects");

    let first = wait_for_certificate(&client, BOUND)
        .await
        .expect("the first enrolment grants");
    assert_eq!(
        span(&first),
        lifetime,
        "the enrolment takes the builder lifetime"
    );

    let until = Instant::now() + BOUND;
    let mut renewed = None;
    loop {
        if let Some(cert) = client.device_certificate()
            && first.serial() != cert.serial()
        {
            renewed = Some(cert);
            break;
        }
        if Instant::now() >= until {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let renewed = renewed.expect("the client holds the renewed certificate");
    let records = records(&fixture).await;
    assert_eq!(records.len(), 2, "the renewal records another certificate");
    assert_ne!(
        records[0].serial, records[1].serial,
        "a new serial is issued"
    );
    assert_eq!(records[0].key, records[1].key, "the renewal keeps the key");
    assert!(
        records
            .iter()
            .any(|record| record.serial == renewed.serial())
    );
    assert_eq!(
        span(&renewed),
        lifetime,
        "the renewal asks the stored lifetime"
    );
    assert_eq!(renewed.identity().key(), first.identity().key());
    client.close().await;
}

/// `reissue_certificate` grants the asked lifetime, and a lifetime over the
/// server's ceiling is refused without touching the held certificate.
#[test]
fn a_reissue_grants_the_asked_lifetime_and_refuses_over_the_ceiling() {
    run_phase("reissue");
}

async fn reissue() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let config = DeviceCertConfig::new(issuer())
        .with_default_lifetime(Duration::from_secs(30))
        .with_lifetime_ceiling(Duration::from_secs(60));
    let (addr, _server) = sync_server(&fixture, &service, config).await;
    let dir = tempdir().expect("a data directory");

    let client = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_REISSUE, "enrol-user"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("the signed-in build connects");

    let first = wait_for_certificate(&client, BOUND)
        .await
        .expect("the enrolment grants");
    assert_eq!(
        span(&first),
        Duration::from_secs(30),
        "without a builder lifetime the server default is granted"
    );

    match client.reissue_certificate(Duration::from_secs(120)).await {
        Err(CertificateError::OverCeiling { ceiling }) => {
            assert_eq!(ceiling, Duration::from_secs(60));
        }
        other => panic!("the over-ceiling reissue is refused, got {other:?}"),
    }
    assert_eq!(
        client.device_certificate().expect("still held").serial(),
        first.serial(),
        "the refusal leaves the held certificate"
    );

    client
        .reissue_certificate(Duration::from_secs(45))
        .await
        .expect("under the ceiling");
    let reissued = client.device_certificate().expect("the reissue stores");
    assert_ne!(
        reissued.serial(),
        first.serial(),
        "a new certificate is issued"
    );
    assert_eq!(
        span(&reissued),
        Duration::from_secs(45),
        "the asked lifetime is granted"
    );
    let records = records(&fixture).await;
    assert!(
        records
            .iter()
            .any(|record| &record.serial[..] == reissued.serial()),
        "the server recorded the reissued serial"
    );
    client.close().await;
}

/// A builder lifetime over the ceiling enrols at the ceiling and says so with
/// one typed event, which the application saw before the certificate landed.
#[test]
fn a_builder_lifetime_over_the_ceiling_enrols_at_the_ceiling_and_says_so() {
    run_phase("cap");
}

async fn cap() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let config = DeviceCertConfig::new(issuer())
        .with_default_lifetime(Duration::from_secs(3600))
        .with_lifetime_ceiling(Duration::from_secs(3600));
    let (addr, _server) = sync_server(&fixture, &service, config).await;
    let dir = tempdir().expect("a data directory");
    let requested = Duration::from_hours(24);

    let (client, pump) = Box::pin(
        signed_in(addr, fresh_login(&base, APP_CAP, "enrol-user"), dir.path())
            .with_certificate_lifetime(requested)
            .connect_with_pump(),
    )
    .await
    .expect("the signed-in build connects");
    let mut events = client.client().events();
    tokio::spawn(pump);

    match next_event(&mut events, BOUND, |event| {
        matches!(event, ClientEvent::CertificateLifetimeCapped { .. })
    })
    .await
    {
        Some(ClientEvent::CertificateLifetimeCapped {
            requested: got,
            ceiling,
        }) => {
            assert_eq!(got, requested);
            assert_eq!(ceiling, Duration::from_secs(3600));
        }
        other => panic!("the cap is stated on the event stream, got {other:?}"),
    }
    let cert = wait_for_certificate(&client, BOUND)
        .await
        .expect("the ceiling grant lands");
    assert_eq!(
        span(&cert),
        Duration::from_secs(3600),
        "the renewal retries at the ceiling"
    );
    let records = records(&fixture).await;
    assert_eq!(records.len(), 1, "the refusal records nothing");
    client.close().await;
}

/// A revoked key is refused as revoked, and the device wipes itself and says so:
/// the replica, its key and the stored credential go, the application's own
/// wipe runs once, and the client stops (R105 decision 10). Only a fresh
/// sign-in brings the device back, under a fresh key the server records.
#[test]
fn a_revoked_key_wipes_the_device_and_the_next_build_enrols_fresh() {
    run_phase("revoke");
}

/// The replicas a test wipe hook was asked to wipe.
type Wiped = Arc<parking_lot::Mutex<Vec<String>>>;

/// What a test wipe hook answers.
type WipeAnswer = std::future::Ready<Result<(), Box<dyn std::error::Error + Send + Sync>>>;

/// A device wipe hook counting the replicas it was asked to wipe, failing while
/// `failing` is set.
fn wipe_hook(failing: bool) -> (Wiped, impl Fn(String) -> WipeAnswer + Send + Sync + 'static) {
    let wiped = Arc::new(parking_lot::Mutex::new(Vec::new()));
    let seen = Arc::clone(&wiped);
    (wiped, move |replica: String| {
        seen.lock().push(replica);
        std::future::ready(if failing {
            Err("the application's store is locked".into())
        } else {
            Ok(())
        })
    })
}

/// The device key, the replica key and the replica file of `replica` under
/// `dir` are all gone from the keyring `app_id` names.
async fn assert_wiped(dir: &Path, replica: &str, app_id: &str) {
    assert!(
        KeyringStore::new(app_id)
            .load(&device_key_record(replica))
            .await
            .expect("keyring read")
            .is_none(),
        "the device key is gone"
    );
    assert!(
        KeyringKeyStore::new(app_id)
            .load(replica)
            .await
            .expect("keyring read")
            .is_none(),
        "the replica key is gone, so any copy of the file is inert"
    );
    assert!(!dir.join(replica).exists(), "the replica file is gone");
}

/// Whether a silent sign-back-in of `app_id` over `dir` found no stored
/// credential and asked for an interactive login, which its opener records
/// and refuses.
async fn asks_for_login(addr: std::net::SocketAddr, base: &str, app_id: &str, dir: &Path) -> bool {
    let asked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let asking = Arc::clone(&asked);
    let refusing: BrowserOpener = Arc::new(move |_url: &str| {
        // Read once the build returned, which the opener's call happens
        // before, and the flag guards no other data.
        asking.store(true, std::sync::atomic::Ordering::Relaxed);
        Err(connetto_client::ClientError::Auth(
            "no browser here".to_owned(),
        ))
    });
    let silent = Auth::new(base, MOCK_OAUTH_PROVIDER)
        .keyring(app_id)
        .with_browser_opener(refusing);
    assert!(
        Box::pin(signed_in(addr, silent, dir).connect())
            .await
            .is_err(),
        "no silent sign-back-in"
    );
    asked.load(std::sync::atomic::Ordering::Relaxed)
}

async fn revoke() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("a data directory");
    let (wiped, hook) = wipe_hook(false);

    let client = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_REVOKE, "enrol-user"),
            dir.path(),
        )
        .with_device_wipe(hook)
        .connect(),
    )
    .await
    .expect("the signed-in build connects");
    let replica = replica_db_name(
        REPLICA_PREFIX,
        client
            .session()
            .expect("a provider build reports its session")
            .user_id(),
    )
    .expect("a user id serializes");
    assert!(dir.path().join(&replica).exists(), "the replica is on disk");

    let first = wait_for_certificate(&client, BOUND)
        .await
        .expect("the enrolment grants");
    let key = first.identity().key();
    revoke_key(&fixture, key).await;

    let mut events = client.client().events();
    assert!(
        matches!(
            client.reissue_certificate(Duration::from_secs(3600)).await,
            Err(CertificateError::Revoked)
        ),
        "the revoked key is refused as revoked"
    );
    assert_eq!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::DeviceRevoked { .. }
        ))
        .await,
        Some(ClientEvent::DeviceRevoked { failed: Vec::new() }),
        "the device says it was revoked once every part of the wipe stood"
    );
    assert!(
        client.device_certificate().is_none(),
        "the certificate is gone"
    );

    assert_wiped(dir.path(), &replica, APP_REVOKE).await;
    assert_eq!(
        *wiped.lock(),
        vec![replica.clone()],
        "the application wiped its own content once"
    );
    assert!(
        asks_for_login(addr, &base, APP_REVOKE, dir.path()).await,
        "the stored credential is gone, so the sign-in asked for a login"
    );
    client.close().await;

    let second = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_REVOKE, "enrol-user"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("a fresh sign-in connects");
    let second_cert = wait_for_certificate(&second, BOUND)
        .await
        .expect("the fresh key enrols");
    assert_ne!(
        second_cert.identity().key(),
        key,
        "the next open made a different key"
    );
    let records = records(&fixture).await;
    assert_eq!(records.len(), 2);
    let fresh_record = records
        .iter()
        .find(|record| record.serial == second_cert.serial())
        .expect("the fresh certificate is recorded");
    assert_eq!(fresh_record.key, second_cert.identity().key());
    second.close().await;
}

/// A start after a crash mid-wipe finishes the wipe the marker records, with no
/// application wipe registered: the credential, the replica with its key and
/// the device key go before anything opens, so only a fresh sign-in comes back,
/// under a fresh key (R105 decision 10).
#[test]
fn a_start_after_a_crash_mid_wipe_finishes_it() {
    run_phase("revoke-crashed");
}

async fn revoke_crashed() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("a data directory");

    let client = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_REVOKE_CRASHED, "crashed-user"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("the signed-in build connects");
    let first = wait_for_certificate(&client, BOUND)
        .await
        .expect("the enrolment grants");
    let session = client.session().expect("a provider build");
    let replica = replica_db_name(REPLICA_PREFIX, session.user_id()).expect("a user id serializes");
    let account = session.account().to_owned();
    client.close().await;
    drop(client);
    // What the wipe records before its first part runs, left by a crash.
    std::fs::write(dir.path().join(format!("{replica}.wipe-pending")), &account)
        .expect("the marker a wipe leaves");

    assert!(
        asks_for_login(addr, &base, APP_REVOKE_CRASHED, dir.path()).await,
        "the start finished the wipe, so the stored credential is gone"
    );
    assert_wiped(dir.path(), &replica, APP_REVOKE_CRASHED).await;
    assert!(
        !dir.path().join(format!("{replica}.wipe-pending")).exists(),
        "a finished wipe leaves no marker"
    );

    let second = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_REVOKE_CRASHED, "crashed-user"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("a fresh sign-in connects");
    let second_cert = wait_for_certificate(&second, BOUND)
        .await
        .expect("the fresh key enrols");
    assert_ne!(
        second_cert.identity().key(),
        first.identity().key(),
        "the wiped device key is not reused"
    );
    second.close().await;
}

/// A wipe part that fails is named on the event and left pending: the next
/// start refuses while it still fails and completes it once it can, before
/// it opens anything (R105 decision 10).
#[test]
fn a_failed_wipe_part_is_reported_and_completed_by_the_next_start() {
    run_phase("revoke-retry");
}

async fn revoke_retry() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("a data directory");

    let (failed_once, hook) = wipe_hook(true);
    let client = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_REVOKE_RETRY, "retry-user"),
            dir.path(),
        )
        .with_device_wipe(hook)
        .connect(),
    )
    .await
    .expect("the signed-in build connects");
    let first = wait_for_certificate(&client, BOUND)
        .await
        .expect("the enrolment grants");
    revoke_key(&fixture, first.identity().key()).await;
    let mut events = client.client().events();
    let _ = client.reissue_certificate(Duration::from_secs(3600)).await;
    assert_eq!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::DeviceRevoked { .. }
        ))
        .await,
        Some(ClientEvent::DeviceRevoked {
            failed: vec![WipePart::Application],
        }),
        "the part that failed is named"
    );
    assert_eq!(failed_once.lock().len(), 1);
    client.close().await;

    let (failed_again, hook) = wipe_hook(true);
    assert!(
        Box::pin(
            signed_in(
                addr,
                fresh_login(&base, APP_REVOKE_RETRY, "retry-user"),
                dir.path(),
            )
            .with_device_wipe(hook)
            .connect(),
        )
        .await
        .is_err(),
        "a start refuses while the pending wipe still fails"
    );
    assert_eq!(failed_again.lock().len(), 1, "the start retried the wipe");

    let (completed, hook) = wipe_hook(false);
    let third = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_REVOKE_RETRY, "retry-user"),
            dir.path(),
        )
        .with_device_wipe(hook)
        .connect(),
    )
    .await
    .expect("the start completes the pending wipe and connects");
    assert_eq!(completed.lock().len(), 1, "the wipe completed once");
    let (again, hook) = wipe_hook(false);
    third.close().await;
    let fourth = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_REVOKE_RETRY, "retry-user"),
            dir.path(),
        )
        .with_device_wipe(hook)
        .connect(),
    )
    .await
    .expect("a later start connects");
    assert!(again.lock().is_empty(), "a completed wipe is not run again");
    fourth.close().await;
}

/// A server without enrolment installed still syncs the client, which stays a
/// spectator to certificates and is told the issuer is unavailable.
#[test]
fn a_server_without_enrolment_stays_a_spectator() {
    run_phase("spectator");
}

async fn spectator() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = spawn_server(manager(&fixture, &service)).await;
    let dir = tempdir().expect("a data directory");

    let (client, pump) = Box::pin(
        signed_in(addr, fresh_login(&base, APP_NONE, "enrol-user"), dir.path()).connect_with_pump(),
    )
    .await
    .expect("the signed-in build connects");
    let mut events = client.client().events();
    tokio::spawn(pump);

    assert!(
        matches!(
            next_event(&mut events, BOUND, |event| matches!(
                event,
                ClientEvent::SyncStatus(SyncStatus::Connected)
            ))
            .await,
            Some(ClientEvent::SyncStatus(SyncStatus::Connected))
        ),
        "the build syncs"
    );
    assert!(client.device_certificate().is_none());
    assert!(
        matches!(
            client.reissue_certificate(Duration::from_secs(3600)).await,
            Err(CertificateError::Refused(EnrolRefusal::IssuerUnavailable))
        ),
        "no issuer is named to the reissue"
    );
    assert!(client.device_certificate().is_none());
    client.close().await;
}

/// A second build over the same directory and keyring signs back in and
/// picks up the stored certificate, which it does not re-enrol.
#[test]
fn a_restarted_build_sees_its_certificate_before_the_connect() {
    run_phase("restart");
}

async fn restart() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("a data directory");

    let client = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_RESTART, "enrol-user"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("the signed-in build connects");
    let first = wait_for_certificate(&client, BOUND)
        .await
        .expect("the enrolment grants");
    client.close().await;
    // A second build over the same dir and keyring signs back in silently
    // and picks up the stored certificate, which it does not re-enrol.
    let (second, pump) =
        Box::pin(signed_in(addr, last_used(&base, APP_RESTART), dir.path()).connect_with_pump())
            .await
            .expect("the second build signs back in and connects");
    let restarted = second
        .device_certificate()
        .expect("the stored certificate is held before the pump runs");
    tokio::spawn(pump);
    assert_eq!(
        restarted.serial(),
        first.serial(),
        "the same serial is held"
    );
    assert_eq!(
        restarted.identity().key(),
        first.identity().key(),
        "the same key is held"
    );
    let records = records(&fixture).await;
    assert_eq!(records.len(), 1, "the restart re-enrols nothing");
    second.close().await;
}

/// A launch that adopts a background run starts the device tasks the run left out.
#[test]
fn an_adopting_launch_starts_the_device_tasks_the_run_left_out() {
    run_phase("adopted");
}

async fn adopted() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("a data directory");

    let (client, pump) = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_ADOPTED, "enrol-user"),
            dir.path(),
        )
        .connect_with_pump(),
    )
    .await
    .expect("the signed-in build connects");
    let pump = tokio::spawn(pump);
    let first = wait_for_certificate(&client, BOUND)
        .await
        .expect("the enrolment grants");
    client.close().await;
    tokio::time::timeout(BOUND, pump)
        .await
        .expect("the first launch's pump ends after its close")
        .expect("the pump task");

    let run = tokio::spawn(
        signed_in(addr, last_used(&base, APP_ADOPTED), dir.path())
            .catch_up_in_background(tokio::time::Instant::now() + BOUND),
    );
    // The run registers once its stored-account read returns, long before this sleep ends.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let (adopted, pump) =
        Box::pin(signed_in(addr, last_used(&base, APP_ADOPTED), dir.path()).connect_with_pump())
            .await
            .expect("the launch adopts the running client");
    assert_eq!(
        tokio::time::timeout(BOUND, run)
            .await
            .expect("the run answers within its bound")
            .expect("the run task")
            .expect("the run answers"),
        connetto_client::BackgroundOutcome::Adopted
    );
    let held = adopted
        .device_certificate()
        .expect("the adopting launch started the device tasks");
    assert_eq!(
        held.serial(),
        first.serial(),
        "the stored certificate is held"
    );
    let pump = tokio::spawn(pump);
    adopted.close().await;
    tokio::time::timeout(BOUND, pump)
        .await
        .expect("the adopted pump ends after its close")
        .expect("the pump task");
}

/// A build whose server is unreachable refuses the reissue as offline and
/// holds no certificate.
#[test]
fn an_offline_build_refuses_the_reissue_as_offline() {
    run_phase("offline");
}

async fn offline() {
    let fixture = Fixture::acquire().await;
    let (base, _service, _idp) = spawn_auth(&fixture).await;
    let dir = tempdir().expect("a data directory");

    let client = Box::pin(
        NativeClientBuilder::new("ws://127.0.0.1:1/", super::support::bundle(SQLITE_DDL))
            .signed_in(fresh_login(&base, APP_OFFLINE, "enrol-user"))
            .durable(dir.path())
            .with_deployment_roots([root()])
            .connect(),
    )
    .await
    .expect("the build opens offline");

    assert!(client.device_certificate().is_none());
    assert!(
        matches!(
            client.reissue_certificate(Duration::from_secs(3600)).await,
            Err(CertificateError::Offline)
        ),
        "the reissue is refused as offline"
    );
    client.close().await;
}

/// `forget_device` wipes the replica and deletes the device key record.
#[test]
fn a_forget_deletes_the_device_key_record() {
    run_phase("forget");
}

async fn forget() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("a data directory");

    let client = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_FORGET, "enrol-user"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("the signed-in build connects");

    wait_for_certificate(&client, BOUND)
        .await
        .expect("the enrolment grants");
    let session = client
        .session()
        .expect("a provider build reports its session");
    let record = device_record(session.user_id());
    let keys = KeyringStore::new(APP_FORGET);
    assert!(
        keys.load(&record).await.expect("keyring read").is_some(),
        "the key is stored"
    );

    client
        .forget_device(true)
        .await
        .expect("the device is forgotten");
    assert!(
        keys.load(&record).await.expect("keyring read").is_none(),
        "the key record is gone"
    );
}

diesel::table! {
    /// connetto's kept revocation lists, as an operator inspecting a replica reads them.
    _connetto_revocation_list (signer_key) {
        signer_key -> Binary,
        number -> BigInt,
        list -> Binary,
        signer -> Binary,
    }
}

/// The CRL Number and DER of each list the replica keeps.
async fn kept_lists(
    client: &NativeClient<connetto_client::NativeTransport>,
) -> Vec<(i64, Vec<u8>)> {
    use diesel::prelude::*;
    client
        .client()
        .with_conn(|conn| {
            _connetto_revocation_list::table
                .select((
                    _connetto_revocation_list::number,
                    _connetto_revocation_list::list,
                ))
                .load::<(i64, Vec<u8>)>(conn.conn())
                .expect("the list table reads")
        })
        .await
        .expect("the gate is open")
}

/// Wait until the replica keeps a list revoking `serial`.
async fn wait_for_listed(
    client: &NativeClient<connetto_client::NativeTransport>,
    serial: &[u8],
    deadline: Duration,
) -> bool {
    let until = Instant::now() + deadline;
    while Instant::now() < until {
        let roots = [root()];
        let listed = kept_lists(client).await.into_iter().any(|(_, der)| {
            connetto_core::device_cert::RevocationList::verify(&der, &authority().1, &roots)
                .is_ok_and(|list| list.revokes(serial))
        });
        if listed {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

/// A device reports another of the account's devices lost: the reported one
/// is closed, deletes its key and says so, the reporter keeps a list naming
/// it, and the device list shows it revoked with the descriptors read back.
#[test]
fn reporting_a_device_lost_revokes_it_everywhere() {
    run_phase("report");
}

async fn report() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let (phone_dir, laptop_dir) = (tempdir().expect("dir"), tempdir().expect("dir"));
    let phone_name = Descriptor {
        name: "phone".into(),
        city: "Milan".into(),
    };
    let phone = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_PHONE, "enrol-user"),
            phone_dir.path(),
        )
        .with_device_descriptor(&phone_name)
        .connect(),
    )
    .await
    .expect("the phone connects");
    let laptop = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_LAPTOP, "enrol-user"),
            laptop_dir.path(),
        )
        .connect(),
    )
    .await
    .expect("the laptop connects");
    let phone_cert = wait_for_certificate(&phone, BOUND)
        .await
        .expect("the phone enrols");
    wait_for_certificate(&laptop, BOUND)
        .await
        .expect("the laptop enrols");
    assert!(
        !kept_lists(&laptop).await.is_empty(),
        "a handshake hands over the current list"
    );
    let mut phone_events = phone.client().events();

    laptop
        .revoke_device(phone_cert.identity().key())
        .await
        .expect("the laptop reports the phone");

    assert!(
        next_event(&mut phone_events, BOUND, |event| matches!(
            event,
            ClientEvent::DeviceRevoked { .. }
        ))
        .await
        .is_some(),
        "the phone hears it was revoked"
    );
    assert!(
        phone.device_certificate().is_none(),
        "the phone's certificate is gone"
    );
    let user = phone.session().expect("a session").user_id().to_owned();
    assert!(
        KeyringStore::new(APP_PHONE)
            .load(&device_record(&user))
            .await
            .expect("keyring read")
            .is_none(),
        "the phone's key record is gone"
    );
    assert!(
        wait_for_listed(&laptop, phone_cert.serial(), BOUND).await,
        "the laptop keeps a list naming the phone"
    );
    let devices = laptop
        .devices::<Descriptor>()
        .await
        .expect("the device list");
    let listed = devices
        .iter()
        .find(|device| device.key == phone_cert.identity().key())
        .expect("the phone is listed");
    assert!(listed.revoked_at.is_some());
    assert_eq!(listed.descriptor.as_ref(), Some(&phone_name));
    assert!(
        devices.iter().any(|device| device.revoked_at.is_none()),
        "the laptop stays"
    );
    assert!(
        matches!(
            laptop
                .revoke_device(connetto_core::device_cert::KeyId::from_bytes([3; 32]))
                .await,
            Err(CertificateError::Refused(EnrolRefusal::InvalidRequest))
        ),
        "a key not the account's is refused"
    );
    phone.close().await;
    laptop.close().await;
}

/// A device revoked while it was away, whose session the revocation ended,
/// signs in again and finds its own serial in the list its next handshake
/// hands over, and deletes its key.
#[test]
fn a_device_revoked_while_away_learns_it_at_connect() {
    run_phase("learned");
}

async fn learned_at_connect() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server, manager) =
        sync_server_with_manager(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("dir");
    let first = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_LEARNED, "enrol-user"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("connects");
    let cert = wait_for_certificate(&first, BOUND).await.expect("enrols");
    first.close().await;
    drop(first);

    assert!(
        manager
            .revoke_device(cert.identity().key())
            .await
            .expect("revoke")
    );

    let (second, pump) = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_LEARNED, "enrol-user"),
            dir.path(),
        )
        .connect_with_pump(),
    )
    .await
    .expect("signs back in");
    let mut events = second.client().events();
    tokio::spawn(pump);
    assert!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::DeviceRevoked { .. }
        ))
        .await
        .is_some(),
        "the list naming it revokes it"
    );
    assert!(second.device_certificate().is_none());
    second.close().await;
}

/// A grant from an issuer outside the build's roots is refused and kept nowhere.
#[test]
fn a_grant_outside_the_roots_is_refused() {
    run_phase("untrusted");
}

async fn untrusted() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("dir");
    let stranger = RootCa::create(
        DeploymentId::from_uuid(uuid::Uuid::from_u128(0xbad)),
        SystemTime::now() - DAY,
        3650 * DAY,
    )
    .expect("another root");
    let client = Box::pin(
        NativeClientBuilder::new(format!("ws://{addr}/"), super::support::bundle(SQLITE_DDL))
            .signed_in(fresh_login(&base, APP_UNTRUSTED, "enrol-user"))
            .durable(dir.path())
            .with_device_descriptor(&Descriptor::default())
            .with_deployment_roots([stranger.certificate().to_vec()])
            .connect(),
    )
    .await
    .expect("connects");
    assert!(
        matches!(
            client.reissue_certificate(Duration::from_secs(3600)).await,
            Err(CertificateError::Device(_))
        ),
        "a chain to another root is refused"
    );
    assert!(client.device_certificate().is_none());
    assert!(kept_lists(&client).await.is_empty(), "and so is its list");
    client.close().await;
}

/// A build with a device identity and no roots, or a root that is not a
/// certificate, does not connect.
#[test]
fn a_build_without_roots_refuses_to_connect() {
    run_phase("no-roots");
}

async fn no_roots() {
    let fixture = Fixture::acquire().await;
    let (base, _service, _idp) = spawn_auth(&fixture).await;
    let dir = tempdir().expect("dir");
    let refused = Box::pin(
        NativeClientBuilder::new("ws://127.0.0.1:1/", super::support::bundle(SQLITE_DDL))
            .signed_in(fresh_login(&base, APP_NO_ROOTS, "enrol-user"))
            .durable(dir.path())
            .connect(),
    )
    .await;
    assert!(matches!(
        refused,
        Err(connetto_client::ClientError::MissingDeploymentRoots)
    ));
    let malformed = Box::pin(
        NativeClientBuilder::new("ws://127.0.0.1:1/", super::support::bundle(SQLITE_DDL))
            .signed_in(fresh_login(&base, APP_NO_ROOTS, "enrol-user"))
            .durable(dir.path())
            .with_deployment_roots([root(), vec![0x30, 0x00]])
            .connect(),
    )
    .await;
    assert!(matches!(
        malformed,
        Err(connetto_client::ClientError::InvalidDeploymentRoot { index: 1 })
    ));
}

/// The operator rotates to a new issuer and the root revokes the old one: a
/// device holding a certificate from the old issuer withdraws it, says so,
/// and enrols the same key under the new issuer.
#[test]
fn a_root_revoking_the_issuer_withdraws_and_re_enrols_the_key() {
    run_phase("rotation");
}

async fn rotation_withdraws() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (old_addr, _old_server) =
        sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("dir");
    let first = Box::pin(
        signed_in(
            old_addr,
            fresh_login(&base, APP_ROTATION, "enrol-user"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("connects");
    let old_cert = wait_for_certificate(&first, BOUND).await.expect("enrols");
    first.close().await;
    drop(first);

    let Rotation((root, _, _), (new_issuer, _), root_list) = rotation();
    let (new_addr, _new_server) = sync_server(
        &fixture,
        &service,
        DeviceCertConfig::new(next_issuer())
            .with_retired_issuer(issuer())
            .with_root_list(connetto_core::messages::SignedList {
                list: root_list.clone(),
                signer: root.clone(),
            }),
    )
    .await;
    let (second, pump) = Box::pin(
        signed_in(new_addr, last_used(&base, APP_ROTATION), dir.path()).connect_with_pump(),
    )
    .await
    .expect("signs back in");
    assert_eq!(
        second
            .device_certificate()
            .map(|cert| cert.serial().to_vec()),
        Some(old_cert.serial().to_vec()),
        "the old certificate is held at start"
    );
    let mut events = second.client().events();
    tokio::spawn(pump);
    assert!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::CertificateWithdrawn
        ))
        .await
        .is_some(),
        "the device withdraws the certificate the root's list voids"
    );
    let until = Instant::now() + BOUND;
    let renewed = loop {
        if let Some(cert) = second.device_certificate()
            && cert.serial() != old_cert.serial()
        {
            break cert;
        }
        assert!(Instant::now() < until, "the key re-enrols within the bound");
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(
        renewed.identity().key(),
        old_cert.identity().key(),
        "the same key"
    );
    let records = records(&fixture).await;
    let renewed_record = records
        .iter()
        .find(|record| record.serial == renewed.serial())
        .expect("the renewed certificate is recorded");
    assert_eq!(
        renewed_record.issuer,
        connetto_core::device_cert::certificate_key_id(new_issuer).expect("key id"),
        "the key re-enrols under the new issuer"
    );
    second.close().await;
}

/// The `ClockOutsideWindow` event the next `within` brings, if any.
async fn clock_event(
    events: &mut tokio::sync::broadcast::Receiver<ClientEvent>,
    within: Duration,
) -> Option<ClientEvent> {
    next_event(events, within, |event| {
        matches!(event, ClientEvent::ClockOutsideWindow { .. })
    })
    .await
}

/// A device whose clock runs behind the server's is told so when its grant
/// is not yet valid, told again when a restart opens that certificate, and
/// leaves the state once a server whose clock agrees renews it.
#[test]
fn a_clock_behind_the_server_is_told_and_recovers_on_renewal() {
    run_phase("clock-behind");
}

async fn clock_behind() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (ahead, _ahead) = skewed_server(&fixture, &service, || {
        SystemTime::now() + Duration::from_hours(2)
    })
    .await;
    let dir = tempdir().expect("a data directory");

    let (client, pump) = Box::pin(
        signed_in(
            ahead,
            fresh_login(&base, APP_CLOCK_BEHIND, "enrol-user"),
            dir.path(),
        )
        .connect_with_pump(),
    )
    .await
    .expect("the signed-in build connects");
    let mut events = client.client().events();
    tokio::spawn(pump);
    let told = clock_event(&mut events, BOUND).await;
    assert!(
        matches!(told, Some(ClientEvent::ClockOutsideWindow { ahead: false })),
        "a grant not yet valid says the clock is behind: {told:?}"
    );
    let skewed = client
        .device_certificate()
        .expect("the grant is kept all the same");
    client.close().await;

    let (agreeing, _server) =
        sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let (second, pump) = Box::pin(
        signed_in(agreeing, last_used(&base, APP_CLOCK_BEHIND), dir.path()).connect_with_pump(),
    )
    .await
    .expect("the second build signs back in and connects");
    let mut events = second.client().events();
    tokio::spawn(pump);
    let told = clock_event(&mut events, BOUND).await;
    assert!(
        matches!(told, Some(ClientEvent::ClockOutsideWindow { ahead: false })),
        "a held certificate not yet valid at open says the clock is behind: {told:?}"
    );
    let until = Instant::now() + BOUND;
    let renewed = loop {
        match second.device_certificate() {
            Some(cert) if cert.serial() != skewed.serial() => break cert,
            _ if Instant::now() >= until => panic!("the connection never renewed"),
            _ => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    assert!(
        renewed.not_before() <= SystemTime::now(),
        "the renewal is valid by the local clock"
    );
    assert!(
        clock_event(&mut events, Duration::from_secs(2))
            .await
            .is_none(),
        "a certificate the window holds raises nothing"
    );
    second.close().await;
}

/// A device whose clock runs ahead of the server's is told so when its grant
/// is already past its end.
#[test]
fn a_clock_ahead_of_the_server_is_told() {
    run_phase("clock-ahead");
}

async fn clock_ahead() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (behind, _server) = skewed_server(&fixture, &service, || {
        SystemTime::now() - Duration::from_hours(3)
    })
    .await;
    let dir = tempdir().expect("a data directory");

    let (client, pump) = Box::pin(
        signed_in(
            behind,
            fresh_login(&base, APP_CLOCK_AHEAD, "enrol-user"),
            dir.path(),
        )
        .with_certificate_lifetime(Duration::from_hours(1))
        .connect_with_pump(),
    )
    .await
    .expect("the signed-in build connects");
    let mut events = client.client().events();
    tokio::spawn(pump);
    let told = clock_event(&mut events, BOUND).await;
    assert!(
        matches!(told, Some(ClientEvent::ClockOutsideWindow { ahead: true })),
        "a grant already past its end says the clock is ahead: {told:?}"
    );
    client.close().await;
}

/// A device whose key record is gone enrols again under a fresh key, as a
/// first enrolment, and drops the certificate of the key it lost (step 8).
#[test]
fn a_lost_key_enrols_again_under_a_fresh_key() {
    run_phase("lost-key");
}

async fn lost_key() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("a data directory");

    let client = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_LOST_KEY, "enrol-user"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("the signed-in build connects");
    let first = wait_for_certificate(&client, BOUND)
        .await
        .expect("the enrolment grants");
    let session = client
        .session()
        .expect("a provider build reports its session");
    let record = device_record(session.user_id());
    client.close().await;
    KeyringStore::new(APP_LOST_KEY)
        .clear(&record)
        .await
        .expect("the custody record is cleared");

    let second = Box::pin(signed_in(addr, last_used(&base, APP_LOST_KEY), dir.path()).connect())
        .await
        .expect("the second build signs back in and connects");
    let until = Instant::now() + BOUND;
    let fresh = loop {
        match second.device_certificate() {
            Some(cert) if cert.identity().key() != first.identity().key() => break cert,
            _ if Instant::now() >= until => panic!("the fresh key never enrolled"),
            _ => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    };
    let records = records(&fixture).await;
    assert_eq!(records.len(), 2, "both enrolments remain recorded");
    assert!(
        records
            .iter()
            .any(|record| record.key == first.identity().key())
    );
    assert!(
        records
            .iter()
            .any(|record| record.key == fresh.identity().key())
    );
    second.close().await;
}

/// A deployment that accepts only chip-proven evidence refuses a device whose
/// key offers no attestation, says so, holds no certificate and records
/// nothing, and the device asks again only on its next connection
/// (decision 33).
#[test]
fn a_refused_attestation_is_raised_and_the_device_asks_again_on_the_next_connection() {
    run_phase("attestation");
}

async fn attestation() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let config =
        DeviceCertConfig::new(issuer()).with_accepted_attestation([AttestationLevel::ChipProven]);
    let (addr, _server) = sync_server(&fixture, &service, config).await;
    let dir = tempdir().expect("a data directory");

    let (client, pump) = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_ATTESTATION, "enrol-user"),
            dir.path(),
        )
        .connect_with_pump(),
    )
    .await
    .expect("the signed-in build connects");
    let mut events = client.client().events();
    tokio::spawn(pump);
    assert!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::AttestationRequired
        ),)
        .await
        .is_some(),
        "the refusal is raised"
    );
    assert!(
        client.device_certificate().is_none(),
        "the device holds no certificate"
    );
    assert!(
        records(&fixture).await.is_empty(),
        "the server recorded nothing"
    );
    client.close().await;

    // The next connection over the same dir asks again, and is refused again.
    let (second, pump) = Box::pin(
        signed_in(addr, last_used(&base, APP_ATTESTATION), dir.path()).connect_with_pump(),
    )
    .await
    .expect("the second build signs back in and connects");
    let mut events = second.client().events();
    tokio::spawn(pump);
    assert!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::AttestationRequired
        ),)
        .await
        .is_some(),
        "the next connection asks again"
    );
    assert!(second.device_certificate().is_none());
    assert_eq!(records(&fixture).await.len(), 0, "no certificate recorded");
    second.close().await;
}

/// A device reported lost through the peer link is refused by a peer that
/// learned the report from a peer, with the server out of the loop for both
/// (R76 proof 3). The same link carries a row the reporter wrote after the
/// server stopped, which the peer applies (R77).
#[cfg(feature = "peer")]
#[test]
fn a_reported_device_is_refused_by_a_peer_that_learned_it_from_a_peer() {
    run_phase("peer");
}

#[cfg(feature = "peer")]
#[expect(
    clippy::too_many_lines,
    reason = "one scenario per assertion, in the order the revocation crosses the links"
)]
async fn peer_report() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, server) = sync_server(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let (dir_a, dir_b, dir_c) = (
        tempdir().expect("a dir"),
        tempdir().expect("b dir"),
        tempdir().expect("c dir"),
    );
    let listener = "127.0.0.1:0".parse().expect("loopback");
    let a = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_PEER_A, "peer-user"),
            dir_a.path(),
        )
        .with_peer_listener(listener)
        .with_peer_autolink(false)
        .connect(),
    )
    .await
    .expect("a connects");
    let b = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_PEER_B, "peer-user"),
            dir_b.path(),
        )
        .with_peer_listener(listener)
        .with_peer_autolink(false)
        .connect(),
    )
    .await
    .expect("b connects");
    let c = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_PEER_C, "peer-user"),
            dir_c.path(),
        )
        .with_peer_listener(listener)
        .with_peer_autolink(false)
        .connect(),
    )
    .await
    .expect("c connects");
    let a_cert = wait_for_certificate(&a, BOUND).await.expect("a enrols");
    let b_cert = wait_for_certificate(&b, BOUND).await.expect("b enrols");
    let c_cert = wait_for_certificate(&c, BOUND).await.expect("c enrols");

    // B and C go offline.
    b.close().await;
    c.close().await;
    drop(b);
    drop(c);

    // A reports C. A is the only connected session, so it alone gets the push.
    a.revoke_device(c_cert.identity().key())
        .await
        .expect("a reports c");
    assert!(
        wait_for_listed(&a, c_cert.serial(), BOUND).await,
        "a keeps a list naming c"
    );

    // A row the server answers under a's key shows the device bound.
    write_device_row(&a, 6).await;
    assert!(
        wait_for_unsynced_empty(&a, BOUND).await,
        "the server answers a's row"
    );

    // The server stops, and a writes a row only its own chain carries.
    server.abort();
    write_device_row(&a, 7).await;

    // B signs back in silently, with no server, and links a.
    let (b2, b2_pump) = Box::pin(
        signed_in(addr, last_used(&base, APP_PEER_B), dir_b.path())
            .with_peer_listener(listener)
            .with_peer_autolink(false)
            .connect_with_pump(),
    )
    .await
    .expect("b reopens");
    tokio::spawn(b2_pump);
    let mut a_events = a.client().events();
    let mut a_addr = None;
    let until = Instant::now() + BOUND;
    while Instant::now() < until && a_addr.is_none() {
        a_addr = a.peer_address();
        if a_addr.is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let a_addr = a_addr.expect("a serves its peer listener");
    let mut b_serving = None;
    let until = Instant::now() + BOUND;
    while Instant::now() < until && b_serving.is_none() {
        b_serving = b2.peer_address();
        if b_serving.is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let mut b_applies = b2.client().events();
    let linked = b2.link_peer(a_addr).await.expect("b links a");
    assert_eq!(
        linked.key(),
        a_cert.identity().key(),
        "the link answers a's identity"
    );
    assert!(
        next_event(&mut a_events, BOUND, |event| {
            matches!(
                event,
                ClientEvent::PeerLinked { peer } if peer.key() == b_cert.identity().key()
            )
        })
        .await
        .is_some(),
        "a sees b linked"
    );
    assert!(
        wait_for_listed(&b2, c_cert.serial(), BOUND).await,
        "b keeps the list it learned only from a"
    );
    assert_eq!(
        wait_for_device_row(&b2, 7, BOUND).await,
        Some("row".to_owned()),
        "b applies the row a wrote after the server stopped"
    );
    assert_eq!(
        wait_for_device_row(&b2, 6, Duration::ZERO).await,
        None,
        "the settled row is left to the server"
    );
    assert!(
        next_event(&mut b_applies, BOUND, |event| {
            matches!(
                event,
                ClientEvent::ProvisionalApplied { author, .. }
                    if author.as_slice() == a_cert.identity().key().as_bytes()
            )
        })
        .await
        .is_some(),
        "b's app hears the apply while no server is reachable"
    );

    // C, whose session the revocation ended, signs in again with the sync
    // server still down, so it keeps its certificate, and dials b, whose
    // handshake refuses it, since b learned c's revocation from a.
    let (c2, c2_pump) = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_PEER_C, "peer-user"),
            dir_c.path(),
        )
        .with_peer_listener(listener)
        .with_peer_autolink(false)
        .connect_with_pump(),
    )
    .await
    .expect("c reopens");
    tokio::spawn(c2_pump);
    let mut b_events = b2.client().events();
    let mut b_addr = None;
    let until = Instant::now() + BOUND;
    while Instant::now() < until && b_addr.is_none() {
        b_addr = b2.peer_address();
        if b_addr.is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let b_addr = b_addr.expect("b serves its peer listener");
    let mut c_serving = None;
    let until = Instant::now() + BOUND;
    while Instant::now() < until && c_serving.is_none() {
        c_serving = c2.peer_address();
        if c_serving.is_none() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    let refused = c2
        .link_peer(b_addr)
        .await
        .expect_err("the reported device is refused");
    assert!(
        matches!(refused, connetto_client::PeerError::Link(_)),
        "the refusal is a dial refusal, got {refused:?}"
    );
    assert!(
        next_event(&mut b_events, Duration::from_secs(3), |event| {
            matches!(
                event,
                ClientEvent::PeerLinked { peer } if peer.key() == c_cert.identity().key()
            )
        })
        .await
        .is_none(),
        "b never links c"
    );

    a.close().await;
    b2.close().await;
    c2.close().await;
}

// The R75 device-writer rows, one end-to-end phase per row of the client
// state table, each against the real server through a native build with a
// software device key.

/// A number tail the build queued before its first enrolment is handed over
/// at the handshake, settled, and then the key it meanwhile enrolled binds.
#[test]
fn a_number_tail_then_binds_the_key() {
    run_phase("wd-tail-bind");
}

async fn wd_tail_bind() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server, _manager) =
        sync_server_with_manager(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("dir");
    let (client, pump) = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_WD_TAIL_BIND, "wd-tail"),
            dir.path(),
        )
        .connect_with_pump(),
    )
    .await
    .expect("connects");
    let mut events = client.client().events();
    tokio::spawn(pump);
    // The first write lands before the enrolment's certificate, so it goes
    // under the number the server just issued and settles there.
    write_device_row(&client, 1).await;
    assert!(
        wait_for_unsynced_empty(&client, BOUND).await,
        "the number's row settles"
    );
    // The certificate lands on the live connection, the number's tail settles
    // out, the number retires, and the device binds, so the next write settles
    // under the key.
    let cert = wait_for_certificate(&client, BOUND).await.expect("enrols");
    write_device_row(&client, 2).await;
    assert!(
        wait_for_unsynced_empty(&client, BOUND).await,
        "the device's row settles"
    );
    let key = cert.identity().key();
    assert_eq!(
        device_frontier(&fixture, key.as_bytes()).await,
        Some(1),
        "the device frontier is one, the number's row is the number's"
    );
    assert!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::SyncStatus(SyncStatus::Connected)
        ))
        .await
        .is_some(),
        "the device binds and reconciles"
    );
    client.close().await;
}

/// A build holding nothing under its number binds straight to its device key
/// and reconciles against the frontier the server applies to it.
#[test]
fn a_device_only_bind_reconciles() {
    run_phase("wd-device-bind");
}

async fn wd_device_bind() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server, _manager) =
        sync_server_with_manager(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("dir");
    // The first run enrols the device. The build holds the key but is not
    // bound yet, so it writes nothing.
    let first = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_WD_DEVICE_BIND, "wd-bind"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("connects");
    let cert = wait_for_certificate(&first, BOUND).await.expect("enrols");
    first.close().await;
    drop(first);
    // The second run signs back in, presents the device, binds it, and settles
    // the first row under the key.
    let (second, pump) = Box::pin(
        signed_in(addr, last_used(&base, APP_WD_DEVICE_BIND), dir.path()).connect_with_pump(),
    )
    .await
    .expect("signs back in");
    tokio::spawn(pump);
    let cert2 = wait_for_certificate(&second, BOUND)
        .await
        .expect("holds the certificate");
    assert_eq!(
        cert2.identity().key(),
        cert.identity().key(),
        "the same device binds again"
    );
    write_device_row(&second, 1).await;
    assert!(
        wait_for_unsynced_empty(&second, BOUND).await,
        "the first row settles under the device"
    );
    second.close().await;
    drop(second);
    // The third run rebinds the device and reconciles against the frontier, so
    // the next row takes the sequence after it rather than re-sending the first.
    let (third, pump) = Box::pin(
        signed_in(addr, last_used(&base, APP_WD_DEVICE_BIND), dir.path()).connect_with_pump(),
    )
    .await
    .expect("signs back in again");
    let mut events = third.client().events();
    tokio::spawn(pump);
    wait_for_certificate(&third, BOUND)
        .await
        .expect("holds the certificate");
    write_device_row(&third, 2).await;
    assert!(
        wait_for_unsynced_empty(&third, BOUND).await,
        "the second row settles"
    );
    let key = key_id(&third);
    let number = device_writer_number(&fixture, key.as_bytes())
        .await
        .expect("the device has a writer number");
    assert_eq!(
        device_frontier(&fixture, key.as_bytes()).await,
        Some(2),
        "the device frontier advanced to two"
    );
    assert_eq!(
        settled_seqs(&fixture, number).await,
        vec![1, 2],
        "one settled row per sequence, nothing re-sent"
    );
    assert!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::SyncStatus(SyncStatus::Connected)
        ))
        .await
        .is_some(),
        "the reconnect reconciles"
    );
    third.close().await;
}

/// The first enrolment turns a number holding nothing into the device writer,
/// and a row then settles under the key rather than the number.
#[test]
fn a_first_certificate_becomes_the_device() {
    run_phase("wd-first-cert");
}

async fn wd_first_cert() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server, _manager) =
        sync_server_with_manager(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("dir");
    let (client, pump) = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_WD_FIRST_CERT, "wd-first"),
            dir.path(),
        )
        .connect_with_pump(),
    )
    .await
    .expect("connects");
    let mut events = client.client().events();
    tokio::spawn(pump);
    // The first write lands before the enrolment's certificate, so it goes
    // under the number the server just issued.
    write_device_row(&client, 1).await;
    assert!(
        wait_for_unsynced_empty(&client, BOUND).await,
        "the number's row settles"
    );
    // The certificate lands on the live connection, the number retires, and
    // the device binds, so the next write settles under the key.
    let cert = wait_for_certificate(&client, BOUND).await.expect("enrols");
    write_device_row(&client, 2).await;
    assert!(
        wait_for_unsynced_empty(&client, BOUND).await,
        "the device's row settles"
    );
    let key = cert.identity().key();
    assert_eq!(
        device_frontier(&fixture, key.as_bytes()).await,
        Some(1),
        "the device holds its own frontier, the number's settled"
    );
    assert!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::SyncStatus(SyncStatus::Connected)
        ))
        .await
        .is_some(),
        "the device binds and reconciles"
    );
    client.close().await;
}

/// A number's last entry settling hands the build to its device writer, the
/// key enrolling on the way.
#[test]
fn a_number_tail_settles_into_the_device() {
    run_phase("wd-tail-settles");
}

async fn wd_tail_settles() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server, _manager) =
        sync_server_with_manager(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("dir");
    let (client, pump) = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_WD_TAIL_SETTLES, "wd-settles"),
            dir.path(),
        )
        .connect_with_pump(),
    )
    .await
    .expect("connects");
    let mut events = client.client().events();
    tokio::spawn(pump);
    // The first write lands before the enrolment's certificate, so it goes
    // under the number the server just issued and settles there.
    write_device_row(&client, 1).await;
    assert!(
        wait_for_unsynced_empty(&client, BOUND).await,
        "the number's row settles"
    );
    // The certificate lands on the live connection, the number's last entry
    // settles out, the number retires, and the device becomes the writer, so
    // the next write settles under the key.
    let cert = wait_for_certificate(&client, BOUND).await.expect("enrols");
    write_device_row(&client, 2).await;
    assert!(
        wait_for_unsynced_empty(&client, BOUND).await,
        "the device's row settles"
    );
    let key = cert.identity().key();
    assert_eq!(
        device_frontier(&fixture, key.as_bytes()).await,
        Some(1),
        "the device holds its own frontier"
    );
    assert!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::SyncStatus(SyncStatus::Connected)
        ))
        .await
        .is_some(),
        "the device binds and reconciles"
    );
    client.close().await;
}

/// A device writer the server retires re-enrols a fresh key and carries its
/// queued tail over under the fresh writer, provenance intact.
#[test]
fn a_retired_device_writer_reenrols_with_provenance() {
    run_phase("wd-retiring");
}

async fn wd_retiring() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server, _manager) =
        sync_server_with_manager(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("dir");
    // The first run enrols the device. The build holds the key but is not
    // bound yet, so it writes nothing.
    let first = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_WD_RETIRING, "wd-retiring"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("connects");
    wait_for_certificate(&first, BOUND).await.expect("enrols");
    first.close().await;
    drop(first);
    // The second run binds the device and settles the first row, then ends its
    // connection while the build stays alive so a queued write is captured
    // under the device and never sent.
    let (second, pump) = Box::pin(
        signed_in(addr, last_used(&base, APP_WD_RETIRING), dir.path()).connect_with_pump(),
    )
    .await
    .expect("signs back in");
    tokio::spawn(pump);
    wait_for_certificate(&second, BOUND)
        .await
        .expect("holds the certificate");
    write_device_row(&second, 1).await;
    assert!(
        wait_for_unsynced_empty(&second, BOUND).await,
        "the first row settles"
    );
    let old_key = key_id(&second);
    let user_id = second.session().expect("a session").user_id().to_owned();
    second.close().await;
    write_device_row(&second, 2).await;
    let entries = wait_for_unsynced(&second, BOUND)
        .await
        .expect("a tail is queued");
    assert!(
        entries
            .iter()
            .all(|entry| entry.writer == WriterRef::Device(*old_key.as_bytes())),
        "the tail is under the retiring device"
    );
    drop(second);
    let answer = retire_device(&fixture, &user_id, *old_key.as_bytes()).await;
    assert_eq!(
        answer.outcome,
        WriterOutcome::Retired,
        "the server retires it"
    );
    assert!(
        device_retired(&fixture, old_key.as_bytes()).await,
        "the writer is marked retired"
    );
    // The third run learns of the retirement at its bind and re-enrols a fresh
    // key, the tail carried over under provenance.
    let (third, pump) = Box::pin(
        signed_in(addr, last_used(&base, APP_WD_RETIRING), dir.path()).connect_with_pump(),
    )
    .await
    .expect("signs back in again");
    tokio::spawn(pump);
    wait_for_fresh_certificate(&third, old_key, BOUND)
        .await
        .expect("re-enrols a fresh key, not the retired one");
    let new_key = key_id(&third);
    let carried = {
        let until = Instant::now() + BOUND;
        loop {
            let entries = wait_for_unsynced(&third, BOUND).await;
            let under_fresh = entries.as_ref().is_some_and(|list| {
                list.len() == 1
                    && list[0].writer == WriterRef::Device(*new_key.as_bytes())
                    && list[0].seq == 1
            });
            if under_fresh {
                break entries.expect("the tail is under the fresh key");
            }
            assert!(
                Instant::now() < until,
                "the tail never re-queued under the fresh key, saw {entries:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    assert_eq!(
        carried,
        vec![connetto_client::UnsyncedWrite {
            writer: WriterRef::Device(*new_key.as_bytes()),
            seq: 1,
            major: connetto_core::Major::new(1),
        }],
        "the tail re-queues under the fresh key at sequence one"
    );
    third.close().await;
}

/// A device key revoked while the build is away is learned on the next
/// handshake, and the device wipes itself, so the tail it never sent is lost
/// with the replica (R105 decision 10).
#[test]
fn a_device_revoked_while_away_loses_its_tail_with_the_replica() {
    run_phase("wd-revoked");
}

async fn wd_revoked() {
    let fixture = Fixture::acquire().await;
    let (base, service, _idp) = spawn_auth(&fixture).await;
    let (addr, _server, manager) =
        sync_server_with_manager(&fixture, &service, DeviceCertConfig::new(issuer())).await;
    let dir = tempdir().expect("dir");
    // The first run enrols the device. The build holds the key but is not
    // bound yet, so it writes nothing.
    let first = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_WD_REVOKED, "wd-revoked"),
            dir.path(),
        )
        .connect(),
    )
    .await
    .expect("connects");
    wait_for_certificate(&first, BOUND).await.expect("enrols");
    first.close().await;
    drop(first);
    // The second run binds the device and settles the first row, then ends its
    // connection while the build stays alive so a queued write is captured
    // under the device and never sent.
    let (second, pump) =
        Box::pin(signed_in(addr, last_used(&base, APP_WD_REVOKED), dir.path()).connect_with_pump())
            .await
            .expect("signs back in");
    tokio::spawn(pump);
    wait_for_certificate(&second, BOUND)
        .await
        .expect("holds the certificate");
    write_device_row(&second, 1).await;
    assert!(
        wait_for_unsynced_empty(&second, BOUND).await,
        "the first row settles"
    );
    let old_key = key_id(&second);
    second.close().await;
    write_device_row(&second, 2).await;
    let entries = wait_for_unsynced(&second, BOUND)
        .await
        .expect("a tail is queued");
    assert!(
        entries
            .iter()
            .all(|entry| entry.writer == WriterRef::Device(*old_key.as_bytes())),
        "the tail is under the revoked device"
    );
    drop(second);
    assert!(
        manager.revoke_device(old_key).await.expect("revoke"),
        "the operator revokes the key"
    );
    // The third run, whose session the revocation ended, signs in again,
    // learns its key was revoked and wipes the device, the unsent tail with
    // the replica (R105 decision 10).
    let (third, pump) = Box::pin(
        signed_in(
            addr,
            fresh_login(&base, APP_WD_REVOKED, "wd-revoked"),
            dir.path(),
        )
        .connect_with_pump(),
    )
    .await
    .expect("signs back in again");
    let replica = replica_db_name(
        REPLICA_PREFIX,
        third.session().expect("a provider build").user_id(),
    )
    .expect("a user id serializes");
    let mut events = third.client().events();
    tokio::spawn(pump);
    assert_eq!(
        next_event(&mut events, BOUND, |event| matches!(
            event,
            ClientEvent::DeviceRevoked { .. }
        ))
        .await,
        Some(ClientEvent::DeviceRevoked { failed: Vec::new() }),
        "the revocation reaches the build and wipes it"
    );
    assert!(third.device_certificate().is_none(), "the key is deleted");
    assert!(
        !dir.path().join(&replica).exists(),
        "the replica is gone, and the unsent tail with it"
    );
    third.close().await;
}
