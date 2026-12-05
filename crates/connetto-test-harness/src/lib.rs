#![doc = include_str!("../README.md")]
// Proving the spawned ingest loop `Send` walks the session's whole fan-out
// future, which nests deeper than the default 128.
#![recursion_limit = "256"]

use std::collections::VecDeque;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use connetto_core::auth::Principal;
use connetto_core::messages::{
    AckCredits, BindDevice, BulkMessage, Challenge, ContentVerb, ControlMessage, FullResyncReason,
    Grant, Handshake, HandshakeAck, LivePatch, MutationHeader, MutationPatch, Ping, Provenance,
    RetireWriter, SnapshotPatch, Subscribe, SubscriptionSpec, Unsubscribe, WriterAnswer, WriterRef,
    WriterRequest, WriterSecret,
};
use connetto_core::traits::{ContentTicketSigner, IncomingFrame, MaybeSend, Transport};
use connetto_core::{Cursor, PROTOCOL_VERSION};
use connetto_server::CallerMappings;
use connetto_server::openfga::{Counted, FgaAuth, StoreUpkeep};
use connetto_server::{
    AuthConfig, AuthHooks, AuthService, DbAuthStore, DefaultAuthHooks, InMemoryOplog,
    LoopbackTransport, ManagerBuilder, Materializer, NoSigner, OAuthEndpoints, OAuthProviderConfig,
    OidcProviderConfig, PgReadConnector, PgSnapshotSource, ReconnectEvent, ReconnectPolicy,
    RefreshLifetimes, RequestGuard, RlsAuth, RlsAuthError, RuntimeWritableCatalog, SessionConfig,
    SessionManager, TokenAuthority, loopback, pg_write_target,
};
use diesel::sql_query;
use diesel_async::pooled_connection::AsyncDieselConnectionManager;
use diesel_async::pooled_connection::bb8::Pool;
use diesel_async::{AsyncPgConnection, RunQueryDsl, SimpleAsyncConnection};
use openfga_client::client::{CreateStoreRequest, OpenFgaServiceClient};
use openfga_client::tonic::transport::Channel;
use rls2fga::translator::Translator;
use sqlite_diff_rs::{ChangeSet, DiffOps, Insert, ParsedDiffSet, PatchsetOp, SimpleTable, Value};
use sqlparser::dialect::PostgreSqlDialect;
use subql::backend::Postgres;
use subql::visibility::openfga::OpenFgaError;
use subql::visibility::{RowView, RowWrite, Verdict, VisibilityPolicy};
use subql::{PgChangeEvent, PgCommitPosition, PgLsn, PgStreamingConfig, PgXid};
use testcontainers::core::logs::LogFrame;
use testcontainers::core::wait::HttpWaitStrategy;
use testcontainers::core::{CmdWaitFor, ExecCommand, IntoContainerPort, WaitFor};
use testcontainers::runners::AsyncRunner;
use testcontainers::{ContainerAsync, GenericImage, ImageExt};
use tokio::sync::{OnceCell, RwLock, RwLockReadGuard, RwLockWriteGuard};
use tokio::task::JoinHandle;

pub mod android_phone;
pub mod demo;
pub mod events;
pub mod fanout;
pub mod inspector;
pub mod ios_signing;
pub mod leg;
pub mod leg_wire;
pub mod native_client;
pub mod peer_devices;
pub mod peer_proof;
pub mod relay;
pub mod roster;
pub mod router;
pub mod server_fixture;
pub mod stack;
pub mod standby;
pub mod star;
pub mod wire_tables;

mod container_slot;
pub use container_slot::{CONTAINER_SLOTS, ContainerSlot, container_slot};
mod native;
use native::NativeCluster;
pub use native::{POSTGRES_BIN_VAR, POSTGRES_TEMPLATE_VAR};

pub use roster::{RosterAuth, WITHHELD_ID};

/// The reader role the fixture deployments read and write as.
pub const FIXTURE_READER: &str = "app_reader";

/// The roles document a fixture deployment's translations read, creating
/// [`FIXTURE_READER`] and the five default kind roles it switches to, and
/// granting the kinds every table the fixture's documents declare, the
/// grants each kind's replica translation holds each table to.
pub const FIXTURE_ROLES: &str = "CREATE ROLE app_reader LOGIN;\n\
     GRANT USAGE ON SCHEMA public TO app_reader;\n\
     CREATE ROLE anon NOLOGIN;\n\
     CREATE ROLE authenticated NOLOGIN;\n\
     CREATE ROLE bot_installation NOLOGIN;\n\
     CREATE ROLE bot NOLOGIN;\n\
     CREATE ROLE delegated NOLOGIN;\n\
     GRANT anon, authenticated, bot_installation, bot, delegated TO app_reader \
       WITH INHERIT FALSE, SET TRUE;\n\
     GRANT USAGE ON SCHEMA public TO anon, authenticated, bot_installation, bot, delegated;\n\
     GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public \
       TO anon, authenticated, bot_installation, bot, delegated;";

diesel::table! {
    /// The cluster's roles, read to skip a role a roles document creates twice.
    pg_roles (rolname) {
        /// The role's name.
        rolname -> Text,
    }
}

/// One proof step's line, which the proofs' summaries read off the log.
pub fn step(name: &str) {
    eprintln!("== {name}");
}

/// The value type carried in an uploaded changeset: SQLite text keys and blob
/// bodies, matching `Insert::<_, String, Vec<u8>>`.
pub type RowValue = Value<String, Vec<u8>>;

/// The default deployment schema over `Id = String`, the shape every
/// harness-backed test uses, matching [`WRITERS_DDL`].
pub use connetto_server::defaults::ConnettoDefaults;

/// The logical replication slot the CDC source follows. Matches the server
/// binary default.
pub const SLOT: &str = "connetto_slot";
/// The publication the slot follows. Matches the server binary default.
pub const PUBLICATION: &str = "connetto_pub";
/// The dump a restore reads, the globals and the whole database, taken
/// while the server runs into the [`Fixture::shell`]'s `DUMP_DIR`.
const DUMP: &str = "pg_dumpall --globals-only -f \"$DUMP_DIR/globals.sql\" && \
                    pg_dump -Fc -d postgres -f \"$DUMP_DIR/db.dump\"";
/// The dump restored over the cluster it came from, the slot dropped by the
/// caller and recreated with the publication checked after.
const RESTORE_INTO_SAME: &str = "pg_restore --clean --if-exists -d postgres \"$DUMP_DIR/db.dump\"";

/// The secret the harness client issues every number writer under, so a test
/// presents its number again with [`number_writer`].
#[must_use]
pub const fn writer_secret() -> WriterSecret {
    WriterSecret::from_bytes([0x5c; WriterSecret::LEN])
}

/// The handshake request naming `number` with the harness's [`writer_secret`].
#[must_use]
pub const fn number_writer(number: u64) -> WriterRequest {
    WriterRequest::Number {
        number,
        secret: writer_secret(),
    }
}

/// The handshake request for a fresh number under the harness's
/// [`writer_secret`], so the test presents it again with [`number_writer`].
#[must_use]
pub const fn issue_writer() -> WriterRequest {
    WriterRequest::Issue {
        secret: Some(writer_secret()),
    }
}

/// The images a fixture starts, pinned rather than floating: a test that cannot
/// say which server it ran against proves less than it appears to.
const POSTGRES_IMAGE: &str = "postgres";
const POSTGRES_TAG: &str = "16";
const FGA_IMAGE: &str = "openfga/openfga";
/// The current release. A server older than `on_duplicate` refuses a tuple it
/// already holds, and the fact writer needs that write to succeed: a
/// row-settled fact is applied without reading the store first, so
/// re-deriving one conditional gate tuple for a row writes a duplicate.
const FGA_TAG: &str = "v1.21.0";
const MOCK_OAUTH_IMAGE: &str = "ghcr.io/navikt/mock-oauth2-server";
const MOCK_OAUTH_TAG: &str = "6.0.2";

/// The ports the services listen on inside their containers. The `OpenFGA`
/// image publishes none of its own, so both of its ports are named here or the
/// container is unreachable.
const POSTGRES_PORT: u16 = 5432;
/// Where a second cluster inside a restorable fixture's container listens, so a
/// test can restore a backup beside the cluster it was taken from.
const SPARE_PORT: u16 = 5433;
const FGA_GRPC_PORT: u16 = 8081;
const FGA_HTTP_PORT: u16 = 8080;
const MOCK_OAUTH_PORT: u16 = 8080;
const MOCK_OAUTH_ISSUER_ID: &str = "default";
/// Where a provider serving TLS reads its keystore in its container.
const MOCK_OAUTH_KEYSTORE: &str = "/tls/issuer.p12";

/// The provider name tests and demos select through connetto.
pub const MOCK_OAUTH_PROVIDER: &str = "mock-idp";
/// Static client id accepted by the mock provider.
pub const MOCK_OAUTH_CLIENT_ID: &str = "connetto";
/// Static client secret accepted by the mock provider.
pub const MOCK_OAUTH_CLIENT_SECRET: &str = "connetto-secret";

/// The provider's `JSON_CONFIG`, shared with the CI action that starts it
/// without Docker.
const MOCK_OAUTH_CONFIG: &str = include_str!("../mock-oauth-config.json");

/// What Postgres logs once it serves. The temporary server `initdb` runs logs
/// the same line to stdout first, so the wait watches stderr alone.
const POSTGRES_READY: &str = "database system is ready to accept connections";

/// Marks every container this harness starts, and records the second it
/// started, so the sweep can tell one an killed test abandoned from one a
/// concurrent test is using right now.
const CONTAINER_LABEL: &str = "io.connetto.harness";
const STARTED_LABEL: &str = "io.connetto.harness.started";

/// How old a labelled container must be before the sweep removes it. Longer
/// than any test by a wide margin, because a sibling test process owns
/// containers this process must not touch.
const STALE_AFTER: Duration = Duration::from_hours(2);

/// How long a container has to pass its health probe.
///
/// A cold CI runner pulls the image first, which overruns the default.
const STARTUP_TIMEOUT: Duration = Duration::from_secs(180);

/// Seconds since the epoch, or zero if the clock is behind it.
fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// What one container carries: which service it is, and when it started.
fn container_labels(role: &str) -> [(String, String); 2] {
    [
        (CONTAINER_LABEL.to_owned(), role.to_owned()),
        (STARTED_LABEL.to_owned(), now_secs().to_string()),
    ]
}

/// How long one readiness probe may take before the next is sent.
///
/// testcontainers probes with a client that has no timeout, so one probe that
/// connects and never gets an answer would hold the whole startup budget.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Ready once `path` on `port` answers `200`, each probe bounded by [`PROBE_TIMEOUT`].
///
/// # Panics
///
/// When the probe client cannot be built, which is a test setup failure.
fn http_ready(path: &str, port: u16) -> WaitFor {
    let client = reqwest::Client::builder()
        .timeout(PROBE_TIMEOUT)
        .build()
        .expect("a readiness probe client");
    WaitFor::http(
        HttpWaitStrategy::new(path)
            .with_port(port.tcp())
            .with_client(client)
            .with_expected_status_code(200_u16),
    )
}

/// What a container printed until it was ready, so a startup failure can show it.
#[derive(Clone, Default)]
struct StartupLog {
    text: Arc<parking_lot::Mutex<Vec<u8>>>,
    done: Arc<AtomicBool>,
}

impl StartupLog {
    /// The consumer to hand the container, which stops keeping output once [`Self::ready`] is called.
    fn consumer(&self) -> impl Fn(&LogFrame) + Send + Sync + 'static {
        let log = self.clone();
        move |frame| {
            if AtomicBool::load(&log.done, std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            let (LogFrame::StdOut(bytes) | LogFrame::StdErr(bytes)) = frame;
            log.text.lock().extend_from_slice(bytes);
        }
    }

    /// Stop keeping output and drop what was kept.
    fn ready(&self) {
        self.done.store(true, std::sync::atomic::Ordering::Relaxed);
        self.text.lock().clear();
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.text.lock()).into_owned()
    }
}

/// Start `request`, panicking with `service`'s own output when it never became ready.
///
/// # Panics
///
/// When the container does not start, which is a test setup failure.
async fn start_logged(
    request: testcontainers::ContainerRequest<GenericImage>,
    service: &str,
) -> ContainerAsync<GenericImage> {
    let log = StartupLog::default();
    let started = request.with_log_consumer(log.consumer()).start().await;
    match started {
        Ok(container) => {
            log.ready();
            container
        }
        Err(err) => panic!(
            "this test starts its own {service}, which did not become ready: {err}\n\
             --- {service} output ---\n{}",
            log.text()
        ),
    }
}

/// Join a fresh anonymous session keyring for this thread and its descendants,
/// and return a guard that unlinks on drop what the test wrote.
///
/// The OS-keyring tests used to need an external `keyctl session` wrapper: a
/// locked login collection wedged them silently, and parallel runs shared the
/// caller's real session. `KEYCTL_JOIN_SESSION_KEYRING` scopes the join to the
/// calling thread, and every thread or child process created afterwards
/// inherits it, so binding this as the FIRST statement of a test covers the
/// tokio runtime the test macro builds, the blocking pool, and any spawned
/// client binary, whose stored key the test can then read back. Each calling
/// test gets its own fresh session, so keyring tests cannot see each other's
/// entries whichever runner schedules them.
///
/// The `keyring` crate links every key it stores into the user's persistent
/// keyring, which outlives the process, so a test that stored one would leak a
/// key per run against a per-user quota. The guard reads its own session on
/// drop and unlinks each of those keys from the persistent keyring, so a
/// passing or panicking test leaves the persistent keyring where it found it.
///
/// # Panics
///
/// Panics when the Linux keyring API refuses the anonymous session join or the persistent-keyring attach, which is a test setup failure.
#[cfg(target_os = "linux")]
#[must_use = "the guard must be bound for the test body so its drop can clean up"]
pub fn isolated_session_keyring() -> SessionKeyringGuard {
    let mut session = keyutils::Keyring::join_anonymous_session()
        .expect("join a fresh anonymous session keyring");
    let persistent = session
        .attach_persistent()
        .expect("attach the persistent keyring so the guard can clean up");
    SessionKeyringGuard {
        session,
        persistent,
    }
}

/// Unlinks on drop the keyring entries a test wrote from the persistent keyring.
#[cfg(target_os = "linux")]
pub struct SessionKeyringGuard {
    session: keyutils::Keyring,
    persistent: keyutils::Keyring,
}

#[cfg(target_os = "linux")]
impl Drop for SessionKeyringGuard {
    fn drop(&mut self) {
        let Ok((keys, _)) = self.session.read() else {
            return;
        };
        for key in &keys {
            let _ = self.persistent.unlink_key(key);
        }
    }
}

/// Whether the persistent keyring holds a key this store's service owns.
///
/// The `keyring` crate names each key `keyring:{account}@{service}`, so a test
/// proves the guard cleaned up by asking whether any key under its own service
/// still hangs off the persistent keyring.
#[cfg(target_os = "linux")]
#[must_use]
pub fn persistent_keyring_holds_service(service: &str) -> bool {
    let Ok(mut session) = keyutils::Keyring::attach(keyutils::SpecialKeyring::Session) else {
        return false;
    };
    let Ok(persistent) = session.attach_persistent() else {
        return false;
    };
    let Ok((keys, _)) = persistent.read() else {
        return false;
    };
    let suffix = format!("@{service}");
    keys.iter().any(|key| {
        key.description()
            .is_ok_and(|desc| desc.description.ends_with(&suffix))
    })
}

/// On non-Linux targets the platform store needs no session isolation.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub fn isolated_session_keyring() -> SessionKeyringGuard {
    SessionKeyringGuard
}

/// A no-op guard on targets whose platform store needs no session isolation.
#[cfg(not(target_os = "linux"))]
pub struct SessionKeyringGuard;

/// Remove containers an earlier run abandoned, once per process.
///
/// Dropping a [`Fixture`] stops its containers on every ordinary path, panic
/// included, and the `watchdog` feature covers a signal. Neither covers
/// `SIGKILL`, which is how a runner ends a test that outran its timeout, so a
/// killed test leaks. Age is what makes removal safe: a container a sibling
/// process is using is minutes old, never hours. A container whose stamp is
/// missing or unreadable comes from an older build of this harness and goes.
fn sweep_abandoned_containers() {
    static SWEPT: LazyLock<()> = LazyLock::new(remove_abandoned_containers);
    LazyLock::force(&SWEPT);
}

/// The sweep itself. A container goes with its anonymous volume: `docker rm`
/// alone leaves the volume the image's `VOLUME` declaration created. Networks
/// go after the containers, because a network with a container attached
/// cannot be removed.
fn remove_abandoned_containers() {
    const KINDS: [(&[&str], &[&str]); 2] = [
        (&["ps", "-a"], &["rm", "-f", "-v"]),
        (&["network", "ls"], &["network", "rm"]),
    ];
    let now = now_secs();
    for (list, remove) in KINDS {
        let Ok(listed) = Command::new("docker")
            .args(list)
            .args([
                "--filter",
                &format!("label={CONTAINER_LABEL}"),
                "--format",
                "{{.ID}} {{.Labels}}",
            ])
            .output()
        else {
            return;
        };
        for line in String::from_utf8_lossy(&listed.stdout).lines() {
            let Some((id, labels)) = line.split_once(' ') else {
                continue;
            };
            let started = labels
                .split(',')
                .find_map(|label| label.strip_prefix(STARTED_LABEL)?.strip_prefix('='))
                .and_then(|stamp| stamp.parse::<u64>().ok())
                .unwrap_or(0);
            if now.saturating_sub(started) < STALE_AFTER.as_secs() {
                continue;
            }
            let _ = Command::new("docker").args(remove).arg(id).output();
        }
    }
}

/// Build the admin pool, retrying while the server finishes starting.
///
/// The log line the container wait watches is the server announcing itself,
/// which precedes it accepting a connection by a moment, and building a pool
/// establishes one connection eagerly.
async fn pool_when_ready(url: &str) -> Pool<AsyncPgConnection> {
    for _ in 0..200 {
        let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url.to_owned());
        if let Ok(pool) = Pool::builder().build(manager).await
            && pool.get().await.is_ok()
        {
            return pool;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the fixture's postgres never accepted a connection at {url}");
}

/// Rewrite a Postgres URL's user info, keeping host, port, and database. Used to
/// point a pool at a non-superuser role subject to RLS.
///
/// # Panics
///
/// Panics when `url` does not contain `://`.
#[must_use]
pub fn with_user(url: &str, user: &str, password: &str) -> String {
    let (scheme, rest) = url.split_once("://").expect("url has a scheme");
    let host = rest.rsplit_once('@').map_or(rest, |(_, host)| host);
    format!("{scheme}://{user}:{password}@{host}")
}

/// Rewrite a URL's host, keeping its scheme, user info, port and path, so an
/// address the Docker host answers on names one another machine can reach.
#[must_use]
pub fn with_host(url: &str, host: &str) -> String {
    let (scheme, rest) = url
        .split_once("://")
        .map_or(("", url), |(scheme, rest)| (scheme, rest));
    let (authority, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
    let (user_info, host_port) = authority
        .rsplit_once('@')
        .map_or(("", authority), |(user, host_port)| (user, host_port));
    let port = host_port.rsplit_once(':').map_or("", |(_, port)| port);
    let mut rewritten = String::with_capacity(url.len() + host.len());
    if !scheme.is_empty() {
        rewritten.push_str(scheme);
        rewritten.push_str("://");
    }
    if !user_info.is_empty() {
        rewritten.push_str(user_info);
        rewritten.push('@');
    }
    rewritten.push_str(host);
    if !port.is_empty() {
        rewritten.push(':');
        rewritten.push_str(port);
    }
    rewritten.push_str(path);
    rewritten
}

/// Build a bb8 pool for a conninfo string.
///
/// # Panics
///
/// Panics when the connection pool cannot be built for `url`, which is a test setup failure.
pub async fn pool_for(url: &str) -> Pool<AsyncPgConnection> {
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url.to_owned());
    Pool::builder().build(manager).await.expect("build pool")
}

/// An OIDC provider for code-flow tests, in a container or already running.
pub struct MockOauth {
    /// Held to keep a containerised provider alive, absent for a running one.
    _container: Option<ContainerAsync<GenericImage>>,
    issuer: String,
}

impl MockOauth {
    /// A provider something else started, configured as [`Self::start`]
    /// configures its container, at `issuer`.
    #[must_use]
    pub fn running(issuer: impl Into<String>) -> Self {
        Self {
            _container: None,
            issuer: issuer.into(),
        }
    }

    /// Start one provider and return the host-reachable issuer URL, or the
    /// running provider [`stack::ISSUER_VAR`] names.
    ///
    /// # Panics
    ///
    /// Panics when the Docker daemon is unreachable, when the container host address cannot be resolved, or when the mapped port is unavailable, all of which are test setup failures.
    pub async fn start() -> Self {
        if let Ok(issuer) = std::env::var(stack::ISSUER_VAR) {
            return Self::running(issuer);
        }
        sweep_abandoned_containers();
        let request = GenericImage::new(MOCK_OAUTH_IMAGE, MOCK_OAUTH_TAG)
            .with_exposed_port(MOCK_OAUTH_PORT.tcp())
            .with_wait_for(http_ready("/isalive", MOCK_OAUTH_PORT))
            .with_env_var("JSON_CONFIG", MOCK_OAUTH_CONFIG)
            .with_labels(container_labels("oauth"))
            .with_startup_timeout(STARTUP_TIMEOUT);
        let container = start_logged(request, "identity provider").await;
        let host = container.get_host().await.expect("the docker host");
        let port = container
            .get_host_port_ipv4(MOCK_OAUTH_PORT.tcp())
            .await
            .expect("the mapped oauth port");
        Self {
            _container: Some(container),
            issuer: format!("http://{host}:{port}/{MOCK_OAUTH_ISSUER_ID}"),
        }
    }

    /// Start one provider serving HTTPS as `host`, with the PKCS #12
    /// `keystore` whose certificate names `host` under an empty password. A
    /// device signs in through this one, because a browser leaving an HTTPS
    /// page for a plain-HTTP provider tries TLS on it first, and the plain
    /// server can hold that attempt open for a minute. The provider names
    /// itself after the host a request reached it on, so discovery and tokens
    /// agree on `https://host:port`.
    ///
    /// # Panics
    ///
    /// Panics when the Docker daemon is unreachable, when the mapped port is
    /// unavailable, or when the provider does not answer over TLS on `host`
    /// within the startup timeout, all of which are setup failures.
    pub async fn start_tls(host: &str, keystore: Vec<u8>) -> Self {
        sweep_abandoned_containers();
        let mut config: serde_json::Value =
            serde_json::from_str(MOCK_OAUTH_CONFIG).expect("the provider config is JSON");
        config["httpServer"] = serde_json::json!({
            "type": "NettyWrapper",
            "ssl": {
                "keyPassword": "",
                "keystoreFile": MOCK_OAUTH_KEYSTORE,
                "keystoreType": "PKCS12",
                "keystorePassword": "",
            },
        });
        let request = GenericImage::new(MOCK_OAUTH_IMAGE, MOCK_OAUTH_TAG)
            .with_exposed_port(MOCK_OAUTH_PORT.tcp())
            .with_wait_for(WaitFor::Nothing)
            .with_env_var("JSON_CONFIG", config.to_string())
            .with_copy_to(MOCK_OAUTH_KEYSTORE, keystore)
            .with_labels(container_labels("oauth"))
            .with_startup_timeout(STARTUP_TIMEOUT);
        let container = start_logged(request, "identity provider").await;
        let port = container
            .get_host_port_ipv4(MOCK_OAUTH_PORT.tcp())
            .await
            .expect("the mapped oauth port");
        let alive = format!("https://{host}:{port}/isalive");
        let deadline = tokio::time::Instant::now() + STARTUP_TIMEOUT;
        loop {
            let probe = tokio::time::timeout(PROBE_TIMEOUT, openidconnect::reqwest::get(&alive));
            if let Ok(Ok(response)) = probe.await
                && response.status().is_success()
            {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the identity provider never answered {alive}"
            );
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        Self {
            _container: Some(container),
            issuer: format!("https://{host}:{port}/{MOCK_OAUTH_ISSUER_ID}"),
        }
    }

    /// This provider with its issuer on `host`, for clients on other
    /// machines. The container publishes its port on every interface, and the
    /// provider names itself after the host a request reached it on, so
    /// discovery and tokens agree on the rewritten issuer.
    #[must_use]
    pub fn advertised_on(mut self, host: &str) -> Self {
        self.issuer = with_host(&self.issuer, host);
        self
    }

    /// The issuer URL discovered and asserted by `openidconnect`.
    #[must_use]
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Build connetto's provider configuration for this mock.
    #[must_use]
    pub fn oidc_config(&self, name: &str, redirect_url: impl Into<String>) -> OidcProviderConfig {
        OidcProviderConfig::new(
            name,
            MOCK_OAUTH_CLIENT_ID,
            self.issuer.clone(),
            redirect_url,
        )
        .with_client_secret(Some(MOCK_OAUTH_CLIENT_SECRET.to_owned()))
    }

    /// The provider's user endpoint, which answers the claims of the access
    /// token it is shown, the login form's own claims among them.
    #[must_use]
    pub fn user_url(&self) -> String {
        format!("{}/userinfo", self.issuer)
    }

    /// Build connetto's plain OAuth 2.0 configuration for this provider, which
    /// ignores the ID token the provider also returns and reads the user from
    /// `user_url` at `subject_pointer`, labelled `issuer_label`. The provider
    /// refuses an authorize request without the `openid` scope, so it is the
    /// one scope requested.
    #[must_use]
    pub fn oauth_config(
        &self,
        name: &str,
        issuer_label: &str,
        redirect_url: &str,
        user_url: String,
        subject_pointer: &str,
    ) -> OAuthProviderConfig {
        OAuthProviderConfig::new(
            name,
            MOCK_OAUTH_CLIENT_ID,
            issuer_label,
            redirect_url,
            OAuthEndpoints {
                authorize_url: format!("{}/authorize", self.issuer),
                token_url: format!("{}/token", self.issuer),
                user_url,
            },
            subject_pointer,
        )
        .with_client_secret(Some(MOCK_OAUTH_CLIENT_SECRET.to_owned()))
        .with_scopes(["openid"])
        .with_email_pointer("/email")
        .with_name_pointer("/name")
    }

    /// Environment variables consumed by `demo-server`.
    #[must_use]
    pub fn env_pairs(&self, name: &str, redirect_url: &str) -> Vec<(String, String)> {
        let prefix = env_prefix(name);
        vec![
            ("CONNETTO_OIDC_PROVIDERS".to_owned(), name.to_owned()),
            (format!("CONNETTO_OIDC_{prefix}_KIND"), "generic".to_owned()),
            (
                format!("CONNETTO_OIDC_{prefix}_ISSUER"),
                self.issuer.clone(),
            ),
            (
                format!("CONNETTO_OIDC_{prefix}_CLIENT_ID"),
                MOCK_OAUTH_CLIENT_ID.to_owned(),
            ),
            (
                format!("CONNETTO_OIDC_{prefix}_CLIENT_SECRET"),
                MOCK_OAUTH_CLIENT_SECRET.to_owned(),
            ),
            (
                format!("CONNETTO_OIDC_{prefix}_REDIRECT_URL"),
                redirect_url.to_owned(),
            ),
        ]
    }
}

fn env_prefix(name: &str) -> String {
    name.chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Run one DDL or vendor replication-management statement in its own transaction
/// (autocommit). These are statements the diesel query DSL cannot express, so
/// the raw string is the sanctioned case; a test's read-back assertions must use
/// the typed DSL instead.
///
/// # Panics
///
/// Panics when the pool cannot provide an admin connection, or when `sql` execution fails.
pub async fn exec(pool: &Pool<AsyncPgConnection>, sql: &str) {
    let mut conn = pool.get().await.expect("admin connection");
    conn.batch_execute(sql)
        .await
        .unwrap_or_else(|err| panic!("statement failed ({sql}): {err}"));
}

/// Drop the replication slot, terminating any active walsender first and
/// retrying until the slot is gone. A prior test's aborted CDC task can still
/// hold the slot for a moment, and an active slot cannot be dropped.
///
/// # Panics
///
/// Panics when an admin connection cannot be obtained, when any DDL statement fails, or when the `connetto_slot` replication slot cannot be dropped within 50 retries.
pub async fn drop_slot(pool: &Pool<AsyncPgConnection>) {
    for _ in 0..50 {
        exec(
            pool,
            &format!(
                "SELECT pg_terminate_backend(active_pid) FROM pg_replication_slots \
                 WHERE slot_name = '{SLOT}' AND active_pid IS NOT NULL"
            ),
        )
        .await;
        let mut conn = pool.get().await.expect("admin connection");
        let dropped = sql_query(format!(
            "SELECT pg_drop_replication_slot(slot_name) FROM pg_replication_slots \
             WHERE slot_name = '{SLOT}'"
        ))
        .execute(&mut *conn)
        .await;
        drop(conn);
        if dropped.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("replication slot {SLOT} could not be dropped");
}

/// Reference DDL for the server's writer tables, the exactly-once frontier
/// keyed on the writer (R75). connetto emits no DDL, so the harness owns the
/// shape and keeps it matching the default schema's writers member.
pub const WRITERS_DDL: &str = "DO $$ BEGIN \
    CREATE TYPE connetto_settle_path AS ENUM ('direct', 'restore', 'courier'); \
    EXCEPTION WHEN duplicate_object THEN NULL; END $$; \
    CREATE TABLE IF NOT EXISTS _connetto_writers \
    (writer BIGINT PRIMARY KEY GENERATED ALWAYS AS IDENTITY, \
     user_id TEXT, \
     session_id UUID, \
     device_key BYTEA UNIQUE, \
     frontier BIGINT NOT NULL DEFAULT 0, \
     head BYTEA, \
     retired_at TIMESTAMPTZ, \
     secret_hash BYTEA); \
    CREATE TABLE IF NOT EXISTS _connetto_settled \
    (writer BIGINT NOT NULL, \
     seq BIGINT NOT NULL, \
     entry_hash BYTEA NOT NULL, \
     previous_hash BYTEA NOT NULL, \
     outcome TEXT NOT NULL, \
     path connetto_settle_path NOT NULL, \
     settled_at TIMESTAMPTZ NOT NULL DEFAULT now(), \
     PRIMARY KEY (writer, seq)); \
    CREATE TABLE IF NOT EXISTS _connetto_session_writers \
    (session_id UUID NOT NULL, \
     writer BIGINT NOT NULL, \
     first_seq BIGINT NOT NULL, \
     bound_at TIMESTAMPTZ NOT NULL DEFAULT now(), \
     PRIMARY KEY (session_id, writer)); \
    CREATE TABLE IF NOT EXISTS _connetto_courier_notices \
    (id BIGSERIAL PRIMARY KEY, \
     user_id TEXT NOT NULL, \
     courier_user_id TEXT NOT NULL, \
     device_key BYTEA NOT NULL, \
     seq BIGINT NOT NULL, \
     outcome TEXT NOT NULL)";

/// Create the reference settle-path enum and writer tables if missing, as
/// admin. A restricted writer role needs `SELECT, INSERT, UPDATE, DELETE` on
/// all four tables and `USAGE` on the notices table's id sequence, granted
/// separately.
pub async fn provision_writers(pool: &Pool<AsyncPgConnection>) {
    exec(pool, WRITERS_DDL).await;
}

/// Reference DDL for the audit table every server records access changes in
/// (R105 decision 5), matching `docs/architecture/08-authorization.md` and the
/// default schema's audit member, created only where missing. It names the
/// settle-path enum, so [`WRITERS_DDL`] runs first.
pub const AUDIT_DDL: &str = connetto_server::connetto_audit_ddl!(provision, "TEXT", "UUID");

/// Create the reference audit enum and table if missing, as admin.
pub async fn provision_audit(pool: &Pool<AsyncPgConnection>) {
    exec(pool, AUDIT_DDL).await;
}

/// The bot registry tables' DDL over the default schema's `TEXT` ids (R91),
/// which every server requires, so the fixture creates them with the writer
/// and epoch tables.
pub const BOTS_DDL: &str = connetto_server::defaults::BOTS_DDL;

/// Create the bot registry tables, as admin, readable by every role a test
/// connects as.
///
/// The server loads the authorization facts behind the registry as its reader
/// role, the way it does a deployment's own tables, so a deployment grants
/// that role `SELECT` on them. A fixture creates its reader roles per test, so
/// the grant goes to `PUBLIC`, and the cap and the deployment's rules still
/// decide which rows a role sees.
pub async fn provision_bot_tables(pool: &Pool<AsyncPgConnection>) {
    for statement in BOTS_DDL.split(';') {
        if !statement.trim().is_empty() {
            exec(pool, statement).await;
        }
    }
    exec(
        pool,
        &format!(
            "GRANT SELECT ON {} TO PUBLIC",
            connetto_core::bots::REGISTRY_TABLES.join(", ")
        ),
    )
    .await;
}

/// Apply the cap document the build generates beside the schema and policies,
/// as a deployment migration would, so the fixture is held to the bot cap the
/// way a real deployment is. A fixture whose tables the server boots against
/// must carry it or the startup check refuses the boot.
///
/// # Panics
///
/// When the two documents do not generate a cap document, or the cap does not
/// apply.
pub async fn provision_cap_policies(
    pool: &Pool<AsyncPgConnection>,
    schema_sql: &str,
    policies_sql: &str,
) {
    let cap =
        connetto_translate::cap_policies::<connetto_core::bots::TextIds>(schema_sql, policies_sql)
            .unwrap_or_else(|err| panic!("the cap document generates: {err}"));
    if !cap.is_empty() {
        // The document is not idempotent, and the registry tables it caps
        // persist across the tests that share one Postgres, so a re-provision
        // would refuse the re-create. Drop the rules it (re)creates first.
        let tables = connetto_translate::schema_tables(&connetto_translate::with_registry::<
            connetto_core::bots::TextIds,
        >(schema_sql))
        .expect("the schema with the registry parses");
        for table in &tables {
            for suffix in ["open", "cap_read", "cap_insert", "cap_update", "cap_delete"] {
                exec(
                    pool,
                    &format!("DROP POLICY IF EXISTS \"{table}_connetto_{suffix}\" ON \"{table}\""),
                )
                .await;
            }
        }
        exec(pool, &cap).await;
    }
}

/// A name no two calls in one process share.
///
/// The clock alone is not enough: two fixtures provisioned inside one
/// millisecond would share a store and then disagree about what is in it.
fn uuid_like() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos()),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )
}

/// `event` re-stamped as a change of the transaction `at` names, keeping its place in that transaction.
///
/// The emulated source counts positions and transaction ids from zero, which no real read can place, so a test that reads the fixture's Postgres stamps each emulated transaction with [`Fixture::commit_now`].
#[must_use]
pub fn committed_at(event: PgChangeEvent, at: (PgLsn, PgXid)) -> PgChangeEvent {
    let (commit_lsn, xid) = at;
    let position = PgCommitPosition::new(commit_lsn, xid, event.position().ordinal());
    PgChangeEvent::new(event.into_change(), position)
}

/// The oplog table name the server binary defaults to.
pub const OPLOG_TABLE: &str = "connetto_oplog";

/// Create the reference oplog table and its enum if missing, as admin.
///
/// The server refuses to start without the table, because a reconnect log that
/// does not survive the process tells every resuming client it is already
/// current and sends it nothing (R32). Bringing up a scratch database is the
/// one job `PgOplog::ensure_schema` exists for, so this calls it rather than
/// keeping a second copy of the shape that could drift from it.
///
/// # Panics
///
/// Panics when `PgOplog::ensure_schema` fails to create or verify the oplog schema, which is a test setup failure.
pub async fn provision_oplog(pool: &Pool<AsyncPgConnection>) {
    connetto_server::PgOplog::new(
        pool.clone(),
        OPLOG_TABLE,
        connetto_server::OplogConfig::default(),
    )
    .ensure_schema()
    .await
    .expect("provisioning the oplog table");
}

/// Set up the publication, slot, and oplog table for logical replication.
///
/// The publication carries `tables`, connetto's bot registry tables, and the
/// three bookkeeping tables the server settles writes into, since the
/// deployment's publication must carry all of them and preflight refuses to
/// boot while the publication lacks one (R77 decision 11).
///
/// # Panics
///
/// When slot removal, DDL execution, or oplog provisioning fails.
pub async fn start_replication_on(pool: &Pool<AsyncPgConnection>, tables: &[&str]) {
    drop_slot(pool).await;
    exec(pool, &format!("DROP PUBLICATION IF EXISTS {PUBLICATION}")).await;
    // The enrolment base table must exist for the publication to name it,
    // created idempotently so a test that provisions it with its own typed
    // DDL beside is unaffected.
    exec(
        pool,
        "CREATE TABLE IF NOT EXISTS connetto_device_enrolments \
         (key_id BYTEA PRIMARY KEY, user_id TEXT NOT NULL, session_id UUID NOT NULL, \
          enrolled_at TIMESTAMPTZ NOT NULL, last_seen TIMESTAMPTZ NOT NULL, \
          revoked_at TIMESTAMPTZ, public_key BYTEA NOT NULL, attestation TEXT NOT NULL, \
          bot_list TEXT)",
    )
    .await;
    provision_writers(pool).await;
    exec(pool, connetto_server::epoch::POLICY_CHANGES_DDL).await;
    let mut published: Vec<&str> = tables.to_vec();
    if !published.contains(&connetto_server::epoch::POLICY_CHANGES_TABLE) {
        published.push(connetto_server::epoch::POLICY_CHANGES_TABLE);
    }
    for registry in connetto_core::bots::REGISTRY_TABLES {
        if !published.contains(registry) {
            published.push(registry);
        }
    }
    for table in connetto_translate::BOOKKEEPING_TABLES {
        if !published.contains(table) {
            published.push(table);
        }
    }
    for table in <connetto_server::defaults::ConnettoAudit as
        connetto_server::audit::ConnettoAuditSchema>::TABLES
    {
        if !published.contains(table) {
            published.push(table);
        }
    }
    for table in &published {
        exec(pool, &format!("ALTER TABLE {table} REPLICA IDENTITY FULL")).await;
    }
    provision_oplog(pool).await;
    exec(
        pool,
        &format!(
            "CREATE PUBLICATION {PUBLICATION} FOR TABLE {}",
            published.join(", ")
        ),
    )
    .await;
    exec(
        pool,
        &format!("SELECT pg_create_logical_replication_slot('{SLOT}', 'pgoutput')"),
    )
    .await;
}

static COUNTER_SCOPE: RwLock<()> = RwLock::const_new(());

/// One test's own Postgres, and the authorization service it may ask for.
///
/// Dropping the fixture stops whatever it started, so a test needs no cleanup
/// and leaves nothing behind for the next one to reset around.
pub struct Fixture {
    admin_url: String,
    admin: Pool<AsyncPgConnection>,
    /// Held to keep the database alive.
    postgres: Cluster,
    /// The admin conninfo on the mapped spare port, present on a restorable fixture only.
    spare_url: Option<String>,
    /// Started on the first ask, because most tests never ask and an unused
    /// service is a container start for nothing.
    fga: OnceCell<Authorization>,
    _shared_counter_scope: Option<RwLockReadGuard<'static, ()>>,
    _exclusive_counter_scope: Option<RwLockWriteGuard<'static, ()>>,
}

/// What keeps a fixture's Postgres alive.
enum Cluster {
    /// A container, the target of [`Fixture::shell`] inside it, dropped before the slot that admitted it.
    Container {
        container: Box<ContainerAsync<GenericImage>>,
        _slot: ContainerSlot,
    },
    /// A cluster started as plain processes, see [`native::POSTGRES_BIN_VAR`],
    /// the target of [`Fixture::shell`] with its own programs.
    Native { cluster: NativeCluster },
    /// A cluster something else started and keeps running.
    Running,
}

/// The authorization service one fixture owns, and where it listens.
struct Authorization {
    /// Never read: holding the handle is what keeps a containerised service
    /// alive. Absent for a running one.
    _container: Option<ContainerAsync<GenericImage>>,
    url: String,
}

impl Fixture {
    /// Start this test's own `Postgres` and create the writer tables.
    ///
    /// The cluster is a container, or where [`native::POSTGRES_BIN_VAR`] and
    /// [`native::POSTGRES_TEMPLATE_VAR`] are set a copy of the template
    /// started as the fixture's own. The authorization service is the running
    /// one [`stack::OPENFGA_URL_VAR`] names when it is set.
    ///
    /// # Panics
    ///
    /// Panics when the Docker daemon is unreachable, when the container host address or mapped port cannot be resolved, or when writer provisioning fails, all of which are test setup failures.
    pub async fn acquire() -> Self {
        let scope = COUNTER_SCOPE.read().await;
        Self::acquire_with(Some(scope), None, false).await
    }

    /// Start a fixture isolated from shared fixtures for process-global counter measurements.
    pub async fn acquire_exclusive() -> Self {
        let scope = COUNTER_SCOPE.write().await;
        Self::acquire_with(None, Some(scope), false).await
    }

    /// Start a fixture whose container also publishes port 5433, where a test restores a backup
    /// as a second cluster ([`Self::spare_url`]) using the tools [`Self::shell`] reaches.
    pub async fn acquire_restorable() -> Self {
        let scope = COUNTER_SCOPE.read().await;
        Self::acquire_with(Some(scope), None, true).await
    }

    /// A fixture over a Postgres cluster at `admin_url` and an authorization
    /// service at `fga_url` that something else started and keeps running.
    /// The cluster must run with `wal_level=logical`, as a container does.
    ///
    /// # Panics
    ///
    /// Panics when the cluster does not answer or writer provisioning fails, both setup failures.
    pub async fn on_cluster(admin_url: &str, fga_url: &str) -> Self {
        let scope = COUNTER_SCOPE.read().await;
        let fga = OnceCell::new_with(Some(Authorization {
            _container: None,
            url: fga_url.to_owned(),
        }));
        Self::provisioned(
            admin_url.to_owned(),
            Cluster::Running,
            None,
            fga,
            Some(scope),
            None,
        )
        .await
    }

    async fn acquire_with(
        shared_counter_scope: Option<RwLockReadGuard<'static, ()>>,
        exclusive_counter_scope: Option<RwLockWriteGuard<'static, ()>>,
        restorable: bool,
    ) -> Self {
        if let Some(directives) = std::env::var("CONNETTO_TEST_LOG")
            .ok()
            .filter(|directives| !directives.is_empty())
        {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::new(directives))
                .with_writer(std::io::stderr)
                .try_init();
        }
        if let Some(programs) = native::NativePrograms::from_lookup(|name| std::env::var_os(name)) {
            assert!(
                !restorable,
                "a restorable fixture needs the container's spare cluster and shell"
            );
            return Self::on_native(&programs, shared_counter_scope, exclusive_counter_scope).await;
        }
        let slot = container_slot().await.expect("a container slot");
        sweep_abandoned_containers();
        let mut image = GenericImage::new(POSTGRES_IMAGE, POSTGRES_TAG)
            .with_exposed_port(POSTGRES_PORT.tcp())
            .with_wait_for(WaitFor::message_on_stderr(POSTGRES_READY));
        if restorable {
            image = image.with_exposed_port(SPARE_PORT.tcp());
        }
        let request = image
            .with_env_var("POSTGRES_PASSWORD", "postgres")
            .with_cmd(["-c", "wal_level=logical", "-c", "fsync=off"])
            .with_labels(container_labels("postgres"))
            .with_startup_timeout(STARTUP_TIMEOUT);
        let postgres = start_logged(request, "postgres").await;
        let host = postgres.get_host().await.expect("the docker host");
        let port = postgres
            .get_host_port_ipv4(POSTGRES_PORT.tcp())
            .await
            .expect("the mapped postgres port");
        let spare_url = if restorable {
            let spare = postgres
                .get_host_port_ipv4(SPARE_PORT.tcp())
                .await
                .expect("the mapped spare port");
            Some(format!(
                "postgres://postgres:postgres@{host}:{spare}/postgres"
            ))
        } else {
            None
        };
        let admin_url = format!("postgres://postgres:postgres@{host}:{port}/postgres");
        Self::provisioned(
            admin_url,
            Cluster::Container {
                container: Box::new(postgres),
                _slot: slot,
            },
            spare_url,
            OnceCell::new(),
            shared_counter_scope,
            exclusive_counter_scope,
        )
        .await
    }

    /// A fixture on a cluster of its own copied from `programs`' template.
    pub(crate) async fn on_native(
        programs: &native::NativePrograms,
        shared_counter_scope: Option<RwLockReadGuard<'static, ()>>,
        exclusive_counter_scope: Option<RwLockWriteGuard<'static, ()>>,
    ) -> Self {
        let cluster = NativeCluster::start(&programs.bin, &programs.template).await;
        Self::provisioned(
            cluster.admin_url(),
            Cluster::Native { cluster },
            None,
            OnceCell::new(),
            shared_counter_scope,
            exclusive_counter_scope,
        )
        .await
    }

    /// This fixture once its cluster at `admin_url` answers, with the writer
    /// and epoch tables created.
    async fn provisioned(
        admin_url: String,
        postgres: Cluster,
        spare_url: Option<String>,
        fga: OnceCell<Authorization>,
        shared_counter_scope: Option<RwLockReadGuard<'static, ()>>,
        exclusive_counter_scope: Option<RwLockWriteGuard<'static, ()>>,
    ) -> Self {
        let admin = pool_when_ready(&admin_url).await;
        provision_writers(&admin).await;
        provision_audit(&admin).await;
        provision_bot_tables(&admin).await;
        exec(&admin, connetto_server::epoch::EPOCH_DDL).await;
        exec(&admin, connetto_server::epoch::POLICY_CHANGES_DDL).await;
        Self {
            admin_url,
            admin,
            postgres,
            spare_url,
            fga,
            _shared_counter_scope: shared_counter_scope,
            _exclusive_counter_scope: exclusive_counter_scope,
        }
    }

    /// Run a `bash` script against the fixture's own cluster and return its
    /// standard output, inside the container as the `postgres` user, or for a
    /// native cluster with the programs beside its `pg_ctl` and `PGHOST`,
    /// `PGPORT` and `PGUSER` naming it. `DUMP_DIR` names a directory only this
    /// cluster uses, `/tmp` inside the container.
    ///
    /// # Panics
    ///
    /// Panics when the fixture runs over a cluster it did not start, when the
    /// script cannot start, or when it exits nonzero, printing the script's
    /// standard error.
    pub async fn shell(&self, script: &str) -> String {
        let (code, stdout, stderr) = match &self.postgres {
            Cluster::Container {
                container: postgres,
                ..
            } => {
                let exported = format!("export DUMP_DIR=/tmp\n{script}");
                let mut run = postgres
                    .exec(
                        ExecCommand::new([
                            "gosu", "postgres", "bash", "-euo", "pipefail", "-c", &exported,
                        ])
                        .with_cmd_ready_condition(CmdWaitFor::exit()),
                    )
                    .await
                    .unwrap_or_else(|err| panic!("starting `{script}` in the container: {err}"));
                let stdout = run.stdout_to_vec().await.expect("read the script's stdout");
                let stderr = run.stderr_to_vec().await.expect("read the script's stderr");
                let code = run.exit_code().await.expect("read the script's exit code");
                (code, stdout, stderr)
            }
            Cluster::Native { cluster } => {
                let output =
                    cluster.shell(script).output().await.unwrap_or_else(|err| {
                        panic!("starting `{script}` beside the cluster: {err}")
                    });
                (
                    output.status.code().map(i64::from),
                    output.stdout,
                    output.stderr,
                )
            }
            Cluster::Running => panic!("a shell needs a cluster the fixture started"),
        };
        assert_eq!(
            code,
            Some(0),
            "`{script}` failed on the fixture's cluster: {}",
            String::from_utf8_lossy(&stderr)
        );
        String::from_utf8(stdout).expect("the script printed UTF-8")
    }

    /// Take the deployment's backup, the globals and a custom dump of the
    /// whole database, while the server runs.
    ///
    /// # Panics
    ///
    /// As [`Self::shell`].
    pub async fn dump_backup(&self) -> String {
        self.shell(DUMP).await
    }

    /// Restore the backup [`Self::dump_backup`] took over the cluster it came
    /// from, dropping the slot first and recreating it with the publication
    /// checked, as an operator restores same-cluster.
    ///
    /// # Panics
    ///
    /// As [`Self::shell`].
    pub async fn restore_same_cluster(&self) {
        self.shell(&format!(
            "psql -d postgres -q -c \"SELECT pg_drop_replication_slot('{SLOT}')\""
        ))
        .await;
        self.shell(RESTORE_INTO_SAME).await;
        self
            .shell(&format!(
                "psql -d postgres -q -c \"SELECT pg_create_logical_replication_slot('{SLOT}', 'pgoutput')\" \
                 -c \"SELECT 1 FROM pg_publication WHERE pubname = '{PUBLICATION}'\""
            ))
            .await;
    }

    /// The admin conninfo of the second cluster a restorable fixture's test starts on port 5433.
    ///
    /// # Panics
    ///
    /// Panics on a fixture not acquired through [`Self::acquire_restorable`].
    #[must_use]
    pub fn spare_url(&self) -> &str {
        self.spare_url
            .as_deref()
            .expect("only a restorable fixture publishes the spare port")
    }

    /// The admin pool. It bypasses RLS, so read-backs through it see every row.
    #[must_use]
    pub fn admin(&self) -> &Pool<AsyncPgConnection> {
        &self.admin
    }

    /// The admin conninfo.
    #[must_use]
    pub fn admin_url(&self) -> &str {
        &self.admin_url
    }

    /// Run one fixture DDL statement as admin.
    pub async fn exec(&self, sql: &str) {
        exec(&self.admin, sql).await;
    }

    /// The position past everything committed so far, in the integer space a
    /// live cursor carries, so a frame caused by an earlier change sits at or
    /// below it and one caused by a later change above it.
    ///
    /// # Panics
    ///
    /// Panics when no admin connection is available or the read fails.
    pub async fn committed_position(&self) -> u64 {
        // Raw because `pg_lsn` has no diesel type, as in the server's `slot.rs`.
        #[derive(diesel::QueryableByName)]
        struct Position {
            #[diesel(sql_type = diesel::sql_types::BigInt)]
            position: i64,
        }
        let mut conn = self.admin.get().await.expect("admin connection");
        let row: Position = sql_query(
            "SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), '0/0'::pg_lsn)::bigint AS position",
        )
        .get_result(&mut *conn)
        .await
        .expect("read the committed position");
        u64::try_from(row.position).expect("a WAL position is never negative")
    }

    /// A transaction the database committed just now, and a commit position no later than its commit record.
    ///
    /// A read of this database taken before the call sees neither and orders before the position, and one taken after sees the transaction.
    ///
    /// # Panics
    ///
    /// Panics when no admin connection is available or a read fails.
    pub async fn commit_now(&self) -> (PgLsn, PgXid) {
        #[derive(diesel::QueryableByName)]
        struct Number {
            #[diesel(sql_type = diesel::sql_types::BigInt)]
            number: i64,
        }
        let mut conn = self.admin.get().await.expect("admin connection");
        let before: Number = sql_query(
            "SELECT pg_wal_lsn_diff(pg_current_wal_insert_lsn(), '0/0'::pg_lsn)::bigint AS number",
        )
        .get_result(&mut *conn)
        .await
        .expect("read the insert position");
        // Outside a transaction block, so the id is assigned and committed by this statement.
        let xid: Number = sql_query("SELECT (txid_current() % 4294967296)::bigint AS number")
            .get_result(&mut *conn)
            .await
            .expect("commit a transaction");
        (
            PgLsn(u64::try_from(before.number).expect("a WAL position is never negative")),
            PgXid(u32::try_from(xid.number).expect("the remainder fits 32 bits")),
        )
    }

    /// Run a batch of fixture DDL statements as admin, in order.
    pub async fn setup(&self, statements: &[&str]) {
        for statement in statements {
            exec(&self.admin, statement).await;
        }
    }

    /// Apply a deployment's roles document as admin, skipping a `CREATE
    /// ROLE` whose role the cluster already holds.
    ///
    /// A role is cluster-wide while each fixture holds one database, so a
    /// second provision on one cluster meets the roles the first created.
    ///
    /// # Panics
    ///
    /// Panics when the document does not parse, when the admin connection is
    /// unavailable, or when a statement fails.
    pub async fn setup_roles(&self, roles: &str) {
        use diesel::{ExpressionMethods as _, QueryDsl as _};
        let statements = sqlparser::parser::Parser::parse_sql(&PostgreSqlDialect {}, roles)
            .expect("the roles document parses");
        let mut conn = self.admin.get().await.expect("admin connection");
        for statement in statements {
            if let sqlparser::ast::Statement::CreateRole(create) = &statement {
                let mut held = false;
                for name in &create.names {
                    let Some(ident) = name.0.last().and_then(|part| part.as_ident()) else {
                        panic!("role name {name} is no identifier");
                    };
                    let stored = sql_traits::utils::identifier_resolution::stored_ident_name(ident)
                        .into_owned();
                    held |= diesel::select(diesel::dsl::exists(
                        pg_roles::table.filter(pg_roles::rolname.eq(stored)),
                    ))
                    .get_result::<bool>(&mut *conn)
                    .await
                    .expect("read the cluster's roles");
                }
                if held {
                    continue;
                }
            }
            conn.batch_execute(&statement.to_string())
                .await
                .unwrap_or_else(|err| panic!("apply {statement}: {err}"));
        }
    }

    /// Create the database auth store's tables in the reference shape
    /// (`11-authentication.md`), for a server run with `CONNETTO_AUTH=database`.
    pub async fn provision_auth_tables(&self) {
        self.provision_auth_tables_over("TEXT").await;
    }

    /// Create the auth tables in the reference shape with `user_id` of the
    /// Postgres type `user_id_type`, for a schema whose `Id` maps to it.
    pub async fn provision_auth_tables_over(&self, user_id_type: &str) {
        let sessions = format!(
            "CREATE TABLE connetto_sessions (\
             session_id UUID PRIMARY KEY, user_id {user_id_type} NOT NULL, \
             current_refresh_hash BYTEA NOT NULL, idle_deadline TIMESTAMPTZ NOT NULL, \
             absolute_deadline TIMESTAMPTZ NOT NULL, revoked BOOLEAN NOT NULL DEFAULT FALSE, \
             created_at TIMESTAMPTZ NOT NULL, refreshed_at TIMESTAMPTZ, \
             provider TEXT NOT NULL, issuer TEXT NOT NULL)"
        );
        self.setup(&[
            sessions.as_str(),
            "CREATE TABLE connetto_provider_tokens (\
             session_id UUID PRIMARY KEY REFERENCES connetto_sessions (session_id) ON DELETE CASCADE, \
             issuer TEXT NOT NULL, access_token TEXT NOT NULL, refresh_token TEXT, \
             expires_at TIMESTAMPTZ)",
        ])
        .await;
    }

    /// Create the auth tables and build the database auth store over them in
    /// the default schema, enforcing `lifetimes` and resolving identity to a
    /// deterministic UUID v5 string over `(issuer, subject)`.
    pub async fn auth_store(
        &self,
        lifetimes: RefreshLifetimes,
    ) -> Arc<DbAuthStore<ConnettoDefaults>> {
        self.auth_store_with(lifetimes, Arc::new(DefaultAuthHooks))
            .await
    }

    /// [`auth_store`](Self::auth_store) running `hooks` at each auth event.
    pub async fn auth_store_with(
        &self,
        lifetimes: RefreshLifetimes,
        hooks: Arc<dyn AuthHooks<ConnettoDefaults>>,
    ) -> Arc<DbAuthStore<ConnettoDefaults>> {
        self.provision_auth_tables().await;
        Arc::new(DbAuthStore::new(self.admin.clone(), lifetimes, hooks))
    }

    /// Create the auth and enrolment tables and an auth service over them
    /// running `hooks`, the service a device enrolment's transactions join.
    ///
    /// # Panics
    ///
    /// When a table cannot be created or the token keypair cannot be
    /// generated.
    pub async fn enrolment_auth(
        &self,
        hooks: Arc<dyn AuthHooks<ConnettoDefaults>>,
    ) -> Arc<AuthService<ConnettoDefaults>> {
        let config = AuthConfig::default();
        let store = self
            .auth_store_with(config.refresh_lifetimes(), hooks)
            .await;
        stack::provision_enrolment_tables(self).await;
        Arc::new(AuthService::new(
            Arc::new(TokenAuthority::generate(&config).expect("generate the token keypair")),
            store,
            Arc::new(RequestGuard::default()),
        ))
    }

    /// Record `session` as a live session of `user`, the session a device
    /// enrolling during it names, without a sign-in.
    pub async fn live_session(&self, user: &str, session: connetto_core::SessionId) {
        self.exec(&format!(
            "INSERT INTO connetto_sessions (session_id, user_id, current_refresh_hash, \
             idle_deadline, absolute_deadline, created_at, provider, issuer) \
             VALUES ('{session}', '{user}', '\\x00', now() + interval '1 day', \
             now() + interval '30 days', now(), 'test', 'https://issuer.example')",
            session = session.as_uuid(),
            user = user.replace('\'', "''"),
        ))
        .await;
    }

    /// Fail every later statement of the auth store, the way a database
    /// outage does, by moving its sessions table out of reach.
    pub async fn break_auth_store(&self) {
        self.exec("ALTER TABLE connetto_sessions RENAME TO connetto_sessions_unreachable")
            .await;
    }

    /// Put each published table in full previous-image mode, then create the publication, slot and oplog table.
    pub async fn start_replication(&self, tables: &[&str]) {
        start_replication_on(&self.admin, tables).await;
    }

    /// Where this fixture's authorization service listens, starting it if this
    /// is the first ask.
    pub async fn fga_url(&self) -> &str {
        &self.authorization().await.url
    }

    /// Open a channel to this fixture's authorization service and create a
    /// store of its own.
    ///
    /// A fresh store per call, so two calls in one test cannot see each other's
    /// rules or facts.
    ///
    /// # Panics
    ///
    /// Panics when the authorization service endpoint URL is malformed, when the gRPC channel cannot connect to the service, or when the store creation request fails, all of which are test setup failures.
    pub async fn fga_store(&self) -> (Channel, String) {
        let endpoint = self.fga_url().await.to_owned();
        let channel = Channel::from_shared(endpoint.clone())
            .expect("a service endpoint")
            .connect()
            .await
            .unwrap_or_else(|err| {
                panic!("connecting to the authorization service at {endpoint}: {err}")
            });
        let store = OpenFgaServiceClient::new(channel.clone())
            .create_store(CreateStoreRequest {
                name: format!("connetto-harness-{}", uuid_like()),
            })
            .await
            .expect("create a store")
            .into_inner()
            .id;
        (channel, store)
    }

    /// This fixture's authorization service, started on the first ask.
    ///
    /// Readiness is its own `/healthz`, which answers `SERVING` only once it
    /// serves. The log line naming the gRPC port is printed a moment before
    /// that port accepts anything, so it would race.
    async fn authorization(&self) -> &Authorization {
        self.fga
            .get_or_init(|| async {
                if let Ok(url) = std::env::var(stack::OPENFGA_URL_VAR) {
                    return Authorization {
                        _container: None,
                        url,
                    };
                }
                let request = GenericImage::new(FGA_IMAGE, FGA_TAG)
                    .with_exposed_port(FGA_GRPC_PORT.tcp())
                    .with_exposed_port(FGA_HTTP_PORT.tcp())
                    .with_wait_for(http_ready("/healthz", FGA_HTTP_PORT))
                    .with_cmd(["run"])
                    .with_labels(container_labels("openfga"))
                    .with_startup_timeout(STARTUP_TIMEOUT);
                let container = start_logged(request, "authorization service").await;
                let host = container.get_host().await.expect("the docker host");
                let port = container
                    .get_host_port_ipv4(FGA_GRPC_PORT.tcp())
                    .await
                    .expect("the mapped grpc port");
                Authorization {
                    _container: Some(container),
                    url: format!("http://{host}:{port}"),
                }
            })
            .await
    }
}

/// The read and write authorization policy, chosen per test. A single concrete
/// type keeps the served-session and CDC-ingest futures `Send`; the async-trait
/// methods do not otherwise guarantee it for a generic parameter. Mirrors the
/// server binary's `ServerAuth`.
pub enum HarnessAuth {
    /// Authorize the callers a fixture wrote down, and nobody else (R9).
    Roster(RosterAuth),
    /// Authorize through Postgres Row-Level Security.
    Rls(Box<RlsAuth>),
    /// Authorize the way the shipped binary does: from the changed row where
    /// the schema decides, and an `OpenFGA` server for the rest.
    Fga(Box<HarnessFga>, Arc<dyn StoreUpkeep>),
    /// The shipped policy, with the service taken away and given back on a
    /// flag.
    ///
    /// A stand-in for pulling the container out, and faithful in the one way
    /// that matters: while the flag is down it returns `OpenFgaError::Transport`,
    /// which is exactly what an unreachable server produces, and which the
    /// trait documents as failure to reach an answer rather than an answer of
    /// denied. What is proven through it is connetto's response, not the
    /// service's failure mode.
    Reachable(Arc<AtomicBool>, Box<HarnessFga>, Arc<dyn StoreUpkeep>),
}

/// The executor the server binary builds, as the harness holds it.
pub type HarnessFga = FgaAuth<String, String, Counted<Channel>>;

/// Whatever the chosen policy could not answer.
///
/// One enum rather than a shared error type, because the two implementations
/// fail for unrelated reasons and flattening them would make a caller read a
/// Postgres failure as a service outage.
#[derive(Debug, thiserror::Error)]
pub enum HarnessAuthError {
    /// Row-level security could not answer.
    #[error(transparent)]
    Rls(#[from] RlsAuthError),
    /// The authorization service could not be reached, or refused.
    #[error(transparent)]
    Fga(#[from] OpenFgaError),
}

impl connetto_server::FailedAuthorization for HarnessAuthError {
    fn clears_by_itself(&self) -> bool {
        match self {
            Self::Rls(err) => err.clears_by_itself(),
            Self::Fga(err) => err.clears_by_itself(),
        }
    }
}

impl HarnessAuth {
    /// The stand-in policy: it grants the callers the fixture named.
    #[must_use]
    pub const fn roster(auth: RosterAuth) -> Self {
        Self::Roster(auth)
    }

    /// The RLS policy: reads and writes run under Postgres Row-Level Security.
    #[must_use]
    pub fn rls(auth: RlsAuth) -> Self {
        Self::Rls(Box::new(auth))
    }

    /// The shipped policy: the changed row, then the authorization service.
    #[must_use]
    pub fn fga(auth: HarnessFga, upkeep: Arc<dyn StoreUpkeep>) -> Self {
        Self::Fga(Box::new(auth), upkeep)
    }

    /// The shipped policy behind a flag a test lowers to stage an outage.
    #[must_use]
    pub fn reachable(
        reachable: Arc<AtomicBool>,
        auth: HarnessFga,
        upkeep: Arc<dyn StoreUpkeep>,
    ) -> Self {
        Self::Reachable(reachable, Box::new(auth), upkeep)
    }

    /// The authorization store upkeep, if this policy carries one.
    fn upkeep(&self) -> Option<Arc<dyn StoreUpkeep>> {
        match self {
            Self::Fga(_, upkeep) | Self::Reachable(_, _, upkeep) => Some(Arc::clone(upkeep)),
            Self::Roster(_) | Self::Rls(_) => None,
        }
    }
}

impl VisibilityPolicy for HarnessAuth {
    type Watcher = std::sync::Arc<Principal>;
    type Error = HarnessAuthError;
    type Backend = Postgres;

    async fn may_see<R>(
        &self,
        row: &R,
        watchers: &[Self::Watcher],
        verdicts: &mut [Verdict],
    ) -> Result<(), HarnessAuthError>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        match self {
            Self::Roster(auth) => auth
                .may_see(row, watchers, verdicts)
                .await
                .map_err(|e| match e {}),
            Self::Rls(auth) => Ok(auth.may_see(row, watchers, verdicts).await?),
            Self::Fga(auth, _) => Ok(auth.may_see(row, watchers, verdicts).await?),
            Self::Reachable(up, auth, _) => {
                // Spelled out because diesel's blanket `load` shadows the atomic's.
                if AtomicBool::load(up, std::sync::atomic::Ordering::Acquire) {
                    Ok(auth.may_see(row, watchers, verdicts).await?)
                } else {
                    Err(unreachable_service())
                }
            }
        }
    }

    async fn may_write<R>(
        &self,
        write: RowWrite<'_, R>,
        watcher: &Self::Watcher,
    ) -> Result<Verdict, HarnessAuthError>
    where
        R: RowView<Backend = Postgres> + Sync + ?Sized,
    {
        match self {
            Self::Roster(auth) => auth.may_write(write, watcher).await.map_err(|e| match e {}),
            Self::Rls(auth) => Ok(auth.may_write(write, watcher).await?),
            Self::Fga(auth, _) => Ok(auth.may_write(write, watcher).await?),
            Self::Reachable(up, auth, _) => {
                // Spelled out because diesel's blanket `load` shadows the atomic's.
                if AtomicBool::load(up, std::sync::atomic::Ordering::Acquire) {
                    Ok(auth.may_write(write, watcher).await?)
                } else {
                    Err(unreachable_service())
                }
            }
        }
    }
}

/// The failure an unreachable authorization service produces, spelled the way
/// the real client spells it so a caller cannot tell the stand-in apart.
fn unreachable_service() -> HarnessAuthError {
    HarnessAuthError::Fga(OpenFgaError::Transport {
        attempts: 3,
        message: "the authorization service is unreachable".to_owned(),
    })
}

/// Error produced by a boxed content-ticket signer.
#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct BoxSignerError(String);

/// Object-safe shim for [`ContentTicketSigner`] implementations, allowing
/// type erasure inside [`BoxSigner`].
trait SignerInner: Send + Sync {
    fn mint_boxed<'a>(
        &'a self,
        caller: &'a connetto_core::auth::ContentCaller,
        file_id: [u8; 32],
        verb: ContentVerb,
        carry: Option<&'a connetto_core::auth::ContentCarry>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<String, BoxSignerError>> + Send + 'a>>;
}

struct ErasedWrapper<S>(S);

impl<S> SignerInner for ErasedWrapper<S>
where
    S: ContentTicketSigner + Send + Sync,
{
    fn mint_boxed<'a>(
        &'a self,
        caller: &'a connetto_core::auth::ContentCaller,
        file_id: [u8; 32],
        verb: ContentVerb,
        carry: Option<&'a connetto_core::auth::ContentCarry>,
    ) -> std::pin::Pin<Box<dyn Future<Output = Result<String, BoxSignerError>> + Send + 'a>> {
        Box::pin(async move {
            self.0
                .mint(caller, file_id, verb, carry)
                .await
                .map_err(|e| BoxSignerError(format!("{e}")))
        })
    }
}

/// A type-erased content-ticket signer backed by an `Arc`-shared inner
/// implementation.
///
/// This is the concrete [`ContentTicketSigner`] the harness server holds. Tests
/// supply any signer they need via [`ServerConfig::with_content_signer`]; the
/// harness default delegates to [`NoSigner`], which always fails gracefully.
pub struct BoxSigner(Arc<dyn SignerInner>);

impl BoxSigner {
    fn noop() -> Self {
        Self(Arc::new(ErasedWrapper(NoSigner)))
    }

    fn wrap<S>(signer: S) -> Self
    where
        S: ContentTicketSigner + Send + Sync + 'static,
    {
        Self(Arc::new(ErasedWrapper(signer)))
    }
}

impl ContentTicketSigner for BoxSigner {
    type Error = BoxSignerError;

    fn mint(
        &self,
        caller: &connetto_core::auth::ContentCaller,
        file_id: [u8; 32],
        verb: ContentVerb,
        carry: Option<&connetto_core::auth::ContentCarry>,
    ) -> impl Future<Output = Result<String, Self::Error>> + MaybeSend {
        let inner = Arc::clone(&self.0);
        let caller = caller.clone();
        let carry = carry.cloned();
        async move {
            inner
                .mint_boxed(&caller, file_id, verb, carry.as_ref())
                .await
        }
    }
}

/// The concrete manager type the harness serves: real snapshot, the harness auth
/// policy, and the async re-execution connector.
type HarnessManager = SessionManager<
    PgSnapshotSource,
    HarnessAuth,
    ConnettoDefaults,
    PgReadConnector,
    InMemoryOplog,
    String,
    String,
    BoxSigner,
>;

/// How to wire a harness server.
pub struct ServerConfig {
    /// The catalog DDL the write target, snapshot source, and CDC catalog read
    /// as given. Only the materializer reads the policies beside it.
    pg_ddl: String,
    /// The row policies beside `pg_ddl` in the materializer's catalog, so the
    /// engine folds the read rule the shipped server folds.
    policies: Option<String>,
    /// Which tables accept client mutations, and their version columns.
    writable: RuntimeWritableCatalog,
    /// The admin conninfo the CDC stream connects with. It needs `REPLICATION`.
    admin_url: String,
    /// Per-session server configuration.
    session: SessionConfig,
    /// The counters the server meters and tallies against. Supply one built
    /// from tight thresholds to trip a limit or a ban inside a test.
    guard: Arc<RequestGuard<String>>,
    /// The rls2fga translator the materializer's engine uses to classify a
    /// membership subquery at registration. `None` for a fixture with no
    /// membership term.
    translator: Option<Translator>,
    /// The caller mapping reverse translation rewrites the client's local caller
    /// function with. `None` when no policy names the caller.
    caller: Option<CallerMappings>,
    /// Tables to set up for logical replication before CDC starts. When
    /// non-empty, `spawn_server` calls `start_replication` using the admin URL
    /// so the slot and publication exist before the ingest loop connects.
    replication_tables: Vec<String>,
    /// The signer the session loop calls when a client requests a content ticket.
    signer: BoxSigner,
    /// How often the drift guard re-reads every table's live shape.
    drift_reconciliation: Duration,
    /// The role each kind of caller acts as on the write target, for a
    /// deployment whose roles document grants its tables to the kind roles.
    /// `None` writes as the write pool's own role.
    kind_roles: Option<connetto_core::KindRoles>,
}

impl ServerConfig {
    /// Build a config from the two values every site must supply.
    #[must_use]
    pub fn new(pg_ddl: impl Into<String>, admin_url: impl Into<String>) -> Self {
        Self {
            pg_ddl: pg_ddl.into(),
            policies: None,
            admin_url: admin_url.into(),
            writable: RuntimeWritableCatalog::default(),
            session: SessionConfig::default(),
            guard: Arc::new(RequestGuard::default()),
            translator: None,
            caller: None,
            replication_tables: Vec::new(),
            signer: BoxSigner::noop(),
            drift_reconciliation: Duration::from_secs(60),
            kind_roles: None,
        }
    }

    /// The row policies beside the catalog DDL, which only the materializer reads.
    #[must_use]
    pub fn with_policies(mut self, policies: impl Into<String>) -> Self {
        self.policies = Some(policies.into());
        self
    }

    /// Which tables accept client mutations, and their version columns.
    #[must_use]
    pub fn with_writable(mut self, writable: RuntimeWritableCatalog) -> Self {
        self.writable = writable;
        self
    }

    /// Per-session server configuration.
    #[must_use]
    pub fn with_session(mut self, session: SessionConfig) -> Self {
        self.session = session;
        self
    }

    /// The counters the server meters and tallies against.
    #[must_use]
    pub fn with_guard(mut self, guard: Arc<RequestGuard<String>>) -> Self {
        self.guard = guard;
        self
    }

    /// Hand the materializer's engine the rls2fga translator, and the caller
    /// mapping reverse translation rewrites the client's local caller function
    /// with.
    #[must_use]
    pub fn with_translation(
        mut self,
        translator: Translator,
        caller: Option<CallerMappings>,
    ) -> Self {
        self.translator = Some(translator);
        self.caller = caller;
        self
    }

    /// Set up logical replication for these tables before CDC starts.
    #[must_use]
    pub fn with_replication(mut self, tables: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.replication_tables = tables.into_iter().map(Into::into).collect();
        self
    }

    /// How often the drift guard re-reads every table's live shape, so a test
    /// can see a change no row has carried yet without waiting a minute.
    #[must_use]
    pub fn with_drift_reconciliation(mut self, every: Duration) -> Self {
        self.drift_reconciliation = every;
        self
    }

    /// The signer the session loop calls when a client requests a content ticket.
    ///
    /// Supply any type that implements [`ContentTicketSigner`]. The harness
    /// default is a no-op signer that always fails gracefully, so tests that do
    /// not need signed URLs need not call this.
    #[must_use]
    pub fn with_content_signer<S>(mut self, signer: S) -> Self
    where
        S: ContentTicketSigner + Send + Sync + 'static,
    {
        self.signer = BoxSigner::wrap(signer);
        self
    }

    /// Switch every caller's write and content-ticket check to the role
    /// `kind_roles` names for the caller's kind, as the server builder does
    /// for a deployment with kind roles.
    #[must_use]
    pub fn with_kind_roles(mut self, kind_roles: connetto_core::KindRoles) -> Self {
        self.kind_roles = Some(kind_roles);
        self
    }
}

/// A running harness server: a [`SessionManager`] wired to the full production
/// paths, with a background CDC ingest task. Dropping it aborts the ingest task,
/// which closes the replication connection so the next test can drop the slot.
pub struct Server {
    manager: Arc<HarnessManager>,
    ingest: JoinHandle<()>,
    /// How many times the change feed had to be reconnected.
    restarts: Arc<AtomicU64>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.ingest.abort();
    }
}

impl Server {
    /// The underlying manager, for the few tests that drive it directly.
    #[must_use]
    pub fn manager(&self) -> &Arc<HarnessManager> {
        &self.manager
    }

    /// How many times the change feed failed and had to be reconnected, which a healthy stream never does.
    #[must_use]
    pub fn ingest_restarts(&self) -> u64 {
        AtomicU64::load(&self.restarts, std::sync::atomic::Ordering::Relaxed)
    }

    /// Ask Postgres row-level security about every current row alongside the
    /// executor that delivers, so the suites can assert the two never disagree.
    ///
    /// # Panics
    ///
    /// When one is already installed, which would compare events either side of
    /// the swap against two different executors.
    pub fn install_second_opinion(&self, second: Arc<RlsAuth>) {
        assert!(
            self.manager.install_second_opinion(second).is_ok(),
            "a second opinion is already installed on this server"
        );
    }

    /// Connect a new in-process client over a loopback transport. The server
    /// side is served on a spawned task, so the returned [`Client`] talks to a
    /// live session. The session ends when the client is dropped.
    #[must_use]
    pub fn connect(&self) -> Client {
        let (server_transport, client) = loopback();
        let session = Arc::clone(&self.manager);
        tokio::spawn(async move {
            let _ = session.serve(server_transport).await;
        });
        Client::new(client)
    }

    /// Connect a new in-process session and hand back the bare client end, for
    /// the tests that drive a real `ConnettoConnection` from `connetto-client`
    /// rather than the frame-level [`Client`] above.
    ///
    /// A claim about what a device still holds has to be read off a replica the
    /// real client maintains, because clearing on a resync notice is the
    /// client's own step.
    #[must_use]
    pub fn attach(&self) -> LoopbackTransport {
        let (server_transport, client) = loopback();
        let session = Arc::clone(&self.manager);
        tokio::spawn(async move {
            let _ = session.serve(server_transport).await;
        });
        client
    }
}

/// The default deployment's complete server catalog.
#[must_use]
pub fn engine_ddl(pg_ddl: &str) -> String {
    connetto_server::schema::engine_ddl::<ConnettoDefaults>(pg_ddl, true)
}

/// Wire a harness server: build the materializer, write target, and re-execution
/// connector, then spawn the CDC ingest loop.
///
/// `write_pool` backs the write target (use a non-superuser RLS role so RLS is
/// not bypassed). `connector_pool` backs aggregate re-execution (the server
/// binary uses the primary pool here). The snapshot source and auth policy are
/// built by the caller from whichever pool the test wants under RLS.
///
/// When `config` carries replication tables, this function calls
/// [`start_replication`](Fixture::start_replication) over the admin URL before
/// starting CDC, so the ordering cannot be forgotten.
///
/// # Panics
///
/// Panics when the admin pool cannot be built, when replication setup fails, or when the materializer, write target, or withdrawal snapshot source cannot be constructed from `pg_ddl`.
pub async fn spawn_server(
    config: ServerConfig,
    snapshot: PgSnapshotSource,
    auth: HarnessAuth,
    write_pool: Pool<AsyncPgConnection>,
    connector_pool: Pool<AsyncPgConnection>,
) -> Server {
    let ServerConfig {
        pg_ddl,
        policies,
        writable,
        admin_url,
        session,
        guard,
        translator,
        caller,
        replication_tables,
        signer,
        drift_reconciliation,
        kind_roles,
    } = config;
    if !replication_tables.is_empty() {
        let admin_pool = pool_for(&admin_url).await;
        let table_refs: Vec<&str> = replication_tables.iter().map(String::as_str).collect();
        Box::pin(start_replication_on(&admin_pool, &table_refs)).await;
    }
    // The materializer alone reads the policies beside the engine catalog, because a folded read rule reads the policy text the engine holds.
    let upkeep = auth.upkeep();
    let engine_connector = PgReadConnector::with_session_setup(connector_pool.clone());
    let base_ddl = engine_ddl(&pg_ddl);
    let materializer_ddl = match policies {
        Some(policies) => std::borrow::Cow::Owned(format!("{base_ddl}\n{policies}")),
        None => std::borrow::Cow::Borrowed(&base_ddl),
    };
    let mut materializer_builder = Materializer::builder(&materializer_ddl)
        .with_audit_schema::<connetto_server::defaults::ConnettoAudit>()
        .with_write_catalog(writable)
        .with_read_connector(engine_connector);
    if let Some(translator) = translator {
        materializer_builder = materializer_builder.with_translator(translator);
    }
    if let Some(caller) = caller {
        materializer_builder = materializer_builder.with_caller(caller);
    }
    let materializer = materializer_builder.build().expect("build materializer");
    let write =
        pg_write_target::<ConnettoDefaults>(write_pool, &base_ddl).expect("build write target");
    let write = match kind_roles {
        Some(kind_roles) => write.with_kind_roles(kind_roles),
        None => write,
    };
    let withdrawal_pool = connector_pool.clone();
    let connector = PgReadConnector::with_session_setup(connector_pool);
    // The harness is test-only, so the stand-in authority reads the subject out of the grant string.
    let authority: Arc<dyn connetto_core::traits::HandshakeAuthority> =
        Arc::new(connetto_core::test_support::TestGrantChecker);
    // Move-out withdrawals read on the admin pool, keys only (R27 decision 6),
    // against the same catalog the materializer classifies.
    let withdrawals =
        PgSnapshotSource::from_ddl(withdrawal_pool, &base_ddl).expect("build withdrawal source");
    let mut manager_builder =
        ManagerBuilder::new(materializer, snapshot, auth, authority, connector, write)
            .with_guard(guard)
            .with_session(session)
            .with_signer(signer)
            .with_withdrawal_source(withdrawals);
    if let Some(upkeep) = upkeep {
        manager_builder = manager_builder.with_upkeep(upkeep);
    }
    let manager = manager_builder.build();

    let restarts = Arc::new(AtomicU64::new(0));
    let ingest = spawn_ingest_task(
        admin_url,
        &pg_ddl,
        Arc::clone(&manager),
        Arc::clone(&restarts),
        drift_reconciliation,
    );

    Server {
        manager,
        ingest,
        restarts,
    }
}
/// Spawn the CDC ingest loop that drives `manager` from the replication stream.
fn spawn_ingest_task(
    admin_url: String,
    pg_ddl: &str,
    manager: Arc<HarnessManager>,
    restarts: Arc<AtomicU64>,
    drift_reconciliation: Duration,
) -> JoinHandle<()> {
    let catalog_ddl = engine_ddl(pg_ddl);
    tokio::spawn(async move {
        let connect = |resume: connetto_server::ResumePoint| {
            let (url, ddl, manager) =
                (admin_url.clone(), catalog_ddl.clone(), Arc::clone(&manager));
            Box::pin(async move {
                let config =
                    PgStreamingConfig::new(url.clone(), SLOT.to_owned(), PUBLICATION.to_owned())
                        .start(resume.get());
                let source = connetto_server::drift::connect_guarded(
                    config,
                    &ddl,
                    &url,
                    PUBLICATION,
                    drift_reconciliation,
                )
                .await
                .map_err(|err| err.to_string())?;
                manager
                    .follow_live_rules(Arc::clone(source.rules().database()))
                    .await
                    .map_err(|error| error.to_string())?;
                let source = source.start().await.map_err(|error| error.to_string())?;
                manager
                    .watch_guard(source.refusals())
                    .await
                    .map_err(|err| format!("settling earlier refusals: {err}"))?;
                Ok::<_, String>(source)
            })
        };
        let _ = manager
            .ingest_with_reconnect(connect, &ReconnectPolicy::default(), |event| {
                if let ReconnectEvent::Retrying { error, .. } = &event {
                    restarts.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    eprintln!("the harness change feed failed and reconnects: {error}");
                }
                if let ReconnectEvent::AuthRetrying { error, .. } = &event {
                    eprintln!("the harness change feed holds an event the authorization path refused: {error}");
                }
                if let ReconnectEvent::ReadRetrying { error, .. } = &event {
                    eprintln!("the harness change feed holds an event the re-execution read refused: {error}");
                }
                if let ReconnectEvent::GaveUp { attempts, error } = &event {
                    eprintln!("the harness change feed gave up after {attempts} attempts: {error}");
                }
            })
            .await;
    })
}

/// An in-process client over a loopback transport, with the drive helpers the
/// tests need to run a session conversation.
pub struct Client {
    transport: LoopbackTransport,
    /// Live patches met while waiting for something else, oldest first.
    ///
    /// Waiting for a control frame tolerates a patch in flight from an earlier
    /// commit, and an assertion about what was delivered has to weigh that
    /// patch rather than never meet it.
    live_backlog: VecDeque<LivePatch>,
    /// The schema major every handshake declares, the capture major of the
    /// entries the connection settles.
    schema_major: Option<connetto_core::Major>,
}

impl Client {
    /// Wrap a loopback client endpoint. Use this to drive a session whose
    /// manager a test built directly (custom snapshot, auth, or connector),
    /// rather than through [`spawn_server`].
    #[must_use]
    pub fn new(transport: LoopbackTransport) -> Self {
        Self {
            transport,
            live_backlog: VecDeque::new(),
            schema_major: None,
        }
    }

    /// Declare `major` in every handshake this client sends, the capture
    /// major of the entries the connection settles.
    // Out of line, since rustc otherwise copies so small a function into each
    // calling crate of a non-incremental build, where coverage never counts it.
    #[must_use]
    #[inline(never)]
    pub fn declaring(mut self, major: connetto_core::Major) -> Self {
        self.schema_major = Some(major);
        self
    }

    /// Send the handshake as `client_id` and wait for its ack. The client id
    /// doubles as the login subject, which the stand-in checker maps to
    /// `app.user_id` under RLS.
    pub async fn handshake(&mut self, client_id: &str) {
        self.handshake_with(client_id, &format!("user:{client_id}"))
            .await;
    }

    /// Send a handshake presenting one grant, returning the ack. The checked
    /// grant, not the client id, decides the account the writer frontier keys
    /// on, so a reconnect that mints a new `client_id` but presents the same
    /// grant (a worker restart) writes under the same writer number.
    pub async fn handshake_with(&mut self, client_id: &str, grant: &str) -> HandshakeAck {
        self.handshake_presenting(client_id, &[grant], None).await
    }

    /// Send a handshake presenting no grant at all: a caller with no identity.
    pub async fn handshake_unidentified(&mut self, client_id: &str) -> HandshakeAck {
        self.handshake_presenting(client_id, &[], None).await
    }

    /// Send a handshake presenting `grants`, each checked on its own, plus an
    /// optional resume credential from a previous ack, writing as `writer` and
    /// reporting `settled_through`.
    ///
    /// # Panics
    ///
    /// Panics when sending the handshake frame fails on the transport, or when the server's reply is not a `HandshakeAck`.
    pub async fn handshake_writing(
        &mut self,
        client_id: &str,
        grants: &[&str],
        resume_token: Option<&str>,
        writer: WriterRequest,
        settled_through: Option<u64>,
    ) -> HandshakeAck {
        let mut handshake = Handshake::new(PROTOCOL_VERSION, client_id)
            .with_grants(grants.iter().map(|grant| Grant::new(*grant)))
            .with_writer(writer);
        handshake.schema_major = self.schema_major;
        if let Some(token) = resume_token {
            handshake = handshake.with_resume_token(token);
        }
        if let Some(seq) = settled_through {
            handshake = handshake.with_settled_through(seq);
        }
        self.transport
            .send_control(ControlMessage::Handshake(handshake))
            .await
            .expect("send handshake");
        self.take_handshake_ack().await
    }

    /// Send a handshake presenting `grants`, each checked on its own, plus an
    /// optional resume credential, asking the server to issue a number writer
    /// under [`writer_secret`].
    ///
    /// # Panics
    ///
    /// Panics when sending the handshake frame fails on the transport, or when the server's reply is not a `HandshakeAck`.
    pub async fn handshake_presenting(
        &mut self,
        client_id: &str,
        grants: &[&str],
        resume_token: Option<&str>,
    ) -> HandshakeAck {
        self.handshake_writing(
            client_id,
            grants,
            resume_token,
            WriterRequest::Issue {
                secret: Some(writer_secret()),
            },
            None,
        )
        .await
    }

    /// Resume from `cursor` with optional known completed subject coverage.
    ///
    /// # Panics
    ///
    /// Panics when sending the handshake frame fails on the transport, or when the server's reply is not a `HandshakeAck`.
    pub async fn handshake_resuming(
        &mut self,
        client_id: &str,
        grant: &str,
        cursor: Cursor,
        cursor_subjects: Option<&[&str]>,
    ) -> HandshakeAck {
        let mut handshake = Handshake::new(PROTOCOL_VERSION, client_id)
            .with_grant(Grant::new(grant))
            .with_cursor(cursor);
        handshake.schema_major = self.schema_major;
        if let Some(subjects) = cursor_subjects {
            handshake = handshake.with_cursor_subjects(subjects.iter().copied());
        }
        self.transport
            .send_control(ControlMessage::Handshake(handshake))
            .await
            .expect("send handshake");
        self.take_handshake_ack().await
    }

    /// Like [`Self::handshake_writing`], and also returns the `Challenge` that
    /// leads the connection. The challenge's nonce is what a device writer
    /// signs to prove its key, under [`writer_bind_message`](connetto_core::messages::writer::writer_bind_message).
    ///
    /// # Panics
    ///
    /// Panics when sending the handshake frame fails on the transport, when the leading frame is not a `Challenge`, or when the server's reply is not a `HandshakeAck`.
    pub async fn handshake_challenge_writing(
        &mut self,
        client_id: &str,
        grants: &[&str],
        resume_token: Option<&str>,
        writer: WriterRequest,
        settled_through: Option<u64>,
    ) -> (Challenge, HandshakeAck) {
        let mut handshake = Handshake::new(PROTOCOL_VERSION, client_id)
            .with_grants(grants.iter().map(|grant| Grant::new(*grant)))
            .with_writer(writer);
        handshake.schema_major = self.schema_major;
        if let Some(token) = resume_token {
            handshake = handshake.with_resume_token(token);
        }
        if let Some(seq) = settled_through {
            handshake = handshake.with_settled_through(seq);
        }
        self.transport
            .send_control(ControlMessage::Handshake(handshake))
            .await
            .expect("send handshake");
        let ControlMessage::Challenge(challenge) = self.next_control().await else {
            panic!("the server leads every connection with a challenge");
        };
        (challenge, self.take_handshake_ack().await)
    }

    /// The handshake ack of the frame the caller just sent (R91). The server
    /// leads every connection with a `Challenge` the person ignores, and the
    /// ack follows it. A peer that leads with nothing answers with the bare
    /// ack.
    ///
    /// # Panics
    ///
    /// Panics when the answer is neither the leading challenge nor the
    /// handshake ack.
    async fn take_handshake_ack(&mut self) -> HandshakeAck {
        match self.next_control().await {
            ControlMessage::Challenge(_) => {}
            ControlMessage::HandshakeAck(ack) => return ack,
            other => panic!("expected the leading challenge or the handshake ack, got {other:?}"),
        }
        let ControlMessage::HandshakeAck(ack) = self.next_control().await else {
            panic!("expected the handshake ack after the challenge");
        };
        ack
    }

    /// Register a subscription. The snapshot and any live patches follow on the
    /// transport; drain them with [`Client::expect_snapshot`] and
    /// [`Client::wait_for_live`].
    ///
    /// # Panics
    ///
    /// Panics when sending the `Subscribe` frame fails on the transport.
    pub async fn subscribe(&mut self, sub_id: &str, query: &str) {
        self.transport
            .send_control(ControlMessage::Subscribe(Subscribe {
                sub_id: sub_id.to_owned(),
                spec: SubscriptionSpec::new(query),
            }))
            .await
            .expect("send subscribe");
    }

    /// Cancel a subscription.
    ///
    /// # Panics
    ///
    /// Panics when sending the `Unsubscribe` frame fails on the transport.
    pub async fn unsubscribe(&mut self, sub_id: &str) {
        self.transport
            .send_control(ControlMessage::Unsubscribe(Unsubscribe {
                sub_id: sub_id.to_owned(),
            }))
            .await
            .expect("send unsubscribe");
    }

    /// Replace the share keys the session holds with `keys` (R95).
    ///
    /// # Panics
    ///
    /// Panics when sending the `ReplaceShareKeys` frame fails on the transport.
    pub async fn replace_share_keys(&mut self, request_id: &str, keys: &[&str]) {
        self.transport
            .send_control(ControlMessage::ReplaceShareKeys(
                connetto_core::messages::ReplaceShareKeys {
                    request_id: request_id.to_owned(),
                    keys: keys
                        .iter()
                        .map(|key| connetto_core::messages::Grant::new(*key))
                        .collect(),
                },
            ))
            .await
            .expect("send replace share keys");
    }

    /// Upload one mutation that names no origin for the entry.
    ///
    /// # Panics
    ///
    /// Panics when zstd compression of `changeset` fails, or when sending the mutation header or patch frame fails on the transport.
    pub async fn upload(&mut self, client_seq: u64, changeset: Vec<u8>) {
        self.upload_with_provenance(client_seq, changeset, None)
            .await;
    }

    /// Upload one mutation carrying `provenance`, naming the writer and
    /// sequence the entry was first written under. A header naming the op
    /// count leads, then the compressed changeset patch.
    ///
    /// # Panics
    ///
    /// Panics when zstd compression of `changeset` fails, or when sending the mutation header or patch frame fails on the transport.
    pub async fn upload_with_provenance(
        &mut self,
        client_seq: u64,
        changeset: Vec<u8>,
        provenance: Option<Provenance>,
    ) {
        let payload = zstd::encode_all(changeset.as_slice(), 3).expect("compress");
        let mut header = MutationHeader::new(client_seq, 1);
        if let Some(provenance) = provenance {
            header = header.with_provenance(provenance);
        }
        self.transport
            .send_control(ControlMessage::MutationHeader(header))
            .await
            .expect("send mutation header");
        self.transport
            .send_bulk(BulkMessage::MutationPatch(MutationPatch::new(
                client_seq, payload,
            )))
            .await
            .expect("send mutation patch");
    }

    /// Upload one mutation re-declaring `refused`, the refusal an author's
    /// entry settled with before a restore (R78 decision 17).
    ///
    /// # Panics
    ///
    /// Panics when zstd compression of `changeset` fails, or when sending the mutation header or patch frame fails on the transport.
    pub async fn upload_declared(
        &mut self,
        client_seq: u64,
        changeset: Vec<u8>,
        refused: connetto_core::messages::PriorRefusal,
    ) {
        let payload = zstd::encode_all(changeset.as_slice(), 3).expect("compress");
        self.transport
            .send_control(ControlMessage::MutationHeader(
                MutationHeader::new(client_seq, 1).with_refused(refused),
            ))
            .await
            .expect("send mutation header");
        self.transport
            .send_bulk(BulkMessage::MutationPatch(MutationPatch::new(
                client_seq, payload,
            )))
            .await
            .expect("send mutation patch");
    }

    /// Upload one mutation whose patch carries `payload` verbatim, no
    /// compression, so a test can hand the server bytes that do not
    /// decompress.
    ///
    /// # Panics
    ///
    /// Panics when sending the mutation header or patch frame fails on the transport.
    pub async fn upload_raw(&mut self, client_seq: u64, payload: Vec<u8>) {
        self.transport
            .send_control(ControlMessage::MutationHeader(MutationHeader::new(
                client_seq, 1,
            )))
            .await
            .expect("send mutation header");
        self.transport
            .send_bulk(BulkMessage::MutationPatch(MutationPatch::new(
                client_seq, payload,
            )))
            .await
            .expect("send mutation patch");
    }

    /// Open a courier range (R78), its bodies to follow.
    ///
    /// # Panics
    ///
    /// Panics when sending the `CourierRange` frame fails on the transport.
    pub async fn courier_range(&mut self, range: connetto_core::messages::CourierRange) {
        self.transport
            .send_control(ControlMessage::CourierRange(range))
            .await
            .expect("send courier range");
    }

    /// Send one body of the open courier range.
    ///
    /// # Panics
    ///
    /// Panics when sending the `CourierBody` frame fails on the transport.
    pub async fn courier_body(&mut self, body: connetto_core::messages::CourierBody) {
        self.transport
            .send_bulk(BulkMessage::CourierBody(body))
            .await
            .expect("send courier body");
    }

    /// Ack the courier notice frame a connection received (R78).
    ///
    /// # Panics
    ///
    /// Panics when sending the `CourierNoticeAck` frame fails on the transport.
    pub async fn courier_notice_ack(&mut self, notice_id: &str) {
        self.transport
            .send_control(ControlMessage::CourierNoticeAck(
                connetto_core::messages::CourierNoticeAck {
                    notice_id: notice_id.to_owned(),
                },
            ))
            .await
            .expect("send courier notice ack");
    }

    /// Prove the connection's device key with a signature over the
    /// connection's challenge nonce, and wait for the `WriterAnswer` that
    /// settles the bind.
    ///
    /// # Panics
    ///
    /// Panics when sending the `BindDevice` frame fails, when the answer is not a `WriterAnswer` naming `request_id`, or when the connection closes before answering.
    pub async fn bind_device(
        &mut self,
        request_id: &str,
        key_id: [u8; 32],
        signature: Vec<u8>,
    ) -> WriterAnswer {
        self.transport
            .send_control(ControlMessage::BindDevice(BindDevice {
                request_id: request_id.to_owned(),
                key_id,
                signature,
            }))
            .await
            .expect("send bind device");
        self.await_writer_answer(request_id).await
    }

    /// Retire an archived writer of the caller's account and wait for the
    /// `WriterAnswer` that settles the retirement.
    ///
    /// # Panics
    ///
    /// Panics when sending the `RetireWriter` frame fails, when the answer is not a `WriterAnswer` naming `request_id`, or when the connection closes before answering.
    pub async fn retire_writer(&mut self, request_id: &str, writer: WriterRef) -> WriterAnswer {
        let secret = matches!(writer, WriterRef::Number(_)).then(writer_secret);
        self.retire_writer_with(request_id, writer, secret).await
    }

    /// [`Self::retire_writer`] presenting `secret` as the writer's, for a
    /// test of what a wrong or missing secret meets.
    ///
    /// # Panics
    ///
    /// As [`Self::retire_writer`].
    pub async fn retire_writer_with(
        &mut self,
        request_id: &str,
        writer: WriterRef,
        secret: Option<WriterSecret>,
    ) -> WriterAnswer {
        self.transport
            .send_control(ControlMessage::RetireWriter(RetireWriter {
                request_id: request_id.to_owned(),
                writer,
                secret,
            }))
            .await
            .expect("send retire writer");
        self.await_writer_answer(request_id).await
    }

    /// Wait for the `WriterAnswer` to `request_id`, on a bounded deadline,
    /// skipping the frames that interleave with it. A live patch met in
    /// flight is kept for the next live read rather than dropped, and a
    /// connection that closes without answering panics, since a closed
    /// connection is itself the outcome a writer test asserts against.
    async fn await_writer_answer(&mut self, request_id: &str) -> WriterAnswer {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let frame = tokio::time::timeout(remaining, self.transport.recv())
                .await
                .unwrap_or_else(|_| {
                    panic!("timed out waiting for the writer answer to {request_id}")
                })
                .expect("recv frame");
            match frame {
                Some(IncomingFrame::Control(ControlMessage::WriterAnswer(answer))) => {
                    assert_eq!(
                        answer.request_id, request_id,
                        "the writer answer names a different request"
                    );
                    return answer;
                }
                Some(IncomingFrame::Bulk(BulkMessage::LivePatch(patch))) => {
                    self.live_backlog.push_back(patch);
                }
                Some(IncomingFrame::Control(ControlMessage::RevocationUpdate(_))) => {}
                Some(IncomingFrame::Control(other)) => {
                    panic!("expected the writer answer to {request_id}, got {other:?}");
                }
                _ => panic!("the connection closed before answering {request_id}"),
            }
        }
    }

    /// Replenish the server's delivery credits.
    ///
    /// # Panics
    ///
    /// Panics when sending the `AckCredits` frame fails on the transport.
    pub async fn ack_credits(&mut self, credits: u32) {
        self.transport
            .send_control(ControlMessage::AckCredits(AckCredits { credits }))
            .await
            .expect("send ack credits");
    }

    /// Ping and return the next control frame. A pong proves every preceding
    /// frame was handled, so any earlier apply ack or reject arrives before it.
    ///
    /// # Panics
    ///
    /// Panics when sending the ping frame fails on the transport, or when the server's next frame is not a control frame.
    pub async fn barrier(&mut self, nonce: u64) -> ControlMessage {
        self.transport
            .send_control(ControlMessage::Ping(Ping { nonce }))
            .await
            .expect("send ping");
        self.next_control().await
    }

    /// Read the next control frame, skipping the background `RevocationUpdate`
    /// the server sends after a handshake so a reader waiting for another
    /// control frame returns that frame.
    ///
    /// # Panics
    ///
    /// Panics when the transport returns a receive error, or when the next frame is a bulk frame.
    pub async fn next_control(&mut self) -> ControlMessage {
        loop {
            match self.recv().await {
                Some(IncomingFrame::Control(ControlMessage::RevocationUpdate(_))) => {}
                Some(IncomingFrame::Control(msg)) => return msg,
                other => panic!("expected control frame, got {other:?}"),
            }
        }
    }

    /// Read the next frame, asserting it is a bulk frame.
    ///
    /// # Panics
    ///
    /// Panics when the transport returns a receive error, or when the next frame is not a bulk frame.
    pub async fn next_bulk(&mut self) -> BulkMessage {
        match self.recv().await {
            Some(IncomingFrame::Bulk(msg)) => msg,
            other => panic!("expected bulk frame, got {other:?}"),
        }
    }

    /// Read the next frame, returning `None` on a clean close.
    ///
    /// # Panics
    ///
    /// Panics when the transport returns an error while receiving a frame.
    pub async fn recv(&mut self) -> Option<IncomingFrame> {
        self.transport.recv().await.expect("recv frame")
    }

    /// Drain a subscription's initial snapshot, from `SnapshotBegin` through
    /// `SnapshotEnd`, and return the snapshot patches seen in between (an empty
    /// snapshot has none). A `WritesSettled` mark the server sends ahead of
    /// the snapshot's rows is passed over, since this client holds no
    /// provisional rows for it to drop.
    ///
    /// # Panics
    ///
    /// Panics when the first frame is not a `SnapshotBegin` for `sub_id`, when the begin or end names a different subscription, when a mid-snapshot frame is not a `SnapshotPatch` or `SnapshotEnd`, or when the transport returns a receive error.
    pub async fn expect_snapshot(&mut self, sub_id: &str) -> Vec<SnapshotPatch> {
        let frame = self.next_control().await;
        let ControlMessage::SnapshotBegin(begin) = frame else {
            panic!("expected snapshot begin, got {frame:?}");
        };
        assert_eq!(begin.sub_id, sub_id, "snapshot for the wrong subscription");
        let mut patches = Vec::new();
        loop {
            match self.recv().await {
                Some(IncomingFrame::Bulk(BulkMessage::SnapshotPatch(patch))) => {
                    assert_eq!(
                        patch.sub_id, sub_id,
                        "snapshot patch for the wrong subscription"
                    );
                    patches.push(patch);
                }
                Some(IncomingFrame::Control(ControlMessage::SnapshotEnd(end))) => {
                    assert_eq!(
                        end.sub_id, sub_id,
                        "snapshot end for the wrong subscription"
                    );
                    return patches;
                }
                Some(IncomingFrame::Control(ControlMessage::WritesSettled(_))) => {}
                other => panic!("expected snapshot patch or end, got {other:?}"),
            }
        }
    }

    /// Read a computed subscription's column declaration, the first frame the
    /// server sends at its registration.
    ///
    /// # Panics
    ///
    /// Panics when the next control frame is not an `AggregateColumns` for `sub_id`, or when the transport returns a receive error.
    pub async fn expect_aggregate_columns(
        &mut self,
        sub_id: &str,
    ) -> connetto_core::messages::AggregateColumns {
        let frame = self.next_control().await;
        let ControlMessage::AggregateColumns(columns) = frame else {
            panic!("expected aggregate columns, got {frame:?}");
        };
        assert_eq!(columns.sub_id, sub_id, "columns for the wrong subscription");
        columns
    }

    /// Wait for a live patch to arrive, skipping any interleaved control frames
    /// (keepalive pongs and the like). Panics if none arrives within `timeout`.
    ///
    /// # Panics
    ///
    /// Panics when no `LivePatch` arrives within `timeout`, when the transport returns a receive error, or when an unexpected non-control frame arrives.
    pub async fn wait_for_live(&mut self, timeout: Duration) -> LivePatch {
        self.try_live(timeout)
            .await
            .expect("timed out waiting for a live patch")
    }

    /// The next live patch, or [`None`] when none arrives within `timeout`.
    ///
    /// The waiting form above panics, which cannot express the opposite
    /// assertion: that nothing is delivered. A confidentiality test needs that
    /// one, because silence is the correct outcome for a caller who may not see
    /// the row.
    ///
    /// # Panics
    ///
    /// Panics when the transport returns a receive error, or when a frame that is neither a `LivePatch`, a control frame, nor a snapshot patch of the hidden membership subscription arrives.
    pub async fn try_live(&mut self, timeout: Duration) -> Option<LivePatch> {
        if let Some(patch) = self.live_backlog.pop_front() {
            return Some(patch);
        }
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Ok(frame) = tokio::time::timeout(remaining, self.transport.recv()).await else {
                return None;
            };
            match frame.expect("recv frame") {
                Some(IncomingFrame::Bulk(BulkMessage::LivePatch(patch))) => return Some(patch),
                // The hidden membership subscription's snapshot (R27 step 5) is the server's own bookkeeping, not a delivery.
                Some(IncomingFrame::Bulk(BulkMessage::SnapshotPatch(patch))) => assert!(
                    patch.sub_id.starts_with("connetto-membership:"),
                    "a snapshot patch on a real subscription, got {}",
                    patch.sub_id
                ),
                Some(IncomingFrame::Control(_)) => {}
                other => panic!("expected a live patch, got {other:?}"),
            }
        }
    }

    /// Wait for a server-initiated replacement of one subscription: the resync
    /// notice, then the snapshot behind it, returned as its patches.
    ///
    /// [`None`] when no notice arrives within `timeout`, which is the assertion
    /// a caller nothing changed for needs: silence.
    ///
    /// # Panics
    ///
    /// Panics when the transport returns a receive error, when a `FullResyncRequired` notice names a subscription other than `sub_id`, when the following snapshot sequence is malformed, or when the connection closes or an unexpected bulk frame arrives.
    pub async fn try_resync(
        &mut self,
        sub_id: &str,
        timeout: Duration,
    ) -> Option<(FullResyncReason, Vec<SnapshotPatch>)> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            let Ok(frame) = tokio::time::timeout(remaining, self.transport.recv()).await else {
                return None;
            };
            match frame.expect("recv frame") {
                Some(IncomingFrame::Control(ControlMessage::FullResyncRequired(resync))) => {
                    assert_eq!(resync.sub_id, sub_id, "resync for the wrong subscription");
                    let patches = self.expect_snapshot(sub_id).await;
                    return Some((resync.reason, patches));
                }
                // A keepalive pong may interleave, and a live patch in flight
                // from an earlier commit is kept for the next live read rather
                // than dropped.
                Some(IncomingFrame::Bulk(BulkMessage::LivePatch(patch))) => {
                    self.live_backlog.push_back(patch);
                }
                Some(IncomingFrame::Control(_)) => {}
                other => panic!("expected a resync notice, got {other:?}"),
            }
        }
    }

    /// Close the transport cleanly.
    ///
    /// # Panics
    ///
    /// Panics when closing the transport returns an error.
    pub async fn close(&mut self) {
        self.transport.close().await.expect("close client");
    }
}

/// Build a compressed-on-upload changeset that inserts one fully specified row.
///
/// `columns` names the row's columns in order, `pk` gives the primary-key
/// column indices, and `values` gives one value per column in `columns` order.
///
/// # Panics
///
/// Panics when `values` contains more entries than `columns`, causing an out-of-range column index in the underlying `SimpleTable`.
#[must_use]
pub fn insert_changeset(
    table: &str,
    columns: &[&str],
    pk: &[usize],
    values: Vec<RowValue>,
) -> Vec<u8> {
    let cols: Vec<(&str, &str)> = columns.iter().map(|name| (*name, "")).collect();
    let simple = SimpleTable::new(table, &cols, pk);
    let mut insert = Insert::<_, String, Vec<u8>>::from(simple);
    for (index, value) in values.into_iter().enumerate() {
        insert = insert.set(index, value).expect("set column");
    }
    ChangeSet::<SimpleTable, String, Vec<u8>>::new()
        .insert(insert)
        .build()
}

/// A snapshot source answering every read with one seeded `orders` row, for a
/// session manager whose test subscribes rarely or never.
pub struct SeedSnapshot;

impl connetto_server::SnapshotSource for SeedSnapshot {
    type Error = std::convert::Infallible;

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn estimate(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &Principal,
    ) -> Result<connetto_server::SnapshotEstimate, Self::Error> {
        Ok(connetto_server::SnapshotEstimate {
            rows: 0.0,
            width: 0,
        })
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait method is async and this body finishes without awaiting"
    )]
    async fn snapshot_page(
        &self,
        _select_sql: &str,
        _binds: &[connetto_core::messages::SqliteValue],
        _caller: &Principal,
        _page: &connetto_server::PageSpec,
    ) -> Result<connetto_server::SnapshotPage, Self::Error> {
        let insert = Insert::<_, String, Vec<u8>>::from(wire_tables::orders_table())
            .set(0, Value::Integer(1))
            .expect("set id")
            .set(1, Value::Real(1.0))
            .expect("set price")
            .set(2, Value::Integer(3))
            .expect("set quantity")
            .set(3, Value::Text("seed".to_owned()))
            .expect("set status");
        let patchset = sqlite_diff_rs::PatchSet::<SimpleTable, String, Vec<u8>>::new()
            .insert(insert)
            .build();
        Ok(connetto_server::SnapshotPage {
            patchset,
            cursor: Cursor::new(Vec::new()),
            next: None,
            filled: false,
            widest_row: 0,
            rows: 0,
            bytes: 0,
        })
    }
}

/// The rows the given snapshot patch frames actually carry, decoded from each
/// zstd-compressed patchset and counted as inserts.
///
/// # Panics
///
/// Panics when a patchset cannot be decompressed or parsed.
#[must_use]
pub fn snapshot_rows(patches: &[SnapshotPatch]) -> usize {
    patches
        .iter()
        .map(|patch| {
            let bytes = zstd::decode_all(patch.patchset_zstd.as_slice()).expect("decompress");
            // A snapshot carrying no rows is not a patchset at all, so it
            // counts as none rather than failing to parse.
            let ParsedDiffSet::Patchset(set) = ParsedDiffSet::parse(&bytes).expect("parse") else {
                return 0;
            };
            set.iter()
                .filter(|op| matches!(op, PatchsetOp::Insert { .. }))
                .count()
        })
        .sum()
}

#[cfg(test)]
mod url_tests {
    use super::with_host;

    /// Only the host changes, so credentials, the mapped port and the database
    /// or issuer path survive.
    #[test]
    fn a_rewritten_host_keeps_credentials_port_and_path() {
        assert_eq!(
            with_host(
                "postgres://postgres:postgres@localhost:55001/postgres",
                "192.168.1.5"
            ),
            "postgres://postgres:postgres@192.168.1.5:55001/postgres"
        );
        assert_eq!(
            with_host("http://localhost:59293/default", "192.168.1.5"),
            "http://192.168.1.5:59293/default"
        );
        assert_eq!(
            with_host("http://127.0.0.1:19443", "mac.local"),
            "http://mac.local:19443"
        );
    }
}

#[cfg(test)]
mod client_tests {
    use std::time::Duration;

    use connetto_core::messages::{BulkMessage, LivePatch};
    use connetto_core::traits::Transport;
    use connetto_core::{Cursor, transport::loopback};

    use super::Client;

    /// A live patch met while waiting for a resync notice stays readable.
    ///
    /// The wait tolerates a patch in flight from an earlier commit, and a
    /// silence assertion downstream has to weigh that patch rather than never
    /// meet it.
    #[tokio::test]
    async fn a_patch_met_while_waiting_for_a_resync_is_not_lost() {
        let (mut server_end, client_end) = loopback();
        let mut client = Client::new(client_end);
        server_end
            .send_bulk(BulkMessage::LivePatch(LivePatch::new(
                "docs",
                Cursor::new(7_u64.to_be_bytes().to_vec()),
                Vec::new(),
            )))
            .await
            .expect("send the patch");

        assert!(
            client
                .try_resync("docs", Duration::from_millis(50))
                .await
                .is_none(),
            "no resync notice was sent"
        );
        let patch = client
            .try_live(Duration::from_millis(50))
            .await
            .expect("the patch the resync wait met is still there");
        assert_eq!(patch.cursor.as_bytes(), 7_u64.to_be_bytes());
    }
}

#[cfg(test)]
mod sweep_tests {
    use std::process::Command;

    use super::{CONTAINER_LABEL, STARTED_LABEL, now_secs, remove_abandoned_containers};

    fn docker(args: &[&str]) -> std::process::Output {
        Command::new("docker")
            .args(args)
            .output()
            .expect("run docker")
    }

    fn container_exists(id: &str) -> bool {
        docker(&["inspect", "--format", "{{.Id}}", id])
            .status
            .success()
    }

    fn volume_exists(name: &str) -> bool {
        docker(&["volume", "inspect", name]).status.success()
    }

    /// The anonymous volumes the image's `VOLUME` declaration gave a container.
    fn volumes_of(id: &str) -> Vec<String> {
        let out = docker(&[
            "inspect",
            "--format",
            "{{range .Mounts}}{{if eq .Type \"volume\"}}{{.Name}} {{end}}{{end}}",
            id,
        ]);
        String::from_utf8_lossy(&out.stdout)
            .split_whitespace()
            .map(str::to_owned)
            .collect()
    }

    /// Removes containers and volumes when dropped, so a failed assertion
    /// cannot strand what the sweep exists to prevent. `Drop` is infallible.
    struct Cleanup {
        containers: Vec<String>,
        volumes: Vec<String>,
    }

    impl Drop for Cleanup {
        fn drop(&mut self) {
            for c in &self.containers {
                let _ = Command::new("docker").args(["rm", "-f", "-v", c]).output();
            }
            for v in &self.volumes {
                let _ = Command::new("docker")
                    .args(["volume", "rm", "-f", v])
                    .output();
            }
        }
    }

    fn create(started: &str) -> String {
        let out = docker(&[
            "create",
            "--label",
            &format!("{CONTAINER_LABEL}=postgres"),
            "--label",
            &format!("{STARTED_LABEL}={started}"),
            &format!("{}:{}", super::POSTGRES_IMAGE, super::POSTGRES_TAG),
        ]);
        assert!(
            out.status.success(),
            "docker create: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// `docker rm` without `-v` strands the anonymous volume the image
    /// declares, so a swept container must go together with its volume,
    /// while a container a concurrent run is using is left alone.
    #[test]
    fn sweep_removes_an_abandoned_container_with_its_volume_and_keeps_a_live_one() {
        let mut cleanup = Cleanup {
            containers: vec![create("0")],
            volumes: Vec::new(),
        };
        cleanup.volumes = volumes_of(&cleanup.containers[0]);
        cleanup.containers.push(create(&now_secs().to_string()));
        let [abandoned, live] = cleanup.containers.as_slice() else {
            unreachable!("two ids")
        };
        assert!(
            !cleanup.volumes.is_empty(),
            "the image declares a volume; none was created"
        );

        remove_abandoned_containers();

        assert!(
            !container_exists(abandoned),
            "a container stamped at the epoch was not swept"
        );
        let stranded: Vec<&String> = cleanup
            .volumes
            .iter()
            .filter(|v| volume_exists(v))
            .collect();
        assert!(
            stranded.is_empty(),
            "the sweep left the swept container's volume behind: {stranded:?}"
        );
        assert!(
            container_exists(live),
            "a container stamped just now was swept: a sibling run would lose its server"
        );
    }

    /// A network the standby pair left behind goes once it is old, and one a
    /// concurrent run just created stays.
    #[test]
    fn sweep_removes_an_abandoned_network_and_keeps_a_live_one() {
        let names = [
            format!("connetto-sweep-old-{}", super::uuid_like()),
            format!("connetto-sweep-new-{}", super::uuid_like()),
        ];
        let _cleanup = NetworkCleanup(names.clone());
        for (name, started) in names.iter().zip(["0".to_owned(), now_secs().to_string()]) {
            let out = docker(&[
                "network",
                "create",
                "--label",
                &format!("{CONTAINER_LABEL}=network"),
                "--label",
                &format!("{STARTED_LABEL}={started}"),
                name,
            ]);
            assert!(
                out.status.success(),
                "docker network create: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        remove_abandoned_containers();

        let exists = |name: &str| docker(&["network", "inspect", name]).status.success();
        assert!(
            !exists(&names[0]),
            "a network stamped at the epoch was not swept"
        );
        assert!(exists(&names[1]), "a network stamped just now was swept");
    }

    /// Removes the named networks when dropped. `Drop` is infallible.
    struct NetworkCleanup([String; 2]);

    impl Drop for NetworkCleanup {
        fn drop(&mut self) {
            for name in &self.0 {
                let _ = Command::new("docker")
                    .args(["network", "rm", name])
                    .output();
            }
        }
    }
}

#[cfg(test)]
mod startup_tests {
    use std::time::Duration;

    use testcontainers::core::IntoContainerPort;
    use testcontainers::{GenericImage, ImageExt};

    use super::{container_labels, http_ready, start_logged};

    const PYTHON_IMAGE: &str = "python";
    const PYTHON_TAG: &str = "3.12-slim-bookworm";
    const PORT: u16 = 8080;

    /// Accepts the first connection and never answers it, then answers `200` to every later one.
    const STALLS_FIRST: &str = "\
import socket
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(('', 8080))
s.listen(8)
held = s.accept()[0]
print('holding the first probe', flush=True)
while True:
    c = s.accept()[0]
    c.recv(4096)
    c.sendall(b'HTTP/1.1 200 OK\\r\\nContent-Length: 0\\r\\nConnection: close\\r\\n\\r\\n')
    c.close()
";

    /// One probe the service never answers must not spend the whole startup budget,
    /// which is how an idle runner timed out an identity provider that was up.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_unanswered_probe_does_not_hold_the_startup_budget() {
        let request = GenericImage::new(PYTHON_IMAGE, PYTHON_TAG)
            .with_exposed_port(PORT.tcp())
            .with_wait_for(http_ready("/", PORT))
            .with_cmd(["python", "-c", STALLS_FIRST])
            .with_labels(container_labels("probe-test"))
            .with_startup_timeout(Duration::from_secs(30));
        start_logged(request, "stalling server").await;
    }

    /// A service that never becomes ready is named with what it printed, since
    /// the timeout alone cannot tell a slow start from a crash.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[should_panic(expected = "configuration rejected at line 7")]
    async fn a_service_that_never_becomes_ready_panics_with_its_own_output() {
        let request = GenericImage::new(PYTHON_IMAGE, PYTHON_TAG)
            .with_exposed_port(PORT.tcp())
            .with_wait_for(http_ready("/", PORT))
            .with_cmd([
                "python",
                "-c",
                "import time; print('configuration rejected at line 7', flush=True); time.sleep(60)",
            ])
            .with_labels(container_labels("probe-test"))
            .with_startup_timeout(Duration::from_secs(5));
        start_logged(request, "failing server").await;
    }
}

#[cfg(test)]
mod running_services_tests {
    use diesel::QueryDsl as _;
    use diesel_async::RunQueryDsl as _;
    use openfga_client::client::{GetStoreRequest, OpenFgaServiceClient};
    use openfga_client::tonic::transport::Channel;

    use super::Fixture;
    use connetto_server::defaults::_connetto_writers;

    /// A second database in a container's cluster stands in for a cluster
    /// something else started, beside that container's authorization service.
    #[tokio::test]
    async fn a_fixture_over_a_running_cluster_provisions_it_and_keeps_its_authorization_service() {
        let owner = Fixture::acquire().await;
        owner.exec("CREATE DATABASE elsewhere").await;
        let (cluster, _) = owner
            .admin_url()
            .rsplit_once('/')
            .expect("the admin URL names a database");
        let elsewhere = format!("{cluster}/elsewhere");
        let fga = owner.fga_url().await.to_owned();

        let fixture = Fixture::on_cluster(&elsewhere, &fga).await;

        let mut conn = fixture
            .admin
            .get()
            .await
            .expect("a connection to elsewhere");
        let writers: i64 = _connetto_writers::table
            .count()
            .get_result(&mut conn)
            .await
            .expect("the writer tables were provisioned in elsewhere");
        assert_eq!(writers, 0);
        assert_eq!(fixture.fga_url().await, fga);
        let (_, store) = fixture.fga_store().await;
        let channel = Channel::from_shared(fga)
            .expect("a service endpoint")
            .connect()
            .await
            .expect("the owner's authorization service answers");
        OpenFgaServiceClient::new(channel)
            .get_store(GetStoreRequest { store_id: store })
            .await
            .expect("the fixture's store lives on the service it was given");
    }
}
