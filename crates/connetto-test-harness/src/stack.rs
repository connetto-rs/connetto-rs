//! The provisioning and process plumbing the one-command stacks share.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, anyhow};
use connetto_translate::Artifact;
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};

use crate::{Fixture, PUBLICATION, SLOT, provision_cap_policies, with_user};

/// The file server's own tables, which every deployment serving content needs.
const DEPLOYMENT_SQL: &str = include_str!("../../connetto-file-server/sql/schema.sql");

/// What one deployment brings to a fresh fixture.
pub struct Deployment {
    /// The Postgres schema.
    pub schema: &'static str,
    /// The roles document, creating the reader role and granting it the
    /// synced tables.
    pub roles: &'static str,
    /// The role `roles` creates.
    pub reader_role: &'static str,
    /// Grants applied after the server tables and reader role exist.
    pub server_grants: &'static str,
    /// The content columns and triggers the file server reads.
    pub content: &'static str,
    /// The row policies.
    pub policies: &'static str,
    /// The seed rows applied after the policies, as one batch.
    pub seed: &'static str,
    /// The tables the publication carries.
    pub published: &'static [&'static str],
    /// The tables clients may write, as `CONNETTO_WRITABLE` lists them.
    pub writable: &'static str,
    /// Whether the schema holds the `users` table the demo server registers
    /// each account in at sign-in, served as `CONNETTO_USERS=database`.
    pub users: bool,
    /// The artifact the translation step wrote from the documents above, as a
    /// path from the repository root, served as `CONNETTO_ARTIFACT_FILE`.
    pub artifact: &'static str,
}

impl Deployment {
    /// The path of [`artifact`](Self::artifact) on this machine.
    ///
    /// # Errors
    ///
    /// When the repository root cannot be resolved.
    pub fn artifact_path(&self) -> Result<PathBuf> {
        repo_path(&[self.artifact])
    }

    /// The artifact, as a server and its clients read it.
    ///
    /// # Errors
    ///
    /// When the file is missing, which it is until `demo-schema artifacts`
    /// writes it or `demo-schema fetch` downloads it, or holds no artifact of
    /// this build's sources.
    pub fn read_artifact(&self) -> Result<Artifact> {
        let path = self.artifact_path()?;
        let bytes = fs::read(&path).with_context(|| {
            format!(
                "reading {}, which `cargo run --release -p connetto-demo-tools --bin demo-schema \
                 -- artifacts` writes",
                path.display()
            )
        })?;
        Artifact::from_bytes(&bytes, connetto_demo_deployment::ARTIFACT_KEY)
            .with_context(|| format!("decoding {}", path.display()))
    }
}

/// The demo deployment in `examples/deployment`, which the demo stacks serve
/// and the harness proofs provision.
pub const DEMO_DEPLOYMENT: Deployment = Deployment {
    schema: include_str!("../../../examples/deployment/schema.sql"),
    roles: include_str!("../../../examples/deployment/roles.sql"),
    reader_role: "connetto_reader",
    server_grants: include_str!("../../../examples/deployment/server-grants.sql"),
    content: include_str!("../../../examples/deployment/content.sql"),
    policies: include_str!("../../../examples/deployment/policies.sql"),
    seed: include_str!("../../../examples/deployment/seed.sql"),
    published: &[
        "orders",
        "order_lines",
        "photos",
        "products",
        "profiles",
        "team_names",
        "teams",
        "team_members",
        "team_notes",
        "users",
    ],
    writable: "orders,photos,team_notes,resources,grants,share_links",
    users: true,
    artifact: "examples/deployment/artifacts/demo-support.artifact",
};

/// A temporary directory removed on drop.
pub struct TempDir {
    /// The directory itself.
    pub path: PathBuf,
}

impl TempDir {
    /// Create a directory under the system temp dir named after `label`,
    /// distinct from every other this process creates.
    ///
    /// # Errors
    ///
    /// When the directory cannot be created or already exists.
    pub async fn create(label: &str) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "{label}-{}-{}-{}",
            std::process::id(),
            now_millis(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        tokio::fs::create_dir(&path)
            .await
            .with_context(|| format!("creating {}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// The token signing keypair and the content ticket key, on disk.
pub struct KeyDir {
    /// Holds the three files and removes them on drop.
    pub dir: TempDir,
    /// The ed25519 private key, PEM.
    pub private: PathBuf,
    /// The ed25519 public key, PEM.
    pub public: PathBuf,
    /// The content ticket keypair, PKCS#8 DER.
    pub content_der: PathBuf,
}

/// A deployment provisioned into its own fixture, with the material the
/// server binary reads.
pub struct Provisioned {
    /// The deployment's PostgreSQL cluster.
    pub fixture: Fixture,
    /// The signing keys.
    pub keys: KeyDir,
    /// Where the file server stores content.
    pub content_store: TempDir,
}

/// Provision `deployment` into a fresh fixture, over `running` services when
/// given and in containers otherwise, and generate its keys.
///
/// # Errors
///
/// When key generation or the content directory fails.
///
/// # Panics
///
/// When the deployment schema declares no major or provisioning fails.
pub async fn provision(
    deployment: &Deployment,
    label: &str,
    running: Option<&RunningServices>,
) -> Result<Provisioned> {
    let fixture = match running {
        Some(services) => Fixture::on_cluster(&services.postgres).await,
        None => Fixture::acquire().await,
    };
    crate::standard_schema::provision(fixture.admin()).await;
    fixture.setup(&[deployment.schema]).await;
    fixture.setup(&[DEPLOYMENT_SQL]).await;
    provision_auth_tables(&fixture).await;
    fixture.setup_roles(deployment.roles).await;
    fixture.setup(&[deployment.server_grants]).await;
    fixture.setup(&[deployment.content]).await;
    fixture.setup(&[deployment.policies]).await;
    // The server's startup check requires the cap on every synced table.
    provision_cap_policies(fixture.admin(), deployment.schema, deployment.policies).await;
    fixture.setup(&[deployment.seed]).await;
    fixture.start_replication(deployment.published).await;
    let major = connetto_core::Major::declared_in(deployment.schema)
        .expect("the deployment schema declares its major");
    crate::standard_schema::add_major(fixture.admin(), major.get()).await;
    let keys = generate_keys(&format!("{label}-keys")).await?;
    let content_store = TempDir::create(&format!("{label}-content")).await?;
    Ok(Provisioned {
        fixture,
        keys,
        content_store,
    })
}

impl Provisioned {
    /// The environment `demo-server` runs this deployment with, serving
    /// sync, login and file routes on `bind`.
    ///
    /// # Panics
    ///
    /// When the repository root cannot be resolved.
    pub fn server_env(
        &self,
        deployment: &Deployment,
        bind: &str,
        content_base: &str,
    ) -> Vec<(String, String)> {
        let admin = self.fixture.admin_url();
        let pairs = [
            ("DATABASE_URL", admin.to_owned()),
            (
                "CONNETTO_READER_URL",
                with_user(admin, deployment.reader_role, deployment.reader_role),
            ),
            ("CONNETTO_BIND", bind.to_owned()),
            ("CONNETTO_AUTH", "database".to_owned()),
            ("CONNETTO_WRITABLE", deployment.writable.to_owned()),
            ("CONNETTO_CONTENT_URL", content_base.to_owned()),
            (
                "CONNETTO_CONTENT_STORE",
                format!("fs:{}", self.content_store.path.display()),
            ),
            (
                "CONNETTO_CONTENT_KEY",
                self.keys.content_der.display().to_string(),
            ),
            (
                "CONNETTO_ARTIFACT_FILE",
                deployment
                    .artifact_path()
                    .expect("the repository root resolves")
                    .display()
                    .to_string(),
            ),
            ("CONNETTO_SLOT", SLOT.to_owned()),
            ("CONNETTO_PUBLICATION", PUBLICATION.to_owned()),
            (
                "CONNETTO_JWT_PRIVATE_KEY_FILE",
                self.keys.private.display().to_string(),
            ),
            (
                "CONNETTO_JWT_PUBLIC_KEY_FILE",
                self.keys.public.display().to_string(),
            ),
        ];
        let users = deployment
            .users
            .then(|| ("CONNETTO_USERS", "database".to_owned()));
        pairs
            .into_iter()
            .chain(users)
            .map(|(key, value)| (key.to_owned(), value))
            .collect()
    }
}

/// A share link granting one photo, and the bearer token minted for it.
#[derive(Clone)]
pub struct PhotoShare {
    /// The share link the token stands for.
    pub subject: connetto_core::auth::ShareLinkKey,
    /// The capability token a bearer presents.
    pub token: String,
    /// The photo the link is granted, as its namespace and id.
    pub photo: (rosetta_uuid::Uuid, rosetta_uuid::Uuid),
}

/// Seed a photo owned by a fresh account, a share link granted reader on it,
/// and mint that link's capability token through
/// [`CapabilityIssuer`](connetto_server::CapabilityIssuer) as the owner.
///
/// # Errors
///
/// When the key files cannot be read or the token cannot be minted.
pub async fn seed_photo_share(fixture: &Fixture, keys: &KeyDir) -> Result<PhotoShare> {
    use connetto_core::auth::{AuthContext, Principal, ShareLinkKey, Subject, VerifiedSession};

    let owner = rosetta_uuid::Uuid::new_v4();
    let namespace = rosetta_uuid::Uuid::new_v4();
    let organization_namespace = "d9ae5e24-28b3-5372-b814-8350bea1672a";
    let organization = "74fa3db2-989c-5af1-a656-246bf15ce94b";
    let project = owner;
    let link = ShareLinkKey {
        namespace_id: namespace,
        id: rosetta_uuid::Uuid::new_v4(),
    };
    let photo = rosetta_uuid::Uuid::new_v4();
    let order = uuid::Uuid::new_v4().to_string();
    fixture
        .setup(&[
            &format!(
                "INSERT INTO users (id, owned_namespace_id) VALUES ('{owner}', '{namespace}')"
            ),
            &format!(
                "INSERT INTO resources (namespace_id, id, kind, organization_namespace_id, organization_id, parent_namespace_id, parent_id, parent_kind) \
                 VALUES ('{namespace}', '{project}', 'project', '{organization_namespace}', '{organization}', '{organization_namespace}', '{organization}', 'organization')"
            ),
            &format!(
                "INSERT INTO user_grants (resource_namespace_id, resource_id, resource_kind, organization_namespace_id, organization_id, user_id, role) \
                 VALUES ('{namespace}', '{project}', 'project', '{organization_namespace}', '{organization}', '{owner}', 'admin')"
            ),
            &format!(
                "INSERT INTO resources (namespace_id, id, kind, organization_namespace_id, organization_id, parent_namespace_id, parent_id, parent_kind, created_by_id) \
                 VALUES ('{namespace}', '{photo}', 'ownable', '{organization_namespace}', '{organization}', '{namespace}', '{project}', 'project', '{owner}')"
            ),
            &format!(
                "INSERT INTO orders (id, owner_id, quantity) VALUES ('{order}', '{owner}', 1)"
            ),
            &format!(
                "INSERT INTO photos (id, namespace_id, organization_namespace_id, organization_id, order_id, owner_id, content_id, content_state) \
                 VALUES ('{photo}', '{namespace}', '{organization_namespace}', '{organization}', '{order}', '{owner}', '\\x00', NULL)"
            ),
            &format!(
                "INSERT INTO share_links (namespace_id, id, organization_namespace_id, organization_id, created_by_id) \
                 VALUES ('{namespace}', '{}', '{organization_namespace}', '{organization}', '{owner}')",
                link.id
            ),
            &format!(
                "INSERT INTO grants (resource_namespace_id, resource_id, resource_kind, organization_namespace_id, organization_id, grantee_namespace_id, grantee_id, grantee_kind, role) \
                 VALUES ('{namespace}', '{photo}', 'ownable', '{organization_namespace}', '{organization}', '{namespace}', '{}', 'link', 'reader')",
                link.id
            ),
        ])
        .await;
    let private = tokio::fs::read(&keys.private)
        .await
        .with_context(|| format!("reading {}", keys.private.display()))?;
    let public = tokio::fs::read(&keys.public)
        .await
        .with_context(|| format!("reading {}", keys.public.display()))?;
    let config = connetto_server::AuthConfig::default();
    let authority = connetto_server::TokenAuthority::from_ed_pem(&private, &public, &config)
        .map_err(|error| anyhow!("building the token authority: {error}"))?;
    let reader = crate::pool_for(&with_user(
        fixture.admin_url(),
        DEMO_DEPLOYMENT.reader_role,
        DEMO_DEPLOYMENT.reader_role,
    ))
    .await;
    let issuer = connetto_server::CapabilityIssuer::new(
        std::sync::Arc::new(authority),
        reader,
        &config,
        connetto_server::audit::pg_audit_hook::<connetto_server::defaults::ConnettoDefaults>(
            fixture.admin().clone(),
        ),
    );
    let session_id = connetto_core::SessionId::from_token_hash("demo-share-issuer");
    let mut principal = Principal::unidentified(session_id);
    principal.accept(Subject::Identity(VerifiedSession {
        context: AuthContext::new(owner),
        session_id,
        bot_list: None,
    }))?;
    let capability = issuer.issue(&principal, link, None).await?;
    Ok(PhotoShare {
        subject: capability.key,
        token: capability.token,
        photo: (namespace, photo),
    })
}

/// Provision core's account services.
pub async fn provision_auth_tables(fixture: &Fixture) {
    fixture.provision_auth_tables().await;
}

/// The demo's device certificate authority, a root and its current issuer as
/// `connetto-ca` writes them (R74 decision 30).
#[derive(Debug)]
pub struct DemoDeviceCa {
    /// The root's `root.der`, which a demo build ships.
    pub root: PathBuf,
    /// The directory holding the current `issuer.der` and `issuer.key`.
    pub issuer: PathBuf,
}

/// The variable naming the deployment root a demo build ships, which the demo
/// stack sets.
pub const DEMO_DEVICE_ROOT_VAR: &str = "CONNETTO_DEMO_BUILD_DEVICE_ROOT";

/// The dioxus demo's build features for a mobile target, with its device
/// identity and the peer link and hotspot it carries when the stack named a
/// deployment root.
#[must_use]
pub fn dioxus_mobile_features() -> &'static str {
    if std::env::var_os(DEMO_DEVICE_ROOT_VAR).is_some() {
        "mobile,device-identity,peer"
    } else {
        "mobile"
    }
}

/// The Tauri demo's build features for a mobile target, its device identity
/// and the peer link and hotspot it carries when the stack named a
/// deployment root, and nothing when it did not.
#[must_use]
pub fn tauri_mobile_features() -> &'static str {
    if std::env::var_os(DEMO_DEVICE_ROOT_VAR).is_some() {
        "device-identity,peer"
    } else {
        ""
    }
}

/// Whether the demo under proof was built with its device identity.
#[must_use]
pub fn demo_has_device_identity() -> bool {
    std::env::var_os(DEMO_DEVICE_ROOT_VAR).is_some()
}

/// Not a secret: the demo's root key only ever signs throwaway issuers.
const DEMO_CA_PASSPHRASE: &str = "connetto demo stack";

/// The demo's certificate authority under `target/demo-device-ca`, its root
/// created on the first run and its issuer signed again once it has under
/// sixty days left at `now`.
///
/// # Errors
///
/// When the root or the issuer cannot be created, read or signed.
pub fn demo_device_ca(now: SystemTime) -> Result<DemoDeviceCa> {
    demo_device_ca_in(&target_dir()?.join("demo-device-ca"), now)
}

/// [`demo_device_ca`] kept in `dir`.
///
/// Test processes run side by side, so the root and the issuer are created
/// under an exclusive lock on a file beside `dir`, which the first process to
/// arrive holds while it writes them and the rest then find written.
fn demo_device_ca_in(dir: &Path, now: SystemTime) -> Result<DemoDeviceCa> {
    use connetto_core::device_cert::DeviceIssuer;
    use connetto_core::device_cert::layout::{ISSUER_CERTIFICATE, ISSUER_KEY, ROOT_CERTIFICATE};
    use connetto_server::device_cert::DeviceCertConfig;

    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent).context("creating the demo CA's parent directory")?;
    }
    let lock_path = dir.with_extension("lock");
    let lock =
        fs::File::create(&lock_path).with_context(|| format!("opening {}", lock_path.display()))?;
    lock.lock()
        .with_context(|| format!("locking {}", lock_path.display()))?;

    let root = dir.join(ROOT_CERTIFICATE);
    let issuer = dir.join("issuer");
    if !root.exists() {
        fs::create_dir_all(dir).context("creating the demo CA directory")?;
        connetto_ca::init(dir, DEMO_CA_PASSPHRASE, now).context("creating the demo root")?;
    }
    let current = || -> Result<bool> {
        let read =
            |path: &Path| fs::read(path).with_context(|| format!("reading {}", path.display()));
        let issuer = DeviceIssuer::from_pkcs8(
            read(&issuer.join(ISSUER_CERTIFICATE))?,
            &read(&issuer.join(ISSUER_KEY))?,
            &read(&root)?,
        )?;
        Ok(matches!(DeviceCertConfig::new(issuer).check(now), Ok(None)))
    };
    if !issuer.join(ISSUER_CERTIFICATE).exists() || !current()? {
        if issuer.exists() {
            fs::remove_dir_all(&issuer).context("removing the expiring demo issuer")?;
        }
        fs::create_dir_all(&issuer).context("creating the demo issuer directory")?;
        connetto_ca::sign_issuer(dir, DEMO_CA_PASSPHRASE, &issuer, now)
            .context("signing the demo issuer")?;
    }
    Ok(DemoDeviceCa { root, issuer })
}

/// Generate the token signing keypair with `openssl` and the content ticket
/// keypair with `ring`.
///
/// # Errors
///
/// When `openssl` fails or a key cannot be written.
pub async fn generate_keys(label: &str) -> Result<KeyDir> {
    let dir = TempDir::create(label).await?;
    let private = dir.path.join("priv.pem");
    let public = dir.path.join("pub.pem");
    let content_der = dir.path.join("content.der");
    let gen_args = vec![
        OsString::from("genpkey"),
        OsString::from("-algorithm"),
        OsString::from("ed25519"),
        OsString::from("-out"),
        private.as_os_str().to_owned(),
    ];
    run_process(OsStr::new("openssl"), &gen_args, &[]).await?;
    let pub_args = vec![
        OsString::from("pkey"),
        OsString::from("-in"),
        private.as_os_str().to_owned(),
        OsString::from("-pubout"),
        OsString::from("-out"),
        public.as_os_str().to_owned(),
    ];
    run_process(OsStr::new("openssl"), &pub_args, &[]).await?;
    let content_key =
        ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .map_err(|err| anyhow!("generating the content ticket keypair: {err:?}"))?;
    tokio::fs::write(&content_der, content_key.as_ref())
        .await
        .with_context(|| format!("writing {}", content_der.display()))?;
    Ok(KeyDir {
        dir,
        private,
        public,
        content_der,
    })
}

/// A task aborted on drop.
pub struct TaskGuard {
    /// The task.
    pub handle: JoinHandle<()>,
}

impl Drop for TaskGuard {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Spawn `demo-server` with `envs` and wait until its listener accepts.
/// Dropping the returned child, or any error on the way, kills the server.
///
/// # Errors
///
/// When the binary cannot start, or exits or stays closed past the deadline.
pub async fn spawn_server(
    server_bin: &Path,
    envs: &[(String, String)],
    bind: &str,
) -> Result<Child> {
    let mut child = Command::new(server_bin)
        .envs(envs.iter().cloned())
        // The server logs to stdout. Nulling it hid every server line from CI.
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .context("spawning demo-server")?;
    wait_for_child_port(&mut child, bind, "demo-server").await?;
    Ok(child)
}

/// Build `demo-server` in the [`test_profile`] unless `CONNETTO_SERVER_BIN`
/// names one, and return its path.
///
/// # Errors
///
/// When the named file is missing or the build fails.
pub async fn ensure_server_bin() -> Result<PathBuf> {
    if let Ok(path) = std::env::var("CONNETTO_SERVER_BIN") {
        let path = PathBuf::from(path);
        if path.exists() {
            return Ok(path);
        }
        return Err(anyhow!("CONNETTO_SERVER_BIN names a missing file"));
    }
    let profile = test_profile();
    // Cargo writes the dev profile to target/debug and every other profile under its own name.
    let output = if profile == "dev" { "debug" } else { &profile };
    let candidate = target_dir()?.join(output).join(exe_name("demo-server"));
    // The build runs even when the binary exists. A cached tree can hold a
    // server from another commit, and cargo's fingerprinting makes the warm
    // case a no-op while a stale exists() shortcut cannot.
    let args = strings(&[
        "+stable",
        "build",
        "--profile",
        &profile,
        "-p",
        "connetto-demo-tools",
        "--bin",
        "demo-server",
    ]);
    run_process(OsStr::new("cargo"), &args, &[]).await?;
    if candidate.exists() {
        Ok(candidate)
    } else {
        Err(anyhow!("demo-server was not found after the build"))
    }
}

/// The variable that moves a stack's sync, login and file listener.
pub const SYNC_PORT_VAR: &str = "CONNETTO_STACK_SYNC_PORT";
/// The variable that puts a stack on the LAN. Its listeners bind every
/// interface, and every address a client or its browser follows names this
/// host.
pub const PUBLIC_HOST_VAR: &str = "CONNETTO_STACK_PUBLIC_HOST";
/// The variables naming the PEM certificate chain and key a stack on a public
/// host serves its auth listener with over TLS.
pub const TLS_CERT_VAR: &str = "CONNETTO_STACK_TLS_CERT";
/// See [`TLS_CERT_VAR`].
pub const TLS_KEY_VAR: &str = "CONNETTO_STACK_TLS_KEY";
/// The variables naming a stack's existing services, both required.
pub const POSTGRES_URL_VAR: &str = "CONNETTO_STACK_POSTGRES_URL";
/// See [`POSTGRES_URL_VAR`]. A provider also uses it alone, see
/// [`MockOauth::start`](crate::MockOauth::start).
pub const ISSUER_VAR: &str = "CONNETTO_STACK_ISSUER";

/// Services something else started for a stack, where Docker cannot run.
pub struct RunningServices {
    /// The admin URL of a Postgres cluster running with `wal_level=logical`.
    pub postgres: String,
    /// The issuer URL of a mock identity provider configured as its container is.
    pub issuer: String,
}

impl RunningServices {
    /// The services the environment names, or `None` when it names none.
    ///
    /// # Errors
    ///
    /// When only one service is named.
    pub fn from_env() -> Result<Option<Self>> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// The services `var` names, as [`Self::from_env`] reads them.
    ///
    /// # Errors
    ///
    /// When only one service is named.
    pub fn from_lookup(var: impl Fn(&str) -> Option<String>) -> Result<Option<Self>> {
        match (var(POSTGRES_URL_VAR), var(ISSUER_VAR)) {
            (Some(postgres), Some(issuer)) => Ok(Some(Self { postgres, issuer })),
            (None, None) => Ok(None),
            _ => Err(anyhow!("{POSTGRES_URL_VAR} and {ISSUER_VAR} go together")),
        }
    }
}

/// Each `(variable, default)` port as `var` reads it.
///
/// # Errors
///
/// When a value is not a port from 1 to 65535, or two ports coincide, since
/// every entry names its own listener.
pub fn ports<const N: usize>(
    var: impl Fn(&str) -> Option<String>,
    wanted: [(&str, u16); N],
) -> Result<[u16; N]> {
    let mut ports = [0; N];
    for (slot, (name, default)) in ports.iter_mut().zip(wanted) {
        *slot = match var(name) {
            None => default,
            Some(value) => value
                .parse()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| anyhow!("{name} wants a port from 1 to 65535, got {value:?}"))?,
        };
    }
    for (index, port) in ports.iter().enumerate() {
        if let Some(earlier) = ports[..index].iter().position(|other| other == port) {
            return Err(anyhow!(
                "{} and {} both name port {port}",
                wanted[earlier].0,
                wanted[index].0
            ));
        }
    }
    Ok(ports)
}

/// Fail when `bind` is taken, naming it and the variable `var` that moves it.
///
/// # Errors
///
/// When the address cannot be bound.
pub fn require_free(bind: &str, var: &str) -> Result<()> {
    let listener = StdTcpListener::bind(bind).with_context(|| {
        format!("{bind} is already in use, stop that process or move the stack with {var}")
    })?;
    drop(listener);
    Ok(())
}

/// Run a program to completion with `envs` added to the inherited ones.
///
/// # Errors
///
/// When it cannot start or exits unsuccessfully.
pub async fn run_process(
    program: &OsStr,
    args: &[OsString],
    envs: &[(String, String)],
) -> Result<()> {
    let display = display_command(program, args);
    eprintln!("running {display}");
    let status = Command::new(program)
        .args(args)
        .envs(envs.iter().cloned())
        .status()
        .await
        .with_context(|| format!("starting {display}"))?;
    require_success(&display, status)
}

/// Turn an unsuccessful exit into an error naming the command.
///
/// # Errors
///
/// When `status` is not a success.
pub fn require_success(display: &str, status: std::process::ExitStatus) -> Result<()> {
    if status.success() {
        Ok(())
    } else {
        Err(anyhow!("{display} exited with {status}"))
    }
}

/// Wait until `child` accepts on `bind`, which `demo-server` opens only once
/// its build, the schema translation included, is done.
///
/// # Errors
///
/// When the child exits first or 120 seconds pass, the bound sized for a
/// coverage-instrumented build.
pub async fn wait_for_child_port(child: &mut Child, bind: &str, name: &str) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if TcpStream::connect(bind).await.is_ok() {
            return Ok(());
        }
        if let Some(status) = child.try_wait().context("checking child status")? {
            return Err(anyhow!("{name} exited before opening {bind}: {status}"));
        }
        if Instant::now() >= deadline {
            return Err(anyhow!("{name} did not open {bind}"));
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// Whether `bind` accepts within `timeout`.
pub async fn wait_for_tcp(bind: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if TcpStream::connect(bind).await.is_ok() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// Wait up to `timeout` for `bind` to stop accepting.
pub async fn wait_until_closed(bind: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if TcpStream::connect(bind).await.is_err() {
            return;
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// The cargo target directory of the root workspace.
///
/// # Errors
///
/// When the repository root cannot be resolved.
pub fn target_dir() -> Result<PathBuf> {
    if let Ok(value) = std::env::var("CARGO_TARGET_DIR") {
        let path = PathBuf::from(value);
        if path.is_absolute() {
            Ok(path)
        } else {
            Ok(repo_root()?.join(path))
        }
    } else {
        Ok(repo_root()?.join("target"))
    }
}

/// A path under the repository root.
///
/// # Errors
///
/// When the repository root cannot be resolved.
pub fn repo_path(parts: &[&str]) -> Result<PathBuf> {
    let mut path = repo_root()?;
    for part in parts {
        path.push(part);
    }
    Ok(path)
}

/// The repository root.
///
/// # Errors
///
/// When the path cannot be canonicalized.
pub fn repo_root() -> Result<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .context("finding the repository root")
}

/// The platform's executable file name for `base`.
pub fn exe_name(base: &str) -> String {
    format!("{base}{}", std::env::consts::EXE_SUFFIX)
}

/// Owned process arguments.
pub fn strings(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

/// The cargo profile the harness builds binaries in, which
/// `CARGO_TEST_PROFILE` names and which defaults to `release`.
pub fn test_profile() -> String {
    std::env::var("CARGO_TEST_PROFILE").unwrap_or_else(|_| "release".to_owned())
}

/// A command line for logs.
pub fn display_command(program: &OsStr, args: &[OsString]) -> String {
    let mut text = program.to_string_lossy().into_owned();
    for arg in args {
        text.push(' ');
        text.push_str(&arg.to_string_lossy());
    }
    text
}

/// Milliseconds since the Unix epoch.
pub fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_millis())
}

#[cfg(test)]
mod tests {
    use super::{ISSUER_VAR, POSTGRES_URL_VAR, RunningServices, TempDir, demo_device_ca_in};

    fn lookup(set: &[&str]) -> impl Fn(&str) -> Option<String> {
        let set: Vec<String> = set.iter().map(|name| (*name).to_owned()).collect();
        move |name| {
            set.iter()
                .any(|set| set == name)
                .then(|| format!("{name}-value"))
        }
    }

    #[test]
    fn both_variables_name_the_running_services() {
        let services = RunningServices::from_lookup(lookup(&[POSTGRES_URL_VAR, ISSUER_VAR]))
            .unwrap()
            .expect("both are set");
        assert_eq!(services.postgres, format!("{POSTGRES_URL_VAR}-value"));
        assert_eq!(services.issuer, format!("{ISSUER_VAR}-value"));
    }

    /// Fixtures made in one instant each start a cluster in a directory of
    /// their own, so two directories made back to back must differ.
    #[tokio::test]
    async fn directories_made_in_one_instant_are_distinct() {
        for _ in 0..100 {
            let first = TempDir::create("temp-dir-test").await.unwrap();
            let second = TempDir::create("temp-dir-test").await.unwrap();
            assert_ne!(first.path, second.path);
        }
    }

    #[test]
    fn no_variable_leaves_the_containers() {
        assert!(RunningServices::from_lookup(lookup(&[])).unwrap().is_none());
    }

    #[test]
    fn a_partial_set_is_refused_rather_than_falling_back_to_containers() {
        let partial: [&[&str]; 2] = [&[POSTGRES_URL_VAR], &[ISSUER_VAR]];
        for set in partial {
            assert!(
                RunningServices::from_lookup(lookup(set)).is_err(),
                "{set:?} was accepted"
            );
        }
    }

    /// Test processes run side by side, so several reach the demo CA before
    /// any has created it, and each must get the one root they all share.
    #[tokio::test]
    async fn processes_reaching_the_demo_ca_at_once_share_one_root() {
        let scratch = TempDir::create("demo-ca-race").await.unwrap();
        let dir = scratch.path.join("demo-device-ca");
        let now = std::time::SystemTime::now();
        let start = std::sync::Barrier::new(8);
        let roots: Vec<Vec<u8>> = std::thread::scope(|scope| {
            let racers: Vec<_> = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        demo_device_ca_in(&dir, now).map(|ca| std::fs::read(ca.root).unwrap())
                    })
                })
                .collect();
            racers
                .into_iter()
                .map(|racer| racer.join().unwrap().expect("every racer gets the CA"))
                .collect()
        });
        assert!(roots.windows(2).all(|pair| pair[0] == pair[1]), "one root");
    }
}
