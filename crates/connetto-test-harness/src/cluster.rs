//! PostgreSQL 18 clusters leased from `pg_diesel`'s test pool, and the
//! catalogs tests read off them.
//!
//! The `PG_DIESEL_TESTDB_*` variables choose native programs or containers,
//! the pool's directory and its size. A test holds at most two clusters at
//! once, its fixture's and one more a catalog is read on or a backup is
//! restored into, so a pool needs twice as many clusters as test threads.

use std::collections::HashMap;
use std::fs::File;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, OnceLock};
use std::time::Duration;

use connetto_core::SchemaBundle;
use connetto_demo_deployment::ARTIFACT_KEY;
use connetto_server::schema::ConnettoSchema;
use connetto_server::served::DEFAULT_SCHEMAS;
use connetto_translate::{
    Acknowledgements, Artifact, Documents, SchemaError, ServerStep, StepReport,
};
use diesel::connection::SimpleConnection as _;
use diesel::{Connection as _, PgConnection};
use parking_lot::Mutex;
use pg_diesel::test_support::{ClusterSource, Lease, Pool};
use subql::PgDieselDatabase;
use tokio::process::Command;

use crate::ConnettoDefaults;
use crate::stack::TempDir;

static POOL: LazyLock<Pool> =
    LazyLock::new(|| Pool::from_env(std::env::temp_dir()).expect("the cluster pool configures"));

/// The database every cluster starts with, which fixtures work in.
const DATABASE: &str = "postgres";

/// Where a container running a [`LeasedCluster::shell`] script mounts the
/// dump directory.
const CONTAINER_DUMP_DIR: &str = "/dumps";

/// The catalog of a fresh database `ddl` was applied to, read as
/// `connetto-server` reads its served catalog.
///
/// A process reads each text once. The call blocks its thread on the pool.
///
/// # Panics
///
/// When no cluster comes free, a statement of `ddl` fails or the read fails,
/// all setup failures.
#[must_use]
pub fn catalog(ddl: &str) -> Arc<PgDieselDatabase> {
    type Read = Arc<OnceLock<Arc<PgDieselDatabase>>>;
    static READ: LazyLock<Mutex<HashMap<String, Read>>> = LazyLock::new(Mutex::default);
    let read = Arc::clone(READ.lock().entry(ddl.to_owned()).or_default());
    Arc::clone(read.get_or_init(|| {
        let lease = POOL.lease().expect("a cluster comes free");
        let database = lease.create_database().expect("the cluster has a database");
        let mut connection = database.connect().expect("the database answers");
        if !ddl.trim().is_empty() {
            connection
                .batch_execute(ddl)
                .unwrap_or_else(|error| panic!("applying the catalog's DDL: {error}\n{ddl}"));
        }
        Arc::new(served_schemas(&mut connection))
    }))
}

/// The artifact the translation step makes of `documents` for the deployment
/// `D`, over the schemas a server reads by default.
///
/// # Errors
///
/// As [`artifact_over`].
///
/// # Panics
///
/// As [`artifact_over`].
pub fn artifact<D: ConnettoSchema>(documents: Documents<'_>) -> Result<Artifact, SchemaError> {
    artifact_over::<D>(documents, &DEFAULT_SCHEMAS)
}

/// The artifact the translation step makes of `documents` for the deployment
/// `D`, reading its catalog from `schemas`.
///
/// The processes of every run translate each set of documents once and share
/// the file the first one writes. The call blocks its thread on the pool.
///
/// # Errors
///
/// The step's refusal of the documents.
///
/// # Panics
///
/// When no cluster comes free or the shared file cannot be written, both setup
/// failures.
pub fn artifact_over<D: ConnettoSchema>(
    documents: Documents<'_>,
    schemas: &[&str],
) -> Result<Artifact, SchemaError> {
    shared_artifact::<D>(documents, schemas, &[], &Acknowledgements::new())
        .map(|(artifact, _)| artifact)
}

/// As [`artifact`], accepting the warnings `acknowledged` names.
///
/// # Errors
///
/// As [`artifact_over`].
///
/// # Panics
///
/// As [`artifact_over`].
pub fn artifact_acknowledging<D: ConnettoSchema>(
    documents: Documents<'_>,
    acknowledged: &Acknowledgements,
) -> Result<Artifact, SchemaError> {
    shared_artifact::<D>(documents, &DEFAULT_SCHEMAS, &[], acknowledged)
        .map(|(artifact, _)| artifact)
}

/// The bundle the translation step makes of `documents` for a client.
///
/// # Panics
///
/// When the step refuses the documents, and as [`artifact_over`].
#[must_use]
pub fn bundle(documents: Documents<'_>) -> SchemaBundle {
    client_bundle(documents, &[], &Acknowledgements::new())
}

/// As [`bundle`], accepting the warnings `acknowledged` names.
///
/// # Panics
///
/// As [`bundle`].
#[must_use]
pub fn bundle_acknowledging(
    documents: Documents<'_>,
    acknowledged: &Acknowledgements,
) -> SchemaBundle {
    client_bundle(documents, &[], acknowledged)
}

/// As [`bundle`], placing the tables `shared` names in the store every account
/// on a device shares.
///
/// # Panics
///
/// As [`bundle`].
#[must_use]
pub fn bundle_sharing(documents: Documents<'_>, shared: &[&str]) -> SchemaBundle {
    client_bundle(documents, shared, &Acknowledgements::new())
}

fn client_bundle(
    documents: Documents<'_>,
    shared: &[&str],
    acknowledged: &Acknowledgements,
) -> SchemaBundle {
    let (artifact, _) =
        shared_artifact::<ConnettoDefaults>(documents, &DEFAULT_SCHEMAS, shared, acknowledged)
            .unwrap_or_else(|refusal| panic!("the documents translate: {refusal}"));
    artifact.bundle().clone()
}

/// How long a process waits for another one translating the same documents.
const TRANSLATION_WAIT: Duration = Duration::from_secs(300);

/// The artifact of `documents` and the file it is shared in, written by the
/// first process to need it. A file made from other sources of the step is
/// written again.
pub(crate) fn shared_artifact<D: ConnettoSchema>(
    documents: Documents<'_>,
    schemas: &[&str],
    shared: &[&str],
    acknowledged: &Acknowledgements,
) -> Result<(Artifact, PathBuf), SchemaError> {
    let catalog_sql = connetto_server::schema::catalog::<D>(documents)?;
    let inputs = format!("{documents:?}{schemas:?}{shared:?}{acknowledged:?}{catalog_sql}");
    let name = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, inputs.as_bytes()).simple();
    let directory = crate::stack::target_dir()
        .expect("the target directory resolves")
        .join("test-artifacts");
    std::fs::create_dir_all(&directory).expect("a directory for the artifacts");
    let path = directory.join(format!("{name}.artifact"));
    let _translating = locked(&directory.join(format!("{name}.lock")));
    if let Ok(bytes) = std::fs::read(&path)
        && let Ok(artifact) = Artifact::from_bytes(&bytes, ARTIFACT_KEY)
    {
        return Ok((artifact, path));
    }
    let step = ServerStep::new(documents, &catalog_sql, OWNER, schemas)
        .with_shared(shared)
        .with_acknowledgements(acknowledged);
    let artifact = run_step(step)?.artifact;
    // Renamed into place, so a server reading the file never sees half of it.
    let mut staged = tempfile::NamedTempFile::new_in(&directory).expect("a staging file");
    std::io::Write::write_all(&mut staged, &artifact.to_bytes(ARTIFACT_KEY))
        .expect("the artifact writes");
    staged
        .persist(&path)
        .expect("the artifact moves into place");
    Ok((artifact, path))
}

/// The file `path`, locked until it is dropped.
///
/// # Panics
///
/// When another process holds the lock longer than [`TRANSLATION_WAIT`].
fn locked(path: &Path) -> File {
    let file = File::create(path).expect("the lock file opens");
    let (acquired, lock) = std::sync::mpsc::channel();
    std::thread::spawn(move || acquired.send(file.lock().map(|()| file)));
    lock.recv_timeout(TRANSLATION_WAIT)
        .unwrap_or_else(|_| panic!("another process held {} too long", path.display()))
        .expect("the file locks")
}

/// Export the tier `tier` for the major `schema` declares into `directory`,
/// translated on a free cluster of the pool, and return its DDL.
///
/// # Panics
///
/// When no cluster comes free or the tier does not translate, both setup
/// failures.
#[must_use]
pub fn tier_ddl(schema: &Path, tier: &Path, directory: &Path) -> String {
    let lease = POOL.lease().expect("a cluster comes free");
    let export = connetto_translate::export_tier_on_server(
        |database| PgConnection::establish(&lease.url(database)),
        OWNER,
        schema,
        tier,
        directory,
        false,
    )
    .expect("the tier translates");
    std::fs::read_to_string(export.path).expect("the export is read")
}

/// The role a step's documents run as on a cluster of the pool, the one every
/// fixture applies its schema as.
pub const OWNER: &str = "postgres";

/// Run `step` on a free cluster of the pool.
///
/// The call blocks its thread on the pool.
///
/// # Errors
///
/// The step's refusal of its documents.
///
/// # Panics
///
/// When no cluster comes free, a setup failure.
pub fn run_step(step: ServerStep<'_>) -> Result<StepReport, SchemaError> {
    let lease = POOL.lease().expect("a cluster comes free");
    step.run(|database| PgConnection::establish(&lease.url(database)))
}

/// The schemas a server reads by default and every other one the database
/// holds, so a fixture's own schema needs no naming.
fn served_schemas(connection: &mut diesel::PgConnection) -> PgDieselDatabase {
    use diesel::prelude::*;

    diesel::table! {
        /// The database's schemas.
        pg_catalog.pg_namespace (oid) {
            /// The schema's identity.
            oid -> Oid,
            /// The schema's name.
            nspname -> Text,
        }
    }
    let schemas: Vec<String> = pg_namespace::table
        .select(pg_namespace::nspname)
        .filter(pg_namespace::nspname.not_like("pg\\_%"))
        .filter(pg_namespace::nspname.ne("information_schema"))
        .order(pg_namespace::nspname)
        .load(connection)
        .expect("list the database's schemas");
    connetto_server::served::read_catalog(connection, &schemas).expect("read the catalog")
}

/// One cluster of the pool, held until dropped and then emptied.
pub struct LeasedCluster {
    lease: Arc<Mutex<Lease>>,
    url: String,
    /// `DUMP_DIR` of [`Self::shell`], shared with the clusters made from this one.
    dumps: Arc<TempDir>,
}

impl LeasedCluster {
    /// Take a free cluster of the pool.
    ///
    /// # Panics
    ///
    /// When no cluster comes free or the dump directory cannot be created,
    /// both setup failures.
    pub(crate) async fn lease() -> Self {
        let dumps = TempDir::create("connetto-dumps")
            .await
            .expect("a directory for the dumps");
        Self::holding(Arc::new(dumps), || {
            POOL.lease().expect("a cluster comes free")
        })
        .await
    }

    /// An empty cluster whose [`Self::shell`] sees this one's dumps, for a
    /// restore into a cluster other than the one a dump came from.
    ///
    /// # Panics
    ///
    /// When no cluster comes free, a setup failure.
    pub async fn beside(&self) -> Self {
        Self::holding(Arc::clone(&self.dumps), || {
            POOL.lease().expect("a second cluster comes free")
        })
        .await
    }

    /// A copy of this cluster as it stands, recovered to that point and
    /// promoted onto a new timeline, without its replication slots.
    ///
    /// # Panics
    ///
    /// When no second cluster comes free or the copy does not promote, both
    /// setup failures.
    pub async fn promoted_clone(&self) -> Self {
        let lease = Arc::clone(&self.lease);
        Self::holding(Arc::clone(&self.dumps), move || {
            lease
                .lock()
                .promoted_clone()
                .expect("a promoted copy of the cluster")
        })
        .await
    }

    async fn holding(dumps: Arc<TempDir>, take: impl FnOnce() -> Lease + Send + 'static) -> Self {
        let lease = tokio::task::spawn_blocking(take)
            .await
            .unwrap_or_else(|error| std::panic::resume_unwind(error.into_panic()));
        Self::over(lease, dumps)
    }

    fn over(lease: Lease, dumps: Arc<TempDir>) -> Self {
        Self {
            url: lease.url(DATABASE),
            lease: Arc::new(Mutex::new(lease)),
            dumps,
        }
    }

    /// The superuser conninfo, which trust authentication admits.
    #[must_use]
    pub fn admin_url(&self) -> &str {
        &self.url
    }

    /// Run a `bash -euo pipefail` script against this cluster with the client
    /// programs of the pool's source and return its standard output. `PGHOST`,
    /// `PGPORT` and `PGUSER` name the cluster, and `DUMP_DIR` a directory only
    /// it and the clusters made from it use.
    ///
    /// # Panics
    ///
    /// Panics when the script cannot start or exits nonzero, printing its
    /// standard error.
    pub async fn shell(&self, script: &str) -> String {
        let output = script_command(
            ClusterSource::from_env(),
            &self.url,
            &self.dumps.path,
            script,
        )
        .output()
        .await
        .expect("the script's shell starts");
        assert!(
            output.status.success(),
            "`{script}` failed on the fixture's cluster: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("the script printed UTF-8")
    }
}

/// The command running `script` against the cluster at `url` with the client
/// programs of `source`, `dumps` being its `DUMP_DIR`.
fn script_command(source: ClusterSource, url: &str, dumps: &Path, script: &str) -> Command {
    let url = url::Url::parse(url).expect("the pool's URL parses");
    let connection = [
        ("PGHOST", url.host_str().expect("a host").to_owned()),
        ("PGPORT", url.port().expect("a port").to_string()),
        ("PGUSER", url.username().to_owned()),
    ];
    let bash = ["-euo", "pipefail", "-c", script];
    match source {
        ClusterSource::Native { bin } => {
            let inherited = std::env::var_os("PATH").unwrap_or_default();
            let path =
                std::env::join_paths(std::iter::once(bin).chain(std::env::split_paths(&inherited)))
                    .expect("the programs' directory joins PATH");
            let mut command = Command::new("bash");
            command
                .args(bash)
                .env("PATH", path)
                .envs(connection)
                .env("DUMP_DIR", dumps);
            command
        }
        ClusterSource::Image { reference } => {
            let mut command = Command::new("docker");
            command
                .args(["run", "--rm", "--network", "host", "--entrypoint", "bash"])
                .args(["--user", &owner(dumps)])
                .arg("--volume")
                .arg(format!("{}:{CONTAINER_DUMP_DIR}", dumps.display()))
                .args(["--env", &format!("DUMP_DIR={CONTAINER_DUMP_DIR}")]);
            for (name, value) in connection {
                command.args(["--env", &format!("{name}={value}")]);
            }
            command.arg(reference).args(bash);
            command
        }
    }
}

/// The user owning `path`, whom a container writes its files as.
fn owner(path: &Path) -> String {
    let metadata = std::fs::metadata(path).expect("the dump directory exists");
    format!("{}:{}", metadata.uid(), metadata.gid())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::sync::Arc;

    use super::{ClusterSource, LeasedCluster, TempDir, catalog, script_command};
    use crate::Fixture;
    use subql::backend::Postgres;
    use subql::catalog_helpers::table_id;

    const URL: &str = "postgres://postgres@127.0.0.1:5555/postgres";

    #[test]
    #[should_panic(expected = "applying the catalog's DDL")]
    fn ddl_postgres_refuses_panics_with_its_text() {
        let _ = catalog("CREATE TABLE unfinished (");
    }

    #[test]
    fn a_native_script_finds_the_pools_programs_first() {
        let dumps = std::env::temp_dir();
        let bin = std::path::PathBuf::from("/opt/pg18/bin");
        let command = script_command(
            ClusterSource::Native { bin: bin.clone() },
            URL,
            &dumps,
            "psql",
        );
        let command = command.as_std();
        assert_eq!(command.get_program(), "bash");
        let value = |name: &str| {
            command
                .get_envs()
                .find(|(key, _)| *key == OsStr::new(name))
                .and_then(|(_, value)| value)
                .expect("the variable is set")
        };
        assert_eq!(std::env::split_paths(value("PATH")).next(), Some(bin));
        assert_eq!(value("PGHOST"), "127.0.0.1");
        assert_eq!(value("PGPORT"), "5555");
        assert_eq!(value("PGUSER"), "postgres");
        assert_eq!(value("DUMP_DIR"), dumps.as_os_str());
    }

    #[test]
    fn a_container_script_runs_in_the_pools_image_over_the_mounted_dumps() {
        let dumps = std::env::temp_dir();
        let reference = "pool:pg18".to_owned();
        let command = script_command(ClusterSource::Image { reference }, URL, &dumps, "psql");
        let command = command.as_std();
        assert_eq!(command.get_program(), "docker");
        let arguments: Vec<&str> = command
            .get_args()
            .map(|argument| argument.to_str().expect("UTF-8"))
            .collect();
        for setting in [
            "PGHOST=127.0.0.1",
            "PGPORT=5555",
            "PGUSER=postgres",
            "DUMP_DIR=/dumps",
        ] {
            assert!(arguments.contains(&setting), "{setting} in {arguments:?}");
        }
        assert!(arguments.contains(&format!("{}:/dumps", dumps.display()).as_str()));
        assert!(arguments.ends_with(&["pool:pg18", "-euo", "pipefail", "-c", "psql"]));
    }

    #[tokio::test]
    #[should_panic(expected = "no cluster to take")]
    async fn a_failed_lease_panics_with_its_own_message() {
        let dumps = TempDir::create("connetto-dumps").await.expect("dumps");
        LeasedCluster::holding(Arc::new(dumps), || panic!("no cluster to take")).await;
    }

    #[tokio::test]
    async fn a_promoted_clone_holds_the_fixtures_rows() {
        let fixture = Fixture::acquire().await;
        fixture
            .shell("psql -q -d postgres -c 'CREATE TABLE cloned AS SELECT 7 AS id'")
            .await;
        let clone = fixture.cluster().promoted_clone().await;
        assert_ne!(clone.admin_url(), fixture.admin_url());
        let rows = clone
            .shell("psql -At -d postgres -c 'INSERT INTO cloned VALUES (8) RETURNING (SELECT min(id) FROM cloned)'")
            .await;
        assert_eq!(rows.lines().next(), Some("7"));
    }

    #[tokio::test]
    #[should_panic(expected = "a cluster it did not lease")]
    async fn a_fixture_over_a_running_cluster_leases_none() {
        let running = LeasedCluster::lease().await;
        let fixture = Fixture::on_cluster(running.admin_url()).await;
        let _ = fixture.cluster();
    }

    #[test]
    fn a_catalog_holds_the_tables_of_every_schema_its_text_creates() {
        let read = catalog(
            "CREATE TABLE items (id BIGINT PRIMARY KEY);
             CREATE SCHEMA org; CREATE TABLE org.members (id BIGINT PRIMARY KEY);",
        );
        assert!(table_id::<Postgres>(&read, "items").is_some());
        assert!(table_id::<Postgres>(&read, "org.members").is_some());
    }

    #[tokio::test]
    async fn a_shell_reaches_its_cluster_and_shares_its_dumps_beside_it() {
        let cluster = LeasedCluster::lease().await;
        cluster
            .shell("psql -q -d postgres -c 'CREATE TABLE kept (id INT)' && pg_dump -Fc -d postgres -f \"$DUMP_DIR/db.dump\"")
            .await;
        let fresh = cluster.beside().await;
        assert_ne!(cluster.admin_url(), fresh.admin_url());
        let tables = fresh
            .shell(
                "pg_restore -d postgres \"$DUMP_DIR/db.dump\" && \
                 psql -At -d postgres -c \"SELECT count(*) FROM pg_class WHERE relname = 'kept'\"",
            )
            .await;
        assert_eq!(tables.trim(), "1");
    }

    #[tokio::test]
    #[should_panic(expected = "failed on the fixture's cluster")]
    async fn a_failing_script_panics() {
        LeasedCluster::lease().await.shell("false").await;
    }
}
