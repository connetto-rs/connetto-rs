//! Shared test fixture.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use bytes::Bytes;
use connetto_core::auth::ShareLinkKey;
use connetto_core::{LivenessFuture, LivenessUnknown, SessionId, SessionLiveness};
use connetto_file_core::{ChunkHash, ChunkMeta, FileId};
use connetto_file_server::{
    AnyStore, AppPools, Config, ContentCaller, CustomStore, DEPLOYMENT_DDL, DefaultFileSchema,
    FsStore, ObjectStoreBackend, StoreError, StoredChunk, TicketSigner, TicketVerifier, serve,
};
use diesel_async::{
    AsyncConnection, AsyncPgConnection, RunQueryDsl,
    pooled_connection::{AsyncDieselConnectionManager, bb8::Pool},
};
use pg_diesel::test_support::{Lease, Pool as ClusterPool};

pub fn user(name: &str) -> rosetta_uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, name.as_bytes()).into()
}

pub fn share_link(identifier: u128) -> ShareLinkKey {
    ShareLinkKey {
        namespace_id: uuid::Uuid::from_u128(0xa18f0000_0000_4000_8000_000000000000).into(),
        id: uuid::Uuid::from_u128(identifier).into(),
    }
}

/// The owner function every fixture installs: the account of the metadata
/// row naming the file, as the caller's own rights read it, `NULL` when
/// those rows name none or more than one (R79 decision 17).
pub const OWNER_FN: &str = "CREATE OR REPLACE FUNCTION connetto_file_owner(target BYTEA)
     RETURNS UUID LANGUAGE sql SECURITY INVOKER
         SET search_path TO '' AS $$
         SELECT CASE WHEN count(DISTINCT m.uploaded_by) = 1 THEN min(m.uploaded_by)::uuid END
         FROM public.test_file_metadata m WHERE m.file_id = target
     $$";

/// The reader's grant on [`OWNER_FN`].
pub const OWNER_GRANT: &str =
    "GRANT EXECUTE ON FUNCTION connetto_file_owner TO connetto_file_server";

/// Individual DDL statements applied by tests (not part of the shipped DDL const).
///
/// Each entry is a complete Postgres statement. Using a slice avoids splitting
/// on `;` inside dollar-quoted function bodies.
pub const FIXTURE_STMTS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS test_file_metadata (
         file_id     BYTEA NOT NULL,
         uploaded_by TEXT  NOT NULL,
         PRIMARY KEY (file_id, uploaded_by)
     )",
    "ALTER TABLE test_file_metadata ENABLE ROW LEVEL SECURITY",
    "CREATE POLICY test_metadata_rls ON test_file_metadata FOR SELECT
         USING (uploaded_by = current_setting('app.user_id', TRUE))",
    "DO $$ BEGIN
         CREATE ROLE connetto_file_server LOGIN PASSWORD 'cfs_reader' NOINHERIT;
     EXCEPTION WHEN duplicate_object THEN NULL;
     END $$",
    "GRANT SELECT ON _cfs_manifests        TO connetto_file_server",
    "GRANT SELECT ON _cfs_manifest_chunks  TO connetto_file_server",
    "GRANT SELECT ON test_file_metadata    TO connetto_file_server",
    // Predicate-based variant: connetto_visible_files filters on current_setting directly.
    // Works even when called as a role that bypasses RLS.
    // SET search_path TO '' pins the path to prevent privilege escalation.
    "CREATE OR REPLACE FUNCTION connetto_visible_files(p_file_ids BYTEA[])
     RETURNS BYTEA[] LANGUAGE sql SECURITY INVOKER
         SET search_path TO '' AS $$
         SELECT ARRAY(
             SELECT f FROM UNNEST(p_file_ids) AS f
             WHERE EXISTS (
                 SELECT 1 FROM public.test_file_metadata m
                 WHERE m.file_id = f
                   AND m.uploaded_by = current_setting('app.user_id', TRUE)
             )
         )
     $$",
    "GRANT EXECUTE ON FUNCTION connetto_visible_files TO connetto_file_server",
    // SET search_path TO '' pins the path. p_caller carries the uploader identity.
    // connecto_set_content_state registers the committer as an admitted reader
    // in test_file_metadata so that a GET under a valid ticket succeeds without
    // requiring an explicit register_file_ownership call in every test.
    "CREATE OR REPLACE FUNCTION connetto_set_content_state(
         p_file_id   BYTEA,
         p_new_state TEXT,
         p_caller    TEXT
     ) RETURNS BYTEA LANGUAGE plpgsql SECURITY DEFINER
         SET search_path TO '' AS $$
     BEGIN
         INSERT INTO public.test_file_metadata (file_id, uploaded_by)
         VALUES (p_file_id, p_caller)
         ON CONFLICT DO NOTHING;
         RETURN p_file_id;
     END;
     $$",
    "GRANT EXECUTE ON FUNCTION connetto_set_content_state TO connetto_file_server",
    OWNER_FN,
    OWNER_GRANT,
];

/// DDL statements for a deployment whose `connetto_visible_files` relies on RLS
/// alone, with no `current_setting` predicate in its body.
///
/// When called as admin (table owner, RLS bypassed) the function returns every
/// file that exists in `test_file_metadata`, regardless of `app.user_id`.  When
/// called as the reader role (non-owner, RLS enforced) it returns only files
/// where the RLS policy allows access.  This shape exposes the defect that the
/// previous admin-pool implementation introduced: `all_chunks_satisfied` running
/// as admin would see every file and accept invisible dedup targets.
pub const FIXTURE_STMTS_RLS_ONLY: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS test_file_metadata (
         file_id     BYTEA NOT NULL,
         uploaded_by TEXT  NOT NULL,
         PRIMARY KEY (file_id, uploaded_by)
     )",
    "ALTER TABLE test_file_metadata ENABLE ROW LEVEL SECURITY",
    "CREATE POLICY test_metadata_rls ON test_file_metadata FOR SELECT
         USING (uploaded_by = current_setting('app.user_id', TRUE))",
    "DO $$ BEGIN
         CREATE ROLE connetto_file_server LOGIN PASSWORD 'cfs_reader' NOINHERIT;
     EXCEPTION WHEN duplicate_object THEN NULL;
     END $$",
    "GRANT SELECT ON _cfs_manifests        TO connetto_file_server",
    "GRANT SELECT ON _cfs_manifest_chunks  TO connetto_file_server",
    "GRANT SELECT ON test_file_metadata    TO connetto_file_server",
    // RLS-only variant: no current_setting predicate in the function body.
    // Visibility is enforced entirely by the RLS policy on test_file_metadata.
    // SET search_path TO '' pins the path to prevent privilege escalation.
    "CREATE OR REPLACE FUNCTION connetto_visible_files(p_file_ids BYTEA[])
     RETURNS BYTEA[] LANGUAGE sql SECURITY INVOKER
         SET search_path TO '' AS $$
         SELECT ARRAY(
             SELECT f FROM UNNEST(p_file_ids) AS f
             WHERE EXISTS (
                 SELECT 1 FROM public.test_file_metadata m
                 WHERE m.file_id = f
             )
         )
     $$",
    "GRANT EXECUTE ON FUNCTION connetto_visible_files TO connetto_file_server",
    "CREATE OR REPLACE FUNCTION connetto_set_content_state(
         p_file_id   BYTEA,
         p_new_state TEXT,
         p_caller    TEXT
     ) RETURNS BYTEA LANGUAGE plpgsql SECURITY DEFINER
         SET search_path TO '' AS $$
     BEGIN
         INSERT INTO public.test_file_metadata (file_id, uploaded_by)
         VALUES (p_file_id, p_caller)
         ON CONFLICT DO NOTHING;
         RETURN p_file_id;
     END;
     $$",
    "GRANT EXECUTE ON FUNCTION connetto_set_content_state TO connetto_file_server",
    OWNER_FN,
    OWNER_GRANT,
];

pub const FIXTURE_STMTS_LINKS: &[&str] = &[
    "CREATE TABLE test_file_metadata (
         file_id BYTEA NOT NULL,
         uploaded_by TEXT NOT NULL,
         PRIMARY KEY (file_id, uploaded_by)
     )",
    "ALTER TABLE test_file_metadata ENABLE ROW LEVEL SECURITY",
    "CREATE POLICY test_metadata_rls ON test_file_metadata FOR SELECT USING (
         uploaded_by = current_setting('app.user_id', TRUE)
         OR EXISTS (SELECT 1 FROM public.resources resource
                    WHERE resource.namespace_id = 'a18f0000-0000-4000-8000-000000000000'
                      AND resource.id = md5(encode(file_id, 'hex'))::uuid))",
    "DO $$ BEGIN
         CREATE ROLE connetto_file_server LOGIN PASSWORD 'cfs_reader' NOINHERIT;
     EXCEPTION WHEN duplicate_object THEN NULL;
     END $$",
    "GRANT anon, authenticated TO connetto_file_server",
    "GRANT SELECT ON _cfs_manifests, _cfs_manifest_chunks TO connetto_file_server",
    "GRANT SELECT ON test_file_metadata TO connetto_file_server, anon, authenticated",
    "CREATE OR REPLACE FUNCTION connetto_visible_files(targets BYTEA[]) RETURNS BYTEA[]
     LANGUAGE sql SECURITY INVOKER SET search_path TO '' AS $$
         SELECT ARRAY(SELECT DISTINCT file_id FROM public.test_file_metadata
                      WHERE file_id = ANY(targets))
     $$",
    "GRANT EXECUTE ON FUNCTION connetto_visible_files TO connetto_file_server, anon, authenticated",
    "CREATE OR REPLACE FUNCTION connetto_set_content_state(target BYTEA, state TEXT, caller TEXT)
     RETURNS BYTEA LANGUAGE plpgsql SECURITY DEFINER SET search_path TO '' AS $$
     DECLARE
         target_resource UUID := md5(encode(target, 'hex'))::uuid;
     BEGIN
         IF left(caller, 1) = '{' THEN
             INSERT INTO public.resources (
                 namespace_id, id, kind, organization_namespace_id, organization_id,
                 parent_namespace_id, parent_id, parent_kind, created_by_id
             ) VALUES (
                 'a18f0000-0000-4000-8000-000000000000', target_resource, 'ownable',
                 'a18f0000-0000-4000-8000-000000000000', 'a18f0000-0000-4000-8000-000000000010',
                 'a18f0000-0000-4000-8000-000000000000', 'a18f0000-0000-4000-8000-000000000020',
                 'project', 'f7d8be13-2a72-5104-bd02-7a5964737a91'
             ) ON CONFLICT DO NOTHING;
             INSERT INTO public.grants (
                 resource_namespace_id, resource_id, resource_kind,
                 organization_namespace_id, organization_id,
                 grantee_namespace_id, grantee_id, grantee_kind, role
             ) VALUES (
                 'a18f0000-0000-4000-8000-000000000000', target_resource, 'ownable',
                 'a18f0000-0000-4000-8000-000000000000', 'a18f0000-0000-4000-8000-000000000010',
                 (caller::jsonb ->> 'namespace_id')::uuid,
                 (caller::jsonb ->> 'id')::uuid, 'link', 'reader'
             ) ON CONFLICT DO NOTHING;
         END IF;
         INSERT INTO public.test_file_metadata (file_id, uploaded_by) VALUES (target, caller)
             ON CONFLICT DO NOTHING;
         RETURN target;
     END
     $$",
    "GRANT EXECUTE ON FUNCTION connetto_set_content_state TO connetto_file_server",
    OWNER_FN,
    OWNER_GRANT,
];

/// DDL for a deployment that named its own identity setting, `app.who`.
pub const FIXTURE_STMTS_OWN_SETTING: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS test_file_metadata (
         file_id     BYTEA NOT NULL,
         uploaded_by TEXT  NOT NULL,
         PRIMARY KEY (file_id, uploaded_by)
     )",
    "ALTER TABLE test_file_metadata ENABLE ROW LEVEL SECURITY",
    "CREATE POLICY test_metadata_rls ON test_file_metadata FOR SELECT
         USING (uploaded_by = current_setting('app.who', TRUE))",
    "DO $$ BEGIN
         CREATE ROLE connetto_file_server LOGIN PASSWORD 'cfs_reader' NOINHERIT;
     EXCEPTION WHEN duplicate_object THEN NULL;
     END $$",
    "GRANT SELECT ON _cfs_manifests        TO connetto_file_server",
    "GRANT SELECT ON _cfs_manifest_chunks  TO connetto_file_server",
    "GRANT SELECT ON test_file_metadata    TO connetto_file_server",
    "CREATE OR REPLACE FUNCTION connetto_visible_files(p_file_ids BYTEA[])
     RETURNS BYTEA[] LANGUAGE sql SECURITY INVOKER
         SET search_path TO '' AS $$
         SELECT ARRAY(
             SELECT f FROM UNNEST(p_file_ids) AS f
             WHERE EXISTS (
                 SELECT 1 FROM public.test_file_metadata m
                 WHERE m.file_id = f
                   AND m.uploaded_by = current_setting('app.who', TRUE)
             )
         )
     $$",
    "GRANT EXECUTE ON FUNCTION connetto_visible_files TO connetto_file_server",
    "CREATE OR REPLACE FUNCTION connetto_set_content_state(
         p_file_id   BYTEA,
         p_new_state TEXT,
         p_caller    TEXT
     ) RETURNS BYTEA LANGUAGE plpgsql SECURITY DEFINER
         SET search_path TO '' AS $$
     BEGIN
         INSERT INTO public.test_file_metadata (file_id, uploaded_by)
         VALUES (p_file_id, p_caller)
         ON CONFLICT DO NOTHING;
         RETURN p_file_id;
     END;
     $$",
    "GRANT EXECUTE ON FUNCTION connetto_set_content_state TO connetto_file_server",
    OWNER_FN,
    OWNER_GRANT,
];

/// DDL for the deployment whose metadata table the bot cap holds (R91).
///
/// The table enables row-level security and declares no permissive policy of
/// its own, so the default permissive policy admits every row and the one
/// `AS RESTRICTIVE` policy decides, the very clause the build generates for
/// the table. A caller whose list does not name the table sees nothing, and a
/// list that binds nothing sees nothing.
pub const FIXTURE_STMTS_BOT_LIST: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS test_file_metadata (
         file_id     BYTEA NOT NULL,
         uploaded_by TEXT  NOT NULL,
         PRIMARY KEY (file_id, uploaded_by)
     )",
    "ALTER TABLE test_file_metadata ENABLE ROW LEVEL SECURITY",
    "CREATE POLICY test_file_metadata_connetto_open ON test_file_metadata \
         FOR ALL USING (true) WITH CHECK (true)",
    "CREATE POLICY test_file_metadata_connetto_cap_read ON test_file_metadata
         AS RESTRICTIVE FOR SELECT
         USING ('test_file_metadata:read' = ANY(string_to_array(current_setting('app.bot_list', true), ','))
             OR '*' = ANY(string_to_array(current_setting('app.bot_list', true), ',')))",
    "DO $$ BEGIN
         CREATE ROLE connetto_file_server LOGIN PASSWORD 'cfs_reader' NOINHERIT;
     EXCEPTION WHEN duplicate_object THEN NULL;
     END $$",
    "GRANT SELECT ON _cfs_manifests        TO connetto_file_server",
    "GRANT SELECT ON _cfs_manifest_chunks  TO connetto_file_server",
    "GRANT SELECT ON test_file_metadata    TO connetto_file_server",
    // RLS-only variant: no current_setting predicate in the function body.
    // Visibility is enforced entirely by the RLS policies on the table.
    "CREATE OR REPLACE FUNCTION connetto_visible_files(p_file_ids BYTEA[])
     RETURNS BYTEA[] LANGUAGE sql SECURITY INVOKER
         SET search_path TO '' AS $$
         SELECT ARRAY(
             SELECT f FROM UNNEST(p_file_ids) AS f
             WHERE EXISTS (
                 SELECT 1 FROM public.test_file_metadata m
                 WHERE m.file_id = f
             )
         )
     $$",
    "GRANT EXECUTE ON FUNCTION connetto_visible_files TO connetto_file_server",
    "CREATE OR REPLACE FUNCTION connetto_set_content_state(
         p_file_id   BYTEA,
         p_new_state TEXT,
         p_caller    TEXT
     ) RETURNS BYTEA LANGUAGE plpgsql SECURITY DEFINER
         SET search_path TO '' AS $$
     BEGIN
         INSERT INTO public.test_file_metadata (file_id, uploaded_by)
         VALUES (p_file_id, p_caller)
         ON CONFLICT DO NOTHING;
         RETURN p_file_id;
     END;
     $$",
    "GRANT EXECUTE ON FUNCTION connetto_set_content_state TO connetto_file_server",
    OWNER_FN,
    OWNER_GRANT,
];

pub struct Pg {
    _lease: parking_lot::Mutex<Lease>,
    pub url_admin: String,
    pub url_reader: String,
    pub core_links: bool,
}

impl Pg {
    pub async fn start() -> Self {
        Self::start_with_fixture_stmts(FIXTURE_STMTS).await
    }

    /// Leases a cluster whose `connetto_visible_files` relies on RLS alone.
    pub async fn start_rls_only() -> Self {
        Self::start_with_fixture_stmts(FIXTURE_STMTS_RLS_ONLY).await
    }

    /// Leases a cluster whose files are core resources granted to share links.
    pub async fn start_with_links() -> Self {
        Self::start_with_fixture_stmts(FIXTURE_STMTS_LINKS).await
    }

    /// Leases a cluster whose policy reads the deployment's own identity setting.
    pub async fn start_with_own_setting() -> Self {
        Self::start_with_fixture_stmts(FIXTURE_STMTS_OWN_SETTING).await
    }

    /// Leases a cluster whose metadata table the bot cap holds (R91).
    pub async fn start_with_bot_list() -> Self {
        Self::start_with_fixture_stmts(FIXTURE_STMTS_BOT_LIST).await
    }

    async fn start_with_fixture_stmts(fixture_stmts: &[&str]) -> Self {
        static POOL: std::sync::LazyLock<ClusterPool> = std::sync::LazyLock::new(|| {
            ClusterPool::from_env(std::env::temp_dir()).expect("the cluster pool configures")
        });
        let lease = tokio::task::spawn_blocking(|| POOL.lease().expect("a cluster comes free"))
            .await
            .expect("the lease task");
        let url_admin = lease.url("postgres");
        let (_, address) = url_admin.rsplit_once('@').expect("@ in the pool's URL");
        let url_reader = format!("postgresql://connetto_file_server:cfs_reader@{address}");
        let pg = Pg {
            _lease: parking_lot::Mutex::new(lease),
            url_admin,
            url_reader,
            core_links: fixture_stmts == FIXTURE_STMTS_LINKS,
        };
        if pg.core_links {
            let pool = pg.admin_pool().await;
            connetto_test_harness::standard_schema::provision(&pool).await;
            let fixture = connetto_test_harness::share_links::ShareFixture::new(user("alice"));
            fixture.seed(&pool).await;
            for identifier in [1, 2] {
                fixture
                    .link(
                        &pool,
                        connetto_core::auth::ShareLinkKey {
                            namespace_id: fixture.namespace_id,
                            id: uuid::Uuid::from_u128(identifier).into(),
                        },
                    )
                    .await;
            }
        }
        pg.apply_ddl(fixture_stmts).await;
        pg
    }

    async fn apply_ddl(&self, fixture_stmts: &[&str]) {
        let mut conn = connect_admin(&self.url_admin).await;
        // DEPLOYMENT_DDL and fixture_stmts are DDL: CREATE TABLE, ALTER TABLE,
        // CREATE ROLE, GRANT, CREATE FUNCTION.  The typed DSL cannot express DDL.
        for stmt in split_simple(DEPLOYMENT_DDL) {
            diesel::sql_query(stmt).execute(&mut conn).await.ok();
        }
        for stmt in fixture_stmts {
            diesel::sql_query(*stmt)
                .execute(&mut conn)
                .await
                .expect("fixture DDL");
        }
    }

    pub async fn admin_pool(&self) -> Pool<AsyncPgConnection> {
        make_pool(&self.url_admin).await
    }

    pub async fn reader_pool(&self) -> Pool<AsyncPgConnection> {
        make_pool(&self.url_reader).await
    }

    /// Builds a connection URL for `user`/`password` on the leased cluster.
    pub fn url_for(&self, user: &str, password: &str) -> String {
        let at = self.url_admin.find('@').expect("@ in url_admin");
        let suffix = &self.url_admin[at + 1..];
        format!("postgresql://{user}:{password}@{suffix}")
    }
}

pub async fn connect_admin(url: &str) -> AsyncPgConnection {
    AsyncPgConnection::establish(url)
        .await
        .expect("admin connection")
}

async fn make_pool(url: &str) -> Pool<AsyncPgConnection> {
    let manager = AsyncDieselConnectionManager::<AsyncPgConnection>::new(url);
    Pool::builder()
        .max_size(4)
        .build(manager)
        .await
        .expect("pool")
}

pub fn fs_store(dir: &tempfile::TempDir) -> AnyStore {
    AnyStore::Fs(FsStore::new(dir.path()).expect("fs store"))
}

pub fn object_store_local(dir: &tempfile::TempDir) -> AnyStore {
    let s = object_store::local::LocalFileSystem::new_with_prefix(dir.path())
        .expect("local object store");
    AnyStore::Object(ObjectStoreBackend::new(Arc::new(s)))
}

/// Returns an `AnyStore` that injects exactly one write failure then delegates
/// all subsequent writes to the backing `FsStore`.
pub fn fail_once_write_store(inner: FsStore) -> AnyStore {
    AnyStore::Custom(Box::new(FaultStore {
        inner: AnyStore::Fs(inner),
        has_failed: Arc::new(AtomicBool::new(false)),
        fault: Fault::Write,
    }))
}

/// Returns an `AnyStore` that injects exactly one delete failure then delegates
/// all subsequent deletes to the backing `FsStore`.
pub fn fail_once_delete_store(inner: FsStore) -> AnyStore {
    AnyStore::Custom(Box::new(FaultStore {
        inner: AnyStore::Fs(inner),
        has_failed: Arc::new(AtomicBool::new(false)),
        fault: Fault::Delete,
    }))
}

pub fn gated_read_store(
    inner: FsStore,
    gate_at_read: usize,
) -> (AnyStore, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let store = AnyStore::Custom(Box::new(GatedReadStore {
        inner: AnyStore::Fs(inner),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
        count: Arc::new(AtomicUsize::new(0)),
        gate_at: gate_at_read,
    }));
    (store, entered, release)
}

pub fn gated_write_store(
    inner: FsStore,
) -> (AnyStore, Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    let store = AnyStore::Custom(Box::new(GatedWriteStore {
        inner: AnyStore::Fs(inner),
        entered: Arc::clone(&entered),
        release: Arc::clone(&release),
    }));
    (store, entered, release)
}

#[derive(Clone, Copy)]
enum Fault {
    Write,
    Delete,
}

/// Single-fault-injection store: fails the first call of the selected
/// operation, then delegates all subsequent calls to the inner `AnyStore`.
struct FaultStore {
    inner: AnyStore,
    has_failed: Arc<AtomicBool>,
    fault: Fault,
}

impl CustomStore for FaultStore {
    fn write<'a>(
        &'a self,
        hash: &'a ChunkHash,
        data: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move {
            if matches!(self.fault, Fault::Write) && !self.has_failed.swap(true, Ordering::Relaxed)
            {
                return Err(StoreError::Io(std::io::Error::other(
                    "injected one-time store write failure",
                )));
            }
            self.inner.write(hash, data).await
        })
    }

    fn read<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, StoreError>> + Send + 'a>> {
        Box::pin(async move { self.inner.read(hash).await })
    }

    fn exists<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + 'a>> {
        Box::pin(async move { self.inner.exists(hash).await })
    }

    fn delete<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move {
            if matches!(self.fault, Fault::Delete) && !self.has_failed.swap(true, Ordering::Relaxed)
            {
                return Err(StoreError::Io(std::io::Error::other(
                    "injected one-time store delete failure",
                )));
            }
            self.inner.delete(hash).await
        })
    }

    fn list(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StoredChunk>, StoreError>> + Send + '_>> {
        Box::pin(async move { self.inner.list().await })
    }
}

struct GatedWriteStore {
    inner: AnyStore,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

impl CustomStore for GatedWriteStore {
    fn write<'a>(
        &'a self,
        hash: &'a ChunkHash,
        data: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move {
            self.entered.notify_one();
            self.release.notified().await;
            self.inner.write(hash, data).await
        })
    }

    fn read<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, StoreError>> + Send + 'a>> {
        Box::pin(async move { self.inner.read(hash).await })
    }

    fn exists<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + 'a>> {
        Box::pin(async move { self.inner.exists(hash).await })
    }

    fn delete<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move { self.inner.delete(hash).await })
    }

    fn list(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StoredChunk>, StoreError>> + Send + '_>> {
        Box::pin(async move { self.inner.list().await })
    }
}

struct GatedReadStore {
    inner: AnyStore,
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
    count: Arc<AtomicUsize>,
    gate_at: usize,
}

impl CustomStore for GatedReadStore {
    fn write<'a>(
        &'a self,
        hash: &'a ChunkHash,
        data: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move { self.inner.write(hash, data).await })
    }

    fn read<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, StoreError>> + Send + 'a>> {
        Box::pin(async move {
            let n = self.count.fetch_add(1, Ordering::Relaxed) + 1;
            if n == self.gate_at {
                self.entered.notify_one();
                self.release.notified().await;
            }
            self.inner.read(hash).await
        })
    }

    fn exists<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + 'a>> {
        Box::pin(async move { self.inner.exists(hash).await })
    }

    fn delete<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move { self.inner.delete(hash).await })
    }

    fn list(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StoredChunk>, StoreError>> + Send + '_>> {
        Box::pin(async move { self.inner.list().await })
    }
}

struct ShortReadStore {
    inner: AnyStore,
    truncate_to: usize,
}

impl CustomStore for ShortReadStore {
    fn write<'a>(
        &'a self,
        hash: &'a ChunkHash,
        data: Bytes,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move { self.inner.write(hash, data).await })
    }

    fn read<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<Bytes, StoreError>> + Send + 'a>> {
        let truncate_to = self.truncate_to;
        Box::pin(async move {
            let data = self.inner.read(hash).await?;
            Ok(data.slice(0..data.len().min(truncate_to)))
        })
    }

    fn exists<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + 'a>> {
        Box::pin(async move { self.inner.exists(hash).await })
    }

    fn delete<'a>(
        &'a self,
        hash: &'a ChunkHash,
    ) -> Pin<Box<dyn Future<Output = Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move { self.inner.delete(hash).await })
    }

    fn list(
        &self,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<StoredChunk>, StoreError>> + Send + '_>> {
        Box::pin(async move { self.inner.list().await })
    }
}

/// Returns an `AnyStore` whose reads return at most `truncate_to` bytes,
/// simulating a truncated object or a third-party backend under-delivering.
pub fn short_read_store(inner: FsStore, truncate_to: usize) -> AnyStore {
    AnyStore::Custom(Box::new(ShortReadStore {
        inner: AnyStore::Fs(inner),
        truncate_to,
    }))
}

pub async fn build_router(pg: &Pg, store: AnyStore) -> (Router, TicketSigner) {
    build_router_with_settings(pg, store, connetto_file_server::CallerSettings::default()).await
}

/// What the session store stand-in answers: every session live until a test
/// ends it, and no answer at all while `failing` is set.
#[derive(Default)]
struct SessionState {
    ended: Vec<SessionId>,
    failing: bool,
    asked: usize,
}

/// A session store stand-in whose answers a test sets, counting every
/// question the file server asks it.
#[derive(Default)]
pub struct Sessions(parking_lot::Mutex<SessionState>);

impl Sessions {
    /// End `session`, as a logout or a revocation does in the store.
    pub fn end(&self, session: SessionId) {
        self.0.lock().ended.push(session);
    }

    /// Answer every later question with a store failure.
    pub fn fail(&self) {
        self.0.lock().failing = true;
    }

    /// How many questions the file server asked.
    pub fn asked(&self) -> usize {
        self.0.lock().asked
    }
}

impl SessionLiveness for Sessions {
    fn session_is_live(&self, session_id: SessionId) -> LivenessFuture<'_> {
        let mut state = self.0.lock();
        state.asked += 1;
        let answer = if state.failing {
            Err(LivenessUnknown("the store is down".to_owned()))
        } else {
            Ok(!state.ended.contains(&session_id))
        };
        Box::pin(core::future::ready(answer))
    }
}

/// A router whose ticket sessions `sessions` answers for.
pub async fn build_router_with_sessions(
    pg: &Pg,
    store: AnyStore,
    sessions: Arc<Sessions>,
) -> (Router, TicketSigner) {
    build_router_answering(
        pg,
        store,
        connetto_file_server::QuotaSettings::default(),
        connetto_file_server::CeilingCache::default(),
        connetto_file_server::CallerSettings::default(),
        sessions,
    )
    .await
}

/// A router that binds the caller under `caller_settings`, which is how a
/// deployment that renamed either setting is configured.
pub async fn build_router_with_settings(
    pg: &Pg,
    store: AnyStore,
    caller_settings: connetto_file_server::CallerSettings,
) -> (Router, TicketSigner) {
    build_router_with_quotas(
        pg,
        store,
        connetto_file_server::QuotaSettings::default(),
        connetto_file_server::CeilingCache::default(),
        caller_settings,
    )
    .await
}

/// A router configured with R87 quotas and a caller-supplied ceiling cache.
///
/// The cache handle lets a test seed deployment totals deterministically
/// instead of racing the refresh task; pass a fresh cache plus a short
/// `refresh` cadence to exercise the real summation path.
pub async fn build_router_with_quotas(
    pg: &Pg,
    store: AnyStore,
    quotas: connetto_file_server::QuotaSettings,
    ceilings: connetto_file_server::CeilingCache,
    caller_settings: connetto_file_server::CallerSettings,
) -> (Router, TicketSigner) {
    build_router_answering(
        pg,
        store,
        quotas,
        ceilings,
        caller_settings,
        Arc::new(Sessions::default()),
    )
    .await
}

/// The router every fixture builds, its ticket sessions answered by
/// `sessions`.
async fn build_router_answering(
    pg: &Pg,
    store: AnyStore,
    quotas: connetto_file_server::QuotaSettings,
    ceilings: connetto_file_server::CeilingCache,
    caller_settings: connetto_file_server::CallerSettings,
    sessions: Arc<Sessions>,
) -> (Router, TicketSigner) {
    let (signer, verifier) = make_signer();
    let mut caller_settings = caller_settings;
    if pg.core_links {
        caller_settings.kind_roles = Some(connetto_core::auth::KindRoles::default());
    }
    let cfg: Config<DefaultFileSchema> = Config {
        pools: AppPools {
            admin: pg.admin_pool().await,
            reader: pg.reader_pool().await,
        },
        store,
        verifier,
        grace: Duration::from_secs(3600),
        caller_settings,
        quotas,
        ceilings,
        on_carried: None,
        sessions,
        _schema: std::marker::PhantomData,
    };
    (
        serve(cfg).await.expect("preflight passed in build_router"),
        signer,
    )
}

pub fn make_signer() -> (TicketSigner, TicketVerifier) {
    let (signer, pub_key) = TicketSigner::generate(
        "http://localhost",
        std::time::Duration::from_secs(3600),
        10 * 1024 * 1024,
    )
    .expect("signer");
    let verifier = TicketVerifier::new(pub_key);
    (signer, verifier)
}

/// Inserts an uncommitted manifest and chunk rows, bypassing intent validation.
///
/// Use in adversarial tests that need manifests whose chunk sums exceed the
/// ticket ceiling, isolating the PUT-time tally guard.
pub async fn insert_manifest_bypassing_intent(
    conn: &mut AsyncPgConnection,
    file_id: &FileId,
    caller: &ContentCaller,
    chunks: &[ChunkMeta],
) {
    let caller = &caller.storage_key().expect("the caller owns manifest rows");
    let total_len: i64 = chunks
        .iter()
        .map(|c| i64::try_from(c.len).expect("chunk len fits i64"))
        .sum();
    // The library schema is private. sql_query is the only path available
    // from integration-test code.
    diesel::sql_query(
        "INSERT INTO _cfs_manifests
             (file_id, total_len, accepted_bytes, committed, uploaded_by, created_at)
         VALUES ($1, $2, 0, FALSE, $3, NOW())
         ON CONFLICT DO NOTHING",
    )
    .bind::<diesel::sql_types::Bytea, _>(file_id.as_bytes().as_ref())
    .bind::<diesel::sql_types::BigInt, _>(total_len)
    .bind::<diesel::sql_types::Text, _>(caller)
    .execute(conn)
    .await
    .expect("insert manifest header");

    for (i, chunk) in chunks.iter().enumerate() {
        let position = i32::try_from(i).expect("chunk count fits i32");
        let chunk_len = i64::try_from(chunk.len).expect("chunk len fits i64");
        diesel::sql_query(
            "INSERT INTO _cfs_manifest_chunks
                 (file_id, uploaded_by, position, chunk_hash, chunk_len, stored)
             VALUES ($1, $2, $3, $4, $5, FALSE)
             ON CONFLICT DO NOTHING",
        )
        .bind::<diesel::sql_types::Bytea, _>(file_id.as_bytes().as_ref())
        .bind::<diesel::sql_types::Text, _>(caller)
        .bind::<diesel::sql_types::Integer, _>(position)
        .bind::<diesel::sql_types::Bytea, _>(chunk.hash.as_bytes().as_ref())
        .bind::<diesel::sql_types::BigInt, _>(chunk_len)
        .execute(conn)
        .await
        .expect("insert chunk row");
        diesel::sql_query(
            "INSERT INTO _cfs_chunk_registry (chunk_hash, state)
             VALUES ($1, 'pending')
             ON CONFLICT (chunk_hash) DO NOTHING",
        )
        .bind::<diesel::sql_types::Bytea, _>(chunk.hash.as_bytes().as_ref())
        .execute(conn)
        .await
        .expect("insert pending registry row");
    }
}

/// Inserts a committed manifest keyed to `caller`.
///
/// Use when a test needs a file that can be served without going through the
/// full upload flow (e.g. streaming behaviour tests).  The caller is
/// responsible for writing the chunk bytes to the store first.
pub async fn insert_committed_manifest(
    conn: &mut AsyncPgConnection,
    file_id: &FileId,
    caller: &ContentCaller,
    chunks: &[ChunkMeta],
) {
    insert_manifest_bypassing_intent(conn, file_id, caller, chunks).await;
    let caller = &caller.storage_key().expect("the caller owns manifest rows");

    // Mark all chunk rows stored for this (file_id, caller) pair.
    diesel::sql_query(
        "UPDATE _cfs_manifest_chunks SET stored = TRUE \
         WHERE file_id = $1 AND uploaded_by = $2",
    )
    .bind::<diesel::sql_types::Bytea, _>(file_id.as_bytes().as_ref())
    .bind::<diesel::sql_types::Text, _>(caller)
    .execute(conn)
    .await
    .expect("mark chunks stored");

    // Mark manifest committed for this (file_id, caller) pair.
    diesel::sql_query(
        "UPDATE _cfs_manifests SET committed = TRUE \
         WHERE file_id = $1 AND uploaded_by = $2",
    )
    .bind::<diesel::sql_types::Bytea, _>(file_id.as_bytes().as_ref())
    .bind::<diesel::sql_types::Text, _>(caller)
    .execute(conn)
    .await
    .expect("mark manifest committed");

    // Upsert registry rows in `stored` state.
    // The library schema is private. sql_query is the only path from integration-test code.
    for chunk in chunks {
        diesel::sql_query(
            "INSERT INTO _cfs_chunk_registry (chunk_hash, state)
             VALUES ($1, 'stored')
             ON CONFLICT (chunk_hash) DO UPDATE SET state = 'stored'",
        )
        .bind::<diesel::sql_types::Bytea, _>(chunk.hash.as_bytes().as_ref())
        .execute(conn)
        .await
        .expect("upsert registry row");
    }
}

/// Splits simple DDL (no dollar-quoted strings) on semicolons.
/// Used only for the shipped `DEPLOYMENT_DDL` which contains only table DDL.
pub fn split_simple(ddl: &str) -> Vec<&str> {
    ddl.split(';')
        .map(str::trim)
        .filter(|s| {
            !s.is_empty()
                && s.lines()
                    .any(|l| !l.trim().is_empty() && !l.trim().starts_with("--"))
        })
        .collect()
}

/// Registers `file_id` as owned by `caller` in the test fixture metadata table,
/// making it visible to that caller through the RLS-gated function.
pub async fn register_file_ownership(conn: &mut AsyncPgConnection, file_id: &FileId, caller: &str) {
    let caller = crate::fixture::user(caller).to_string();
    diesel::sql_query(
        "INSERT INTO test_file_metadata (file_id, uploaded_by)
         VALUES ($1, $2)
         ON CONFLICT DO NOTHING",
    )
    .bind::<diesel::sql_types::Bytea, _>(file_id.as_bytes().as_ref())
    .bind::<diesel::sql_types::Text, _>(caller)
    .execute(conn)
    .await
    .expect("register file ownership");
}

pub async fn register_link_ownership(
    connection: &mut AsyncPgConnection,
    file_id: &FileId,
    link: ShareLinkKey,
) {
    diesel::define_sql_function! {
        fn connetto_set_content_state(
            target: diesel::sql_types::Binary,
            state: diesel::sql_types::Text,
            caller: diesel::sql_types::Text,
        ) -> diesel::sql_types::Binary;
    }
    diesel::select(connetto_set_content_state(
        file_id.as_bytes().as_slice(),
        "stored",
        serde_json::to_string(&link).expect("share links serialize"),
    ))
    .get_result::<Vec<u8>>(connection)
    .await
    .expect("grant file resource");
}

/// Returns the number of rows in `_cfs_chunk_registry` for `hash`.
///
/// The library schema is private. `sql_query` is the only path from integration-test code.
pub async fn registry_row_count(
    conn: &mut AsyncPgConnection,
    hash: &connetto_file_core::ChunkHash,
) -> i64 {
    #[derive(diesel::QueryableByName)]
    struct CountRow {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        n: i64,
    }
    let rows: Vec<CountRow> = diesel::sql_query(
        "SELECT COUNT(*)::bigint AS n FROM _cfs_chunk_registry WHERE chunk_hash = $1",
    )
    .bind::<diesel::sql_types::Bytea, _>(hash.as_bytes().as_ref())
    .load(conn)
    .await
    .expect("count registry rows");
    rows.into_iter().next().map_or(0, |r| r.n)
}

/// The session the fixture's login of `user_id` holds.
pub fn session_of(user_id: &str) -> SessionId {
    SessionId::from_token_hash(user_id)
}

/// A ticket caller logged in as `user_id`, on [`session_of`] that user, with
/// no share key and the person's wildcard for the bot list.
pub fn identified(user_id: &str) -> ContentCaller {
    ContentCaller::new(
        Some(crate::fixture::user(user_id)),
        Some(session_of(user_id)),
        None,
        connetto_core::BOT_LIST_WILDCARD.to_owned(),
    )
}

/// A ticket caller logged in as `user_id` with the bot list its login
/// resolved, the bot the deployment registered it with (R91).
pub fn listed(user_id: &str, bot_list: &str) -> ContentCaller {
    ContentCaller::new(
        Some(crate::fixture::user(user_id)),
        Some(session_of(user_id)),
        None,
        bot_list.to_owned(),
    )
}

/// A caller holding share links without a login.
pub fn keyed(links: impl IntoIterator<Item = ShareLinkKey>) -> ContentCaller {
    ContentCaller::new(
        None,
        None,
        links,
        connetto_core::BOT_LIST_WILDCARD.to_owned(),
    )
}
