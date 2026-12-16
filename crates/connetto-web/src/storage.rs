//! Where the worker's durable databases live, and how a data wipe removes one.
//!
//! One [`ReplicaStorage`] per worker: OPFS through the sahpool VFS is the durable
//! default, and when OPFS is unavailable (a Firefox private window refuses
//! `getDirectory` with a `SecurityError`, for one) the same code runs against the
//! in-memory VFS, so the app boots instead of dying. That session gets no
//! persistence and no cross-window OPFS sharing, but the live topology over
//! `BroadcastChannel` and Web Locks stays intact, and both backends carry the
//! page codec, so the fallback stays encrypted rather than silently degrading.
//!
//! This is a public seam because a data wipe needs it: the browser's replica is
//! not a filesystem path a caller could delete on its own, it is an entry in a
//! VFS pool addressed by name. [`wipe_replica`] is the browser mirror of
//! `connetto_client::teardown::wipe_replica`.
//!
//! There is deliberately no browser `forget_device`, the one convenience the
//! native side offers. Its whole value there is owning the order of a set of
//! steps the application can run itself, and in the browser it could not run the
//! first one: the replica connection lives inside the relay hub's pump for the
//! worker's whole life, so nothing outside `boot_db_worker` can drop it, and a
//! wipe with a live connection to the same name is the one thing this module's
//! delete refuses to survive. A worker-side wipe therefore needs a hub shutdown
//! seam, which does not exist yet. The primitives here are complete and
//! independently usable, and the ordering they encode is documented on each.

use connetto_client::cipher::cipher_url;
use connetto_core::traits::ReplicaKeyStore;
use connetto_file_client::{BrowserStore, BrowserStoreError};
use indexed_db_futures::database::Database as IdbDatabase;
use indexed_db_futures::object_store::ObjectStore;
use indexed_db_futures::prelude::*;
use indexed_db_futures::transaction::TransactionMode;
use serde::{Deserialize, Serialize};
use sqlite_wasm_rs::vfs::VfsFilesManager;
use wasm_bindgen::JsCast;

use crate::auth::{AuthError, PendingWork};

/// The worker's SQLite storage backend.
///
/// Installing is idempotent: the sahpool VFS registers once per worker and a
/// second [`install`](Self::install) hands back another management handle over
/// the same pool, so a wipe path may install rather than thread the boot's
/// handle through the application.
pub enum ReplicaStorage {
    /// OPFS through the sahpool VFS, the durable default.
    Opfs(sqlite_wasm_vfs::sahpool::OpfsSAHPoolUtil),
    /// The in-memory VFS, used only when OPFS is unavailable.
    Memory(sqlite_wasm_rs::vfs::memvfs::MemVfsUtil),
}

impl ReplicaStorage {
    /// Install OPFS if the browser allows it, otherwise the in-memory VFS
    /// (already registered as the default VFS at SQLite init, so plain file
    /// names resolve to it once sahpool declines to take over the default).
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`] when OPFS is refused and the in-memory VFS is
    /// refused too, as [`in_memory`](Self::in_memory) is.
    pub async fn install() -> Result<Self, AuthError> {
        let opfs = async {
            let util = sqlite_wasm_vfs::sahpool::install::<sqlite_wasm_rs::WasmOsCallback>(
                &sqlite_wasm_vfs::sahpool::OpfsSAHPoolCfg::default(),
                true,
            )
            .await?;
            // A pool this context released is handed back still paused.
            if util.is_paused() {
                util.resume().await?;
            }
            Ok::<_, sqlite_wasm_vfs::sahpool::OpfsSAHError>(util)
        };
        match opfs.await {
            Ok(util) => {
                POOL_INSTALLED_HERE.set(true);
                Ok(Self::Opfs(util))
            }
            Err(err) => {
                tracing::warn!(
                    error = ?err,
                    "db worker: OPFS unavailable, using an in-memory replica with no persistence \
                     and no cross-window OPFS sharing this session"
                );
                Self::in_memory()
            }
        }
    }

    /// Install OPFS once no other context holds this origin's pool.
    ///
    /// A dying DB worker releases its alive lock and, some time later and with
    /// no event, its sync access handles. An install that met them would fall
    /// back to memory, so this waits for the alive lock and then probes the
    /// pool every 50 ms until every handle opens. A context that installed the
    /// pool itself holds it already and does not wait.
    ///
    /// # Errors
    ///
    /// [`AcquireError::Held`] when the pool is still held after 10 s, and
    /// [`AcquireError::Store`] when [`install`](Self::install) fails.
    pub async fn acquire() -> Result<Self, AcquireError> {
        // Below the page's 15 s readiness silence, so a booting page hears this reason.
        const POOL_WAIT_MS: i32 = 10_000;
        const POOL_PROBE_MS: i32 = 50;
        if !POOL_INSTALLED_HERE.get() {
            let released = async {
                crate::locks::wait_until_free(crate::workers::DB_ALIVE_LOCK).await;
                while !pool_is_free().await {
                    crate::workers::helpers::sleep_ms(POOL_PROBE_MS).await;
                }
            };
            tokio::select! {
                () = released => {}
                () = crate::workers::helpers::sleep_ms(POOL_WAIT_MS) => {
                    return Err(PoolHeld {
                        deadline_ms: f64::from(POOL_WAIT_MS),
                    }
                    .into());
                }
            }
        }
        Ok(Self::install().await?)
    }

    /// Close this context's handles on the OPFS pool, so a DB worker it spawns
    /// next can install it. Every storage handle of this context shares the
    /// pool, and none may be used afterwards. The in-memory backend holds
    /// nothing to release.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`] while a database of the pool is still open here.
    pub fn release(self) -> Result<(), AuthError> {
        if let Self::Opfs(util) = self {
            util.pause()
                .map_err(|err| AuthError::Store(format!("release the pool: {err:?}")))?;
            POOL_INSTALLED_HERE.set(false);
        }
        Ok(())
    }

    /// The in-memory VFS, for a database that must not outlive this context
    /// and must leave the origin's OPFS pool to the DB worker, such as an
    /// account index a page or a test signs in through.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`] when the in-memory VFS is not registered.
    #[expect(
        unsafe_code,
        reason = "sqlite-wasm-rs keeps MemVfsUtil::get unsafe for its threading contract"
    )]
    pub fn in_memory() -> Result<Self, AuthError> {
        // SAFETY: the browser crates build without `+atomics`, so each page or
        // worker runs its own unshared memory on one thread, the one SQLite's
        // init installed memvfs on and the only one that touches it.
        unsafe { sqlite_wasm_rs::vfs::memvfs::MemVfsUtil::get() }
            .map(Self::Memory)
            .map_err(|err| AuthError::Store(format!("take the in-memory VFS: {err}")))
    }

    /// Whether a database file of this name already exists in the backend.
    #[must_use]
    pub fn exists(&self, name: &str) -> bool {
        match self {
            Self::Opfs(util) => util.contains(name).unwrap_or(false),
            Self::Memory(util) => {
                let Ok(found) = util.contains(name);
                found
            }
        }
    }

    /// Every database name this backend currently holds.
    ///
    /// A wipe proves itself with this: the claim is that a name is gone and a
    /// second identity's is not, which is a statement about the pool rather than
    /// about what a delete returned.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`] while the OPFS pool is paused or busy.
    pub fn list(&self) -> Result<Vec<String>, AuthError> {
        match self {
            Self::Opfs(util) => util
                .names()
                .map_err(|err| AuthError::Store(format!("list the pool: {err:?}"))),
            Self::Memory(util) => {
                let Ok(names) = util.names();
                Ok(names)
            }
        }
    }

    /// The name SQLite resolves to this backend's VFS.
    #[must_use]
    pub const fn vfs_name(&self) -> &'static str {
        match self {
            Self::Opfs(_) => "opfs-sahpool",
            Self::Memory(_) => "memvfs",
        }
    }

    /// Whether a database in this backend survives a reload, which only OPFS
    /// gives.
    #[must_use]
    pub const fn is_persistent(&self) -> bool {
        matches!(self, Self::Opfs(_))
    }

    /// The database URL that opens `name` in this backend.
    ///
    /// Always the codec shim over this backend's VFS, named explicitly, because
    /// the codec intercepts as a VFS layer: a bare name would open the real VFS
    /// with no codec in the stack and `PRAGMA key` would have nothing to talk to.
    /// Both backends are covered, so the OPFS-unavailable fallback stays
    /// encrypted too.
    #[must_use]
    pub fn db_url(&self, name: &str) -> String {
        cipher_url(name, self.vfs_name())
    }

    /// Delete the database `name` and any journal or WAL sidecar it left, by
    /// name, touching nothing else in the pool.
    ///
    /// **Every connection to `name` must be dropped first.** `sqlite-wasm-rs`
    /// allows one connection per database and the sahpool VFS keys its open-file
    /// bookkeeping by name, so a second live handle trips a `debug_assert` rather
    /// than reporting an error. Dropping is enough and needs no await: the
    /// sahpool sync access handle is released synchronously when the connection
    /// drops, with the codec shim in the stack.
    ///
    /// A name that is not in the pool is not an error, so the call is idempotent.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`] if the backend refuses a delete.
    pub fn delete_db(&self, name: &str) -> Result<(), AuthError> {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let entry = format!("{name}{suffix}");
            match self {
                Self::Opfs(util) => {
                    util.remove(&entry)
                        .map_err(|err| AuthError::Store(format!("delete {entry}: {err:?}")))?;
                }
                Self::Memory(util) => {
                    let Ok(_) = util.remove(&entry);
                }
            }
        }
        Ok(())
    }

    /// Grow the pool so it can hold `headroom` files beyond the ones it holds now.
    ///
    /// The sahpool hands out a fixed number of preallocated slots, six by
    /// default, and its open path is synchronous, so it cannot grow itself when
    /// the last one goes: the open past it fails with `unable to open database
    /// file` rather than waiting for room. Nothing frees a slot on its own,
    /// because every account that signs in leaves a replica and the
    /// device-private database beside it, both kept deliberately so switching
    /// back resumes rather than re-snapshots. So the count grows with the number
    /// of accounts and the default runs out on the third.
    ///
    /// Reserve before opening anything, and count a rollback journal as a file:
    /// the pool gives it a slot of its own and a write cannot proceed without
    /// one, so a database that is written to costs two. Over-reserve rather than
    /// under, because a spare slot is an empty file and running out inside a
    /// worker is a boot that dies with a string nobody reads. The in-memory
    /// backend has no such limit and this does nothing there.
    ///
    /// # Errors
    ///
    /// [`AuthError::Store`] if the backend refuses to grow.
    pub async fn reserve(&self, headroom: usize) -> Result<(), AuthError> {
        let Self::Opfs(util) = self else {
            return Ok(());
        };
        let held = util
            .len()
            .map_err(|err| AuthError::Store(format!("count the pool: {err:?}")))?;
        let want = held.saturating_add(headroom);
        let have = util.capacity();
        if want > have {
            util.add_capacity(want - have)
                .await
                .map_err(|err| AuthError::Store(format!("grow the pool to {want}: {err:?}")))?;
        }
        Ok(())
    }
}

thread_local! {
    static POOL_INSTALLED_HERE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// The origin's OPFS pool stayed held by another context for the whole wait.
#[derive(Debug, thiserror::Error)]
#[error("storage pool still held by another context after {deadline_ms:.0} ms")]
pub struct PoolHeld {
    /// The wait that elapsed, in milliseconds.
    pub deadline_ms: f64,
}

/// Failure to take this origin's storage with [`ReplicaStorage::acquire`].
#[derive(Debug, thiserror::Error)]
pub enum AcquireError {
    /// Another context held the OPFS pool for the whole wait.
    #[error(transparent)]
    Held(#[from] PoolHeld),
    /// Neither OPFS nor the in-memory VFS could be installed.
    #[error(transparent)]
    Store(#[from] AuthError),
}

// Must match the directory `OpfsSAHPoolCfg::default()` gives `install`, and the
// lock file and slot subdirectory `sqlite-wasm-vfs` keeps in it.
const POOL_DIRECTORY: &str = ".opfs-sahpool";
const POOL_LOCK: &str = ".lock";
const POOL_FILES: &str = ".opaque";

/// Whether the lock file and every slot file of this origin's OPFS pool open a
/// sync access handle now, closing each again at once.
///
/// `false` only when a file answers `NoModificationAllowedError`, a handle
/// another context still holds, which is a terminated worker the browser has
/// not yet torn down. Any other answer is `true` and leaves the outcome to
/// [`ReplicaStorage::install`], a browser that refuses OPFS and a pool not yet
/// created among them.
///
/// It runs before the install because [`ReplicaStorage::install`] falls back
/// to memory on the first refusal.
async fn pool_is_free() -> bool {
    let Some(directory) = pool_directory().await else {
        return true;
    };
    if let Ok(lock) =
        wasm_bindgen_futures::JsFuture::from(directory.get_file_handle(POOL_LOCK)).await
        && !handle_is_free(&lock.unchecked_into()).await
    {
        return false;
    }
    let Ok(files) =
        wasm_bindgen_futures::JsFuture::from(directory.get_directory_handle(POOL_FILES)).await
    else {
        return true;
    };
    let files: web_sys::FileSystemDirectoryHandle = files.unchecked_into();
    let entries = files.entries();
    loop {
        let Ok(next) = entries.next() else {
            return true;
        };
        let Ok(next) = wasm_bindgen_futures::JsFuture::from(next).await else {
            return true;
        };
        let next: js_sys::IteratorNext = next.unchecked_into();
        if next.done() {
            return true;
        }
        let entry = js_sys::Array::from(&next.value()).get(1);
        let kind = js_sys::Reflect::get(&entry, &wasm_bindgen::JsValue::from_str("kind"))
            .ok()
            .and_then(|kind| kind.as_string());
        if kind.as_deref() != Some("file") {
            continue;
        }
        if !handle_is_free(&entry.unchecked_into()).await {
            return false;
        }
    }
}

/// Whether `file` opens a sync access handle now, closing it again at once.
///
/// `false` only on `NoModificationAllowedError`, a handle another context holds.
async fn handle_is_free(file: &web_sys::FileSystemFileHandle) -> bool {
    match wasm_bindgen_futures::JsFuture::from(file.create_sync_access_handle()).await {
        Ok(handle) => {
            handle
                .unchecked_into::<web_sys::FileSystemSyncAccessHandle>()
                .close();
            true
        }
        Err(error) => error
            .dyn_ref::<web_sys::DomException>()
            .is_none_or(|error| error.name() != "NoModificationAllowedError"),
    }
}

/// The pool's directory, or `None` where OPFS is refused or the pool was never
/// created.
async fn pool_directory() -> Option<web_sys::FileSystemDirectoryHandle> {
    let scope = js_sys::global()
        .dyn_into::<web_sys::WorkerGlobalScope>()
        .ok()?;
    let root: web_sys::FileSystemDirectoryHandle =
        wasm_bindgen_futures::JsFuture::from(scope.navigator().storage().get_directory())
            .await
            .ok()?
            .unchecked_into();
    wasm_bindgen_futures::JsFuture::from(root.get_directory_handle(POOL_DIRECTORY))
        .await
        .ok()
        .map(JsCast::unchecked_into)
}

/// Failure to wipe a browser replica.
#[derive(Debug, thiserror::Error)]
pub enum WipeError {
    /// Local work is still queued and `force` was not set.
    #[error("wipe blocked: {} local item(s) would be lost", .0.len())]
    Unsynced(PendingWork),
    /// Destroying the replica's key-store record failed, so the ciphertext is
    /// not crypto-shredded.
    #[error("wipe key store error: {0}")]
    KeyStore(String),
    /// Deleting the replica from the storage backend failed.
    #[error("wipe storage error: {0}")]
    Storage(String),
}

/// The device-private database that sits beside the replica `name`.
///
/// Derived rather than configured, so its name and the key it is opened under
/// have one scope. The key is the replica's own, minted per identity, and the
/// replica name already carries that identity, so computing one from the other
/// is what makes a second identity on the same device open a file it can
/// actually unlock. A name the application chose could not track the identity
/// without being told about it.
///
/// Two consequences the derivation buys rather than enforces. There is no second
/// prefix, so no configuration can collide the two files. And a caller holding
/// only the replica name can reach the tier, which is what lets
/// [`wipe_replica`] destroy both from the one name its pending-delete record
/// keeps.
#[must_use]
pub fn tier_db_name(replica: &str) -> String {
    format!("{replica}-tier")
}

/// The relay hub's own state database beside the replica `name`, the file the
/// hub attaches for its per-tab watermarks.
///
/// Derived rather than configured, the way [`tier_db_name`] is, so the file
/// and the key it opens under have one scope. The state is ciphertext under
/// the replica's own key, so a second identity on the same device meets its
/// own file rather than one its key cannot unlock, and a data wipe reaches
/// it from the one name its pending-delete record keeps.
#[must_use]
pub fn hub_meta_db_name(replica: &str) -> String {
    format!("{replica}-hub-meta")
}

/// The pool entry and key record of `credential_name`'s replica under an
/// application's `prefix`.
///
/// The credential names the replica for its identity, and the prefix keeps
/// two applications, or two test suites, on one origin apart, since the pool
/// and the key store are both shared by the whole origin.
#[must_use]
pub fn replica_entry(prefix: &str, credential_name: &str) -> String {
    format!("{prefix}-{credential_name}")
}

/// The pool entry and key record the replica of `user_id` takes under an
/// application's `prefix`, the name a signed-in boot opens.
///
/// # Errors
///
/// [`connetto_client::ClientError::Session`] when the identity cannot be
/// serialized.
pub fn replica_name(
    prefix: &str,
    user_id: &rosetta_uuid::Uuid,
) -> Result<String, connetto_client::ClientError> {
    Ok(replica_entry(
        prefix,
        &connetto_client::replica_db_name(connetto_client::REPLICA_PREFIX, user_id)?,
    ))
}

/// Data teardown that destroys the replica's key, then deletes the replica,
/// its device-private tier, the relay hub's state database, and its content
/// namespace.
///
/// The browser mirror of `connetto_client::teardown::wipe_replica`, and the
/// crypto-shredding half of the logout grid. Deleting the pool entry alone
/// leaves recoverable ciphertext behind, and destroying the key alone leaves an
/// entry nothing can open, so the two are one primitive.
///
/// `name` is both the pool entry and the key-store record, which is the value
/// [`replica_name`] produced for this identity. Only that entry
/// and that record are touched, so a second identity signed in on the same device
/// keeps its replica and its key.
///
/// The tier goes too, at [`tier_db_name`], because it shares the key being
/// destroyed and has no record of its own. Left behind it would outlive the key
/// that opens it, and the next boot for this identity would mint a fresh key,
/// meet the surviving file and fail to unlock it.
///
/// The hub's state database goes too, at [`hub_meta_db_name`], for the same
/// reason as the tier. It shares the key being destroyed, and left behind it
/// would outlive the key that opens it.
///
/// The content namespace goes last, after the replica, so the order is key,
/// tier, hub state, replica, content. It is `None` for a deployment with no content, and it
/// cannot be recomputed from the replica name, so the pending-wipe record
/// carries it. An environmental failure removing it defers to a later boot
/// through [`WipeProgress::ContentPending`] while the replica stays destroyed,
/// and an invalid namespace stays fatal.
///
/// The key goes first, so a failed delete leaves inert ciphertext rather than a
/// readable database.
///
/// Blocks when `pending` is non-empty and `force` is false.
///
/// # Errors
///
/// [`WipeError::Unsynced`] when local work remains, [`WipeError::KeyStore`] when
/// the record cannot be cleared, or [`WipeError::Storage`] when a delete fails or
/// the content namespace is invalid.
pub async fn wipe_replica<S>(
    storage: &ReplicaStorage,
    key_store: &S,
    name: &str,
    content_namespace: Option<&str>,
    pending: &PendingWork,
    force: bool,
) -> Result<WipeProgress, WipeError>
where
    S: ReplicaKeyStore<Error = AuthError>,
{
    if !pending.is_empty() && !force {
        return Err(WipeError::Unsynced(pending.clone()));
    }
    key_store
        .clear(name)
        .await
        .map_err(|err| WipeError::KeyStore(err.to_string()))?;
    key_store
        .clear(&connetto_client::share_keys::share_key_record(name))
        .await
        .map_err(|error| WipeError::KeyStore(error.to_string()))?;
    storage
        .delete_db(&tier_db_name(name))
        .map_err(|err| WipeError::Storage(err.to_string()))?;
    storage
        .delete_db(&hub_meta_db_name(name))
        .map_err(|err| WipeError::Storage(err.to_string()))?;
    storage
        .delete_db(name)
        .map_err(|err| WipeError::Storage(err.to_string()))?;
    match content_namespace {
        Some(namespace) => remove_content_namespace(namespace).await,
        None => Ok(WipeProgress::Complete),
    }
}

/// How far a [`wipe_replica`] got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WipeProgress {
    /// The replica, its tier, its hub state, and any content namespace are all gone.
    Complete,
    /// The replica and its tier are gone, but the content namespace could not be
    /// removed for an environmental reason and is left for a later boot to retry.
    ContentPending,
}

/// Remove the browser content namespace `namespace`, the persistent OPFS store
/// holding one replica's content chunks.
///
/// An environmental failure defers rather than aborts, so a wipe that already
/// destroyed the replica leaves only the orphaned namespace for a later boot to
/// retry. An invalid namespace is a programming error and stays fatal.
///
/// # Errors
///
/// [`WipeError::Storage`] when the namespace is invalid or the worker scope is
/// unavailable.
pub(crate) async fn remove_content_namespace(namespace: &str) -> Result<WipeProgress, WipeError> {
    let scope: web_sys::DedicatedWorkerGlobalScope = js_sys::global()
        .dyn_into()
        .map_err(|value: js_sys::Object| WipeError::Storage(format!("worker scope: {value:?}")))?;
    match BrowserStore::remove(&scope, namespace).await {
        Ok(()) => Ok(WipeProgress::Complete),
        Err(error @ BrowserStoreError::InvalidNamespace { .. }) => {
            Err(WipeError::Storage(error.to_string()))
        }
        Err(error) => {
            tracing::warn!(%error, "content wipe deferred while browser storage is unavailable");
            Ok(WipeProgress::ContentPending)
        }
    }
}

/// `IndexedDB` database naming replicas a wipe has been asked for but not yet
/// performed. Its own database rather than a third store in the key store's,
/// so no key-store version bump and no two record kinds in one object store.
const WIPE_DB: &str = "connetto-pending-wipes";
/// The object store holding one record per replica name awaiting a wipe.
const WIPE_STORE: &str = "pending";

/// Open (creating if needed) the pending-wipe database.
async fn open_pending_wipes() -> Result<IdbDatabase, AuthError> {
    IdbDatabase::open(WIPE_DB)
        .with_version(1u8)
        .with_on_upgrade_needed(|_event, db| {
            db.create_object_store(WIPE_STORE).build()?;
            Ok(())
        })
        .await
        .map_err(|err| AuthError::Store(format!("open the pending-wipe store: {err}")))
}

/// What a pending wipe does to the device's shared store (R11 decision 7).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SharedWipe {
    /// The identity left the store and another identity still uses it, or
    /// the build shares no tables.
    #[default]
    Kept,
    /// The identity was the last one in the store, so the next boot removes
    /// its key record and its database before anything opens.
    LastOut,
    /// The identity's departure failed, so the next boot's worker takes it
    /// out of the store once its own connection is open.
    Depart,
}

/// One deferred local-data wipe.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PendingWipe {
    /// Replica and key-store record to remove.
    pub replica: String,
    /// Persistent browser content namespace to remove.
    pub content_namespace: Option<String>,
    /// Account-index row whose deletion must finish before acknowledgement.
    #[serde(default)]
    account: Option<String>,
    /// Whether the replica is already gone and only content cleanup remains.
    #[serde(default)]
    replica_deleted: bool,
    /// What happens to the shared store.
    #[serde(default)]
    shared: SharedWipe,
}

impl PendingWipe {
    /// Creates a wipe record for one replica and optional content namespace.
    #[must_use]
    pub fn new(replica: impl Into<String>, content_namespace: Option<String>) -> Self {
        Self {
            replica: replica.into(),
            content_namespace,
            account: None,
            replica_deleted: false,
            shared: SharedWipe::Kept,
        }
    }

    /// The same wipe, doing `shared` to the device's shared store.
    #[must_use]
    pub const fn with_shared(mut self, shared: SharedWipe) -> Self {
        self.shared = shared;
        self
    }

    /// Keep the account-index deletion pending beside the replica wipe.
    #[must_use]
    pub fn with_account(mut self, account: impl Into<String>) -> Self {
        self.account = Some(account.into());
        self
    }

    pub(crate) fn account(&self) -> Option<&str> {
        self.account.as_deref()
    }

    pub(crate) const fn replica_deleted(&self) -> bool {
        self.replica_deleted
    }

    pub(crate) const fn shared(&self) -> SharedWipe {
        self.shared
    }

    fn after_replica_deleted(&self) -> Self {
        let mut pending = self.clone();
        pending.replica_deleted = true;
        pending.account = None;
        pending
    }
}

/// Records a wipe for the next boot unless local work still remains.
///
/// # Errors
///
/// [`WipeError::Unsynced`] when local work remains, or [`WipeError::KeyStore`]
/// when the marker cannot be written.
pub async fn mark_wipe_pending(
    wipe: &PendingWipe,
    pending: &PendingWork,
    force: bool,
) -> Result<(), WipeError> {
    if !pending.is_empty() && !force {
        return Err(WipeError::Unsynced(pending.clone()));
    }
    let db = open_pending_wipes()
        .await
        .map_err(|err| WipeError::KeyStore(err.to_string()))?;
    let tx = db
        .transaction(WIPE_STORE)
        .with_mode(TransactionMode::Readwrite)
        .build()
        .map_err(|err| WipeError::KeyStore(format!("mark tx: {err}")))?;
    let store = tx
        .object_store(WIPE_STORE)
        .map_err(|err| WipeError::KeyStore(format!("mark store: {err}")))?;
    let encoded =
        serde_json::to_string(wipe).map_err(|err| WipeError::KeyStore(err.to_string()))?;
    store
        .put(encoded)
        .with_key(wipe.replica.as_str())
        .primitive()
        .map_err(|err| WipeError::KeyStore(format!("mark put: {err}")))?
        .await
        .map_err(|err| WipeError::KeyStore(format!("mark put await: {err}")))?;
    tx.commit()
        .await
        .map_err(|err| WipeError::KeyStore(format!("mark commit: {err}")))
}

fn decode_pending_wipe(value: String) -> Result<PendingWipe, serde_json::Error> {
    match serde_json::from_str(&value) {
        Ok(wipe) => Ok(wipe),
        Err(_) if !value.trim_start().starts_with('{') => Ok(PendingWipe::new(value, None)),
        Err(error) => Err(error),
    }
}

pub(crate) async fn pending_wipes() -> Result<Vec<PendingWipe>, AuthError> {
    let db = open_pending_wipes().await?;
    let tx = db
        .transaction(WIPE_STORE)
        .build()
        .map_err(|err| AuthError::Store(format!("list tx: {err}")))?;
    let store = tx
        .object_store(WIPE_STORE)
        .map_err(|err| AuthError::Store(format!("list store: {err}")))?;
    let encoded: Vec<String> = store
        .get_all::<String>()
        .primitive()
        .map_err(|err| AuthError::Store(format!("list request: {err}")))?
        .await
        .map_err(|err| AuthError::Store(format!("list await: {err}")))?
        .collect::<Result<Vec<String>, _>>()
        .map_err(|err| AuthError::Store(format!("list decode: {err}")))?;
    encoded
        .into_iter()
        .map(decode_pending_wipe)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| AuthError::Store(format!("decode pending wipe: {err}")))
}

async fn update_pending_wipe(
    wipe: &PendingWipe,
    replacement: Option<&PendingWipe>,
) -> Result<(), AuthError> {
    let db = open_pending_wipes().await?;
    let tx = db
        .transaction(WIPE_STORE)
        .with_mode(TransactionMode::Readwrite)
        .build()
        .map_err(|err| AuthError::Store(format!("update wipe tx: {err}")))?;
    let store = tx
        .object_store(WIPE_STORE)
        .map_err(|err| AuthError::Store(format!("update wipe store: {err}")))?;
    if read_pending_wipe(&store, wipe.replica.as_str())
        .await?
        .as_ref()
        == Some(wipe)
    {
        write_pending_wipe(&store, wipe.replica.as_str(), replacement).await?;
    }
    tx.commit()
        .await
        .map_err(|err| AuthError::Store(format!("update wipe commit: {err}")))
}

async fn read_pending_wipe(
    store: &ObjectStore<'_>,
    replica: &str,
) -> Result<Option<PendingWipe>, AuthError> {
    let current: Option<String> = store
        .get(replica)
        .primitive()
        .map_err(|err| AuthError::Store(format!("update wipe get: {err}")))?
        .await
        .map_err(|err| AuthError::Store(format!("update wipe get await: {err}")))?;
    current
        .map(decode_pending_wipe)
        .transpose()
        .map_err(|err| AuthError::Store(format!("update wipe decode: {err}")))
}

async fn write_pending_wipe(
    store: &ObjectStore<'_>,
    replica: &str,
    replacement: Option<&PendingWipe>,
) -> Result<(), AuthError> {
    match replacement {
        Some(replacement) => {
            let encoded = serde_json::to_string(replacement)
                .map_err(|err| AuthError::Store(format!("update wipe encode: {err}")))?;
            store
                .put(encoded)
                .with_key(replica)
                .primitive()
                .map_err(|err| AuthError::Store(format!("update wipe put: {err}")))?
                .await
                .map(|_| ())
                .map_err(|err| AuthError::Store(format!("update wipe put await: {err}")))
        }
        None => store
            .delete(replica)
            .primitive()
            .map_err(|err| AuthError::Store(format!("update wipe delete: {err}")))?
            .await
            .map_err(|err| AuthError::Store(format!("update wipe delete await: {err}"))),
    }
}

pub(crate) async fn acknowledge_pending_wipe(wipe: &PendingWipe) -> Result<(), AuthError> {
    update_pending_wipe(wipe, None).await
}

pub(crate) async fn defer_pending_content_wipe(wipe: &PendingWipe) -> Result<(), AuthError> {
    update_pending_wipe(wipe, Some(&wipe.after_replica_deleted())).await
}

/// Clear a wipe's pending departure once the identity is out of the shared
/// store, keeping whatever content cleanup it still carries.
pub(crate) async fn settle_shared_departure(wipe: &PendingWipe) -> Result<(), AuthError> {
    update_pending_wipe(wipe, Some(&wipe.clone().with_shared(SharedWipe::Kept))).await
}

/// Remove the device's shared store once no identity is left in it: its key
/// record first, so a failed delete leaves inert ciphertext, then its
/// database. Both are named by [`replica_entry`] under `prefix`.
///
/// # Errors
///
/// [`WipeError::KeyStore`] when the record cannot be cleared, or
/// [`WipeError::Storage`] when the database cannot be deleted.
pub(crate) async fn remove_shared_store<S>(
    storage: &ReplicaStorage,
    key_store: &S,
    prefix: &str,
) -> Result<(), WipeError>
where
    S: ReplicaKeyStore<Error = AuthError>,
{
    let name = replica_entry(
        prefix,
        &connetto_client::shared_store_name(connetto_client::REPLICA_PREFIX),
    );
    key_store
        .clear(&name)
        .await
        .map_err(|err| WipeError::KeyStore(err.to_string()))?;
    storage
        .delete_db(&name)
        .map_err(|err| WipeError::Storage(err.to_string()))
}

/// Takes every outstanding wipe record.
///
/// # Errors
///
/// [`AuthError::Store`] when records cannot be read, decoded, or cleared.
pub async fn take_pending_wipes() -> Result<Vec<PendingWipe>, AuthError> {
    let pending = pending_wipes().await?;
    for wipe in &pending {
        acknowledge_pending_wipe(wipe).await?;
    }
    Ok(pending)
}

#[cfg(test)]
mod tests {
    use diesel::connection::SimpleConnection as _;
    use diesel::{Connection as _, SqliteConnection};
    use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

    use super::{
        PendingWipe, ReplicaStorage, acknowledge_pending_wipe, defer_pending_content_wipe,
        mark_wipe_pending, pending_wipes,
    };
    use crate::auth::PendingWork;

    wasm_bindgen_test_configure!(run_in_dedicated_worker);

    #[wasm_bindgen_test]
    async fn a_released_pool_taken_back_serves_its_databases() {
        const NAME: &str = "released-pool-taken-back.sqlite";
        let first = ReplicaStorage::acquire().await.expect("acquire the pool");
        assert_eq!(first.vfs_name(), "opfs-sahpool");
        SqliteConnection::establish(&first.db_url(NAME))
            .expect("open a database in the pool")
            .batch_execute("CREATE TABLE kept (id INTEGER PRIMARY KEY)")
            .expect("write the database");
        first.release().expect("release the pool");

        let again = ReplicaStorage::acquire().await.expect("take the pool back");
        assert_eq!(again.vfs_name(), "opfs-sahpool");
        assert!(again.exists(NAME), "the pool taken back lists its database");
        again.delete_db(NAME).expect("delete the database");
    }

    #[wasm_bindgen_test]
    fn a_wipe_record_without_an_account_has_no_index_cleanup() {
        let wipe = super::decode_pending_wipe(
            r#"{"replica":"old-replica","content_namespace":null}"#.to_owned(),
        )
        .unwrap();
        assert_eq!(wipe.account(), None);
    }

    #[wasm_bindgen_test]
    async fn acknowledging_an_observed_wipe_preserves_its_replacement() {
        let first = PendingWipe::new(
            "r68-replaced-pending-wipe.sqlite",
            Some("r68-first-content".to_owned()),
        );
        let replacement = PendingWipe::new(
            first.replica.clone(),
            Some("r68-replacement-content".to_owned()),
        );
        mark_wipe_pending(&first, &PendingWork::default(), false)
            .await
            .expect("mark first wipe");
        let observed = pending_wipes()
            .await
            .expect("list first wipe")
            .into_iter()
            .find(|wipe| wipe.replica == first.replica)
            .expect("find first wipe");
        mark_wipe_pending(&replacement, &PendingWork::default(), false)
            .await
            .expect("replace wipe");

        acknowledge_pending_wipe(&observed)
            .await
            .expect("acknowledge observed wipe");

        let pending = pending_wipes().await.expect("list replacement");
        assert!(
            pending.contains(&replacement),
            "acknowledging the old record must preserve its replacement"
        );
        acknowledge_pending_wipe(&replacement)
            .await
            .expect("clean replacement");
    }

    #[wasm_bindgen_test]
    async fn a_failed_content_removal_leaves_only_content_cleanup_pending() {
        let wipe = PendingWipe::new(
            "r68-deferred-content-wipe.sqlite",
            Some("r68-deferred-content".to_owned()),
        )
        .with_account("departed-account");
        mark_wipe_pending(&wipe, &PendingWork::default(), false)
            .await
            .expect("mark wipe");

        defer_pending_content_wipe(&wipe)
            .await
            .expect("defer content cleanup");

        let pending = pending_wipes().await.expect("list deferred cleanup");
        let deferred = pending
            .iter()
            .find(|pending| pending.replica == wipe.replica)
            .expect("find deferred cleanup");
        assert!(deferred.replica_deleted());
        assert_eq!(deferred.account(), None);
        assert_eq!(deferred.content_namespace, wipe.content_namespace);
        acknowledge_pending_wipe(deferred)
            .await
            .expect("clean deferred wipe");
    }
}
